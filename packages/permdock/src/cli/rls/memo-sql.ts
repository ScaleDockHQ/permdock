import type { MemoSpan } from "../sql/context.ts";

import { quoteLiteral } from "../sql/quote.ts";

export type MemoConfig = {
  readonly type: string;
  readonly scope: string;
  readonly user: string;
  readonly key?: string;
  readonly api?: "better-supabase";
  readonly span?: MemoSpan;
};

/** The planner's row estimate for a memoised id-set helper. */
export const SETOF_ROWS = 10;

const CLAIMS_EXPR = "coalesce(current_setting('request.jwt.claims', true), '')";
const CLAIMS_MD5_EXPR = `md5(${CLAIMS_EXPR})`;
const JWT_EXPR = "(select auth.jwt())";
const USER_ID_PATTERN =
  /\(select (?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)\.permdock_user_id\(\)\)/gu;
const SIMPLE_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const VAR_INIT = /^([A-Za-z_][A-Za-z0-9_]*)\s+([^:;]+?)\s*:=\s*([\s\S]+);$/u;

/** SQL reading the memo at `key`: a text value, or null when unset. */
function memoReadSql(api: "better-supabase" | undefined, key: string): string {
  return api === "better-supabase"
    ? `better_supabase.memo_get(${key})`
    : `nullif(current_setting(${key}, true), '')`;
}

/** SQL writing `value` to the memo at `key`. */
export function memoWriteSql(
  api: "better-supabase" | undefined,
  key: string,
  value: string,
): string {
  return api === "better-supabase"
    ? `better_supabase.memo_set(${key}, ${value})`
    : `set_config(${key}, ${value}, true)`;
}

/**
 * The memo key. Per statement it ends in `statement_timestamp()`. Per
 * transaction the setting already ends with the transaction, so the key drops
 * the statement start and adds what may change between statements: the whole
 * claims (an active tenant, a scope, an actor) and the stored version, which a
 * membership change another session commits moves.
 */
function memoDiscriminatorSql(
  user: string,
  key: string,
  span?: MemoSpan,
): string {
  const tail =
    span === undefined
      ? ["statement_timestamp()::text"]
      : [
          CLAIMS_MD5_EXPR,
          ...(span.version === undefined
            ? []
            : [`coalesce((${span.version})::text, '')`]),
          "transaction_timestamp()::text",
        ];
  return `md5(concat_ws('|',
      ${user},
      ${key},
      coalesce(${JWT_EXPR} ->> 'authz_ver', ''),
      coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0'),
      coalesce(${JWT_EXPR} ->> 'session_id', ''),
      ${tail.join(",\n      ")}
    ))`;
}

type LocalizedHeader = {
  readonly declare: readonly string[];
  readonly missInit: readonly string[];
};

/**
 * Declares local `v_claims`, `v_jwt` (and `v_claims_md5` / `v_memo_key` when
 * needed) so a memo hit reads `request.jwt.claims`, parses JSONB and hashes
 * claims at most once. `vars` initialisers are deferred to the miss branch so
 * memo hits skip `permdock_user_id()` and similar setup.
 */
function memoHeader(input: {
  readonly userSql: string;
  readonly keySql: string;
  readonly scope: string;
  readonly api?: "better-supabase";
  readonly span?: MemoSpan;
  readonly vars?: readonly string[];
}): LocalizedHeader {
  const simpleKey = SIMPLE_IDENT.test(input.keySql);
  const keyRef = simpleKey ? input.keySql : "v_memo_key";
  const rawDisc = memoDiscriminatorSql("v_user", keyRef, input.span);
  let usesClaimsMd5 = false;
  const localize = (sql: string): string => {
    let out = sql;
    if (out.includes(CLAIMS_MD5_EXPR)) {
      usesClaimsMd5 = true;
      out = out.replaceAll(CLAIMS_MD5_EXPR, "v_claims_md5");
    }
    if (out.includes(CLAIMS_EXPR)) {
      out = out.replaceAll(CLAIMS_EXPR, "v_claims");
    }
    out = out.replaceAll(
      USER_ID_PATTERN,
      "(case when v_claims = '' then null::uuid else nullif(v_jwt ->> 'sub', '')::uuid end)",
    );
    out = out.replaceAll(JWT_EXPR, "v_jwt");
    return out;
  };
  const localizedUser = localize(input.userSql);
  const localizedKey = simpleKey ? input.keySql : localize(input.keySql);
  const localizedDisc = localize(rawDisc);

  const varDecls: string[] = [];
  const missInit: string[] = [];
  for (const line of input.vars ?? []) {
    const match = VAR_INIT.exec(line);
    if (match === null) {
      varDecls.push(line);
    } else {
      varDecls.push(`${match[1]} ${match[2]};`);
      missInit.push(`${match[1]} := ${match[3]};`);
    }
  }

  const declare = [
    ...varDecls,
    `v_claims text := ${CLAIMS_EXPR};`,
    `v_jwt jsonb := case when v_claims = '' then coalesce(${JWT_EXPR}, '{}'::jsonb) else v_claims::jsonb end;`,
    ...(usesClaimsMd5 ? ["v_claims_md5 text := md5(v_claims);"] : []),
    `v_user text := ${localizedUser}::text;`,
    ...(simpleKey ? [] : [`v_memo_key text := ${localizedKey};`]),
    `v_key text := 'permdock.m.' || ${quoteLiteral(input.scope)} || '.k' || (hashtext(${keyRef}) & 1023)::text;`,
    `v_disc text := ${localizedDisc};`,
    `v_memo text := ${memoReadSql(input.api, "v_key")};`,
  ];
  return { declare, missInit };
}

/**
 * The volatile memo for a relation-id helper. A generation bump misses, so a
 * fresh evaluation that denies is not answered from an earlier allow.
 */
export function memoizedSetofSql(input: {
  readonly fn: string;
  readonly param: string;
  readonly returns: string;
  readonly idType: string;
  readonly scope: string;
  readonly keySql: string;
  readonly userSql: string;
  readonly query: string;
  readonly api?: "better-supabase";
  readonly grants: string;
  /** Sets larger than this are not stored: each call evaluates them again. */
  readonly cap?: number;
  readonly span?: MemoSpan;
}): string {
  const { declare } = memoHeader({
    userSql: input.userSql,
    keySql: input.keySql,
    scope: input.scope,
    ...(input.api === undefined ? {} : { api: input.api }),
    ...(input.span === undefined ? {} : { span: input.span }),
  });
  const write = memoWriteSql(
    input.api,
    "v_key",
    "v_disc || E'\\n' || coalesce(v_ids::text, '{}')",
  );
  return `create or replace function ${input.fn}(${input.param})
returns ${input.returns}
language plpgsql
volatile
security definer
cost 1000
set search_path = ''
as $$
declare
${[...declare, `v_ids ${input.idType}[];`].map((line) => `  ${line}`).join("\n")}
begin
  if v_memo is not null and left(v_memo, 33) = v_disc || E'\\n' then
    return query select unnest(substr(v_memo, 34)::${input.idType}[]);
    return;
  end if;
  v_ids := array(
${input.query}
  );
  ${
    input.cap === undefined
      ? `perform ${write};`
      : `if cardinality(v_ids) <= ${String(input.cap)} then
    perform ${write};
  end if;`
  }
  return query select unnest(v_ids);
end;
$$;
${input.grants}`;
}

/**
 * Ids from a memoized helper. A hit reads the stored ids and does not call the
 * helper; a miss calls it, which stores them. The key matches the helper's.
 */
export function memoHitList(
  scope: string,
  keySql: string,
  call: string,
  userSql: string,
  api?: "better-supabase",
  idType = "text",
  span?: MemoSpan,
): string {
  const setting = `'permdock.m.' || ${quoteLiteral(scope)} || '.k' || (hashtext(${keySql}) & 1023)::text`;
  const disc = memoDiscriminatorSql(userSql, keySql, span);
  const read = memoReadSql(api, setting);
  return `select e from (select ${read} as v) m, lateral unnest(case when left(m.v, 33) = (${disc}) || E'\\n' then substr(m.v, 34)::${idType}[] else array(select x::${idType} from ${call} x) end) s(e)`;
}

/** The PL/pgSQL function body of a memoized helper (`setof` or `boolean`). */
export function memoFunctionBody(input: {
  readonly sql: string;
  readonly vars: readonly string[];
  readonly memo: MemoConfig;
}): string {
  const key = input.memo.key ?? "p_grant";
  const { declare, missInit } = memoHeader({
    userSql: input.memo.user,
    keySql: key,
    scope: input.memo.scope,
    ...(input.memo.api === undefined ? {} : { api: input.memo.api }),
    ...(input.memo.span === undefined ? {} : { span: input.memo.span }),
    vars: input.vars,
  });
  const initBlock =
    missInit.length === 0
      ? ""
      : `${missInit.map((line) => `  ${line}`).join("\n")}\n`;
  if (input.memo.type === "boolean") {
    return `language plpgsql
volatile
security definer
cost 1000
set search_path = ''
as $$
declare
${[...declare, "v_has boolean;"].map((line) => `  ${line}`).join("\n")}
begin
  if v_memo is not null and left(v_memo, 33) = v_disc || E'\\n' then
    return nullif(substr(v_memo, 34), '')::boolean;
  end if;
${initBlock}  v_has := (
${input.sql}
  );
  perform ${memoWriteSql(input.memo.api, "v_key", "v_disc || E'\\n' || case when v_has then 't' when v_has is false then 'f' else '' end")};
  return v_has;
end;
$$;`;
  }
  // A `setof` helper is estimated at 1,000 rows. A user holds a handful of scope
  // instances, so a small estimate keeps `id in (select helper())` off a hash join.
  return `language plpgsql
volatile
security definer
cost 1000
rows ${SETOF_ROWS}
set search_path = ''
as $$
declare
${[...declare, `v_ids ${input.memo.type}[];`].map((line) => `  ${line}`).join("\n")}
begin
  if v_memo is not null and left(v_memo, 33) = v_disc || E'\\n' then
    return query select unnest(substr(v_memo, 34)::${input.memo.type}[]);
    return;
  end if;
${initBlock}  v_ids := array(
${input.sql}
  );
  perform ${memoWriteSql(input.memo.api, "v_key", "v_disc || E'\\n' || coalesce(v_ids::text, '{}')")};
  return query select unnest(v_ids);
end;
$$;`;
}
