import type { CompiledBranch, CompiledPolicy } from "../sql/compile.ts";
import type { RlsContacts, RlsSqlContext } from "../sql/context.ts";

import { branchClauses, wrapSql } from "../sql/clauses.ts";
import { qualified, quoteIdent, quoteQualified } from "../sql/quote.ts";
import { subjectClaimSql, subjectIdSql } from "../sql/subject.ts";

/** Names of the contact write guard. Part of the SQL contract. */
export const CONTACT_WRITES = {
  /** `<helpers schema>.permdock_is_contact()`. */
  helper: "permdock_is_contact",
  /** The token claim the Supabase hook writes for a contact. */
  claim: "principal_kind",
  /** Its value for a contact. */
  value: "contact",
  /** The policy name suffix: `<table>_<command>_contacts`. */
  suffix: "contacts",
} as const;

/** The call a generated contact policy makes: one `InitPlan` per statement. */
export function isContactCall(ctx: RlsSqlContext): string {
  return `(select ${qualified(ctx, CONTACT_WRITES.helper)}())`;
}

/**
 * `permdock_is_contact()`: whether the caller is a contact. `database` mode
 * reads `rls.contacts.table` with owner rights, so clients need no grant on it;
 * `jwt` mode reads the `principal_kind` claim the Supabase hook writes, so a
 * change is live at the next token.
 */
export function isContactSql(ctx: RlsSqlContext): string {
  const principals = ctx.contacts?.principals;
  if (principals === undefined) {
    return "";
  }
  const fn = qualified(ctx, CONTACT_WRITES.helper);
  const body =
    ctx.authorize === "database"
      ? `language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from ${quoteQualified(principals.table)} c
    where c.${quoteIdent(principals.user)}::text = ${subjectIdSql(ctx)}::text
  )
$$;`
      : `language sql
stable
set search_path = ''
as $$
  select coalesce(trim(both '"' from ${subjectClaimSql(ctx, CONTACT_WRITES.claim)}) = '${CONTACT_WRITES.value}', false)
$$;`;
  return `-- rls.contacts.table: true for a caller who is a contact; the restrictive contact policies and hand-written write policies call it
create or replace function ${fn}()
returns boolean
${body}
revoke execute on function ${fn}() from public, anon;
grant execute on function ${fn}() to authenticated;
`;
}

function sanitize(name: string): string {
  return name.replaceAll(/[^A-Za-z0-9_]/gu, "_");
}

/**
 * Whether a contact may use the allow `branch`, as `contactMayUse` decides in
 * process: a read-only permission, or a role whose `for` lists `contact`.
 */
function contactMayUse(contacts: RlsContacts, branch: CompiledBranch): boolean {
  return (
    !contacts.writeKeys.includes(branch.permissionKey) ||
    contacts.roles.includes(branch.label)
  );
}

function orOf(parts: readonly string[]): string | undefined {
  const distinct = [...new Set(parts)];
  if (distinct.length === 0) {
    return undefined;
  }
  return distinct.includes("true")
    ? "true"
    : distinct.map((part) => wrapSql(part)).join(" or ");
}

/**
 * One restrictive policy per table and write command the allow policies grant
 * to `authenticated`: a contact passes only where an allow a contact may use
 * holds (`branches`, the ones the allow policies were assembled from). A table
 * without such a branch, a `follows` child table among them, refuses every
 * contact write. Reads are never touched.
 */
export function contactWritePolicies(
  ctx: RlsSqlContext,
  policies: readonly CompiledPolicy[],
  branches: readonly CompiledBranch[],
): CompiledPolicy[] {
  const contacts = ctx.contacts;
  if (contacts?.principals === undefined) {
    return [];
  }
  const contact = isContactCall(ctx);
  const seen = new Set<string>();
  const out: CompiledPolicy[] = [];
  for (const policy of policies) {
    const key = `${policy.table}\u0000${policy.command}`;
    if (
      policy.effect !== "allow" ||
      policy.command === "select" ||
      !policy.roles.includes("authenticated") ||
      seen.has(key)
    ) {
      continue;
    }
    seen.add(key);
    const usable = branches
      .filter(
        (branch) =>
          branch.table === policy.table &&
          branch.command === policy.command &&
          branch.effect === "allow" &&
          branch.roles.includes("authenticated") &&
          contactMayUse(contacts, branch),
      )
      .map(branchClauses);
    const passes = (side: readonly (string | undefined)[]): string => {
      const any = orOf(
        side.filter((part): part is string => part !== undefined),
      );
      return any === undefined
        ? `not ${contact}`
        : `not ${contact} or ${wrapSql(any)}`;
    };
    out.push({
      name: sanitize(
        `${policy.table}_${policy.command}_${CONTACT_WRITES.suffix}`,
      ),
      table: policy.table,
      command: policy.command,
      effect: "deny",
      roles: ["authenticated"],
      ...(policy.command === "insert"
        ? {}
        : { using: passes(usable.map((item) => item.using)) }),
      ...(policy.command === "delete"
        ? {}
        : { check: passes(usable.map((item) => item.check)) }),
    });
  }
  return out;
}
