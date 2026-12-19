import { statementRanges } from "./statements.ts";

export type SqlObjectKind =
  | "schema"
  | "extension"
  | "type"
  | "table"
  | "view"
  | "function"
  | "index"
  | "policy"
  | "trigger"
  | "constraint-trigger"
  | "rls"
  | "grant"
  | "other";

export type SqlObjectOwner = "permdock" | "external";

export type SqlObjectIdentity = {
  readonly kind: SqlObjectKind;
  readonly schema?: string;
  readonly name: string;
  readonly table?: string;
  readonly signature?: string;
};

export type SqlDeclaration = {
  readonly id: SqlObjectIdentity;
  /** Canonical stable key for diffs and dependency graphs. */
  readonly key: string;
  readonly owner: SqlObjectOwner;
  readonly dependencies: readonly string[];
  readonly grants: readonly string[];
  /** Leading SQL comments attached to this declaration. */
  readonly comments: readonly string[];
  /**
   * Desired-state DDL statement (no `drop ... if exists`, no table-upgrade
   * alters).
   */
  readonly sql: string;
  /** Table-level RLS enable/force statements attached to an owned table. */
  readonly rlsStatements?: readonly string[];
  /** Migration-only upgrade statements folded out of desired-state DDL. */
  readonly upgradeSql?: readonly string[];
};

export type DeclarativeDocument = {
  readonly header: readonly string[];
  readonly declarations: readonly SqlDeclaration[];
  /** Migration-only statements (drops, idempotent column/constraint upgrades). */
  readonly upgrades: readonly string[];
  /**
   * Declarations that extend externally owned tables (policies, triggers,
   * indexes, grants).
   */
  readonly externalExtensions: readonly SqlDeclaration[];
};

export type ParseDeclarationsOptions = {
  /** Tables owned by PermDock in addition to any `create table` in the document. */
  readonly ownedTables?: ReadonlySet<string>;
};

export function identityKey(id: SqlObjectIdentity): string {
  const qualified =
    id.schema === undefined ? id.name : `${id.schema}.${id.name}`;
  switch (id.kind) {
    case "function":
      return `function:${qualified}(${id.signature ?? ""})`;
    case "policy":
    case "trigger":
    case "constraint-trigger":
    case "index":
      return `${id.kind}:${id.table ?? qualified}.${id.name}`;
    case "schema":
    case "extension":
    case "type":
    case "table":
    case "view":
    case "rls":
    case "grant":
    case "other":
      return `${id.kind}:${qualified}`;
    default: {
      const exhaustive: never = id.kind;
      return exhaustive;
    }
  }
}

function unquote(ident: string): string {
  return ident.trim().replaceAll(/^"|"$/gu, "").toLowerCase();
}

function splitQualified(raw: string): {
  readonly schema?: string;
  readonly name: string;
} {
  const cleaned = raw.trim();
  const dot = cleaned.indexOf(".");
  if (dot === -1) {
    return { name: unquote(cleaned) };
  }
  return {
    schema: unquote(cleaned.slice(0, dot)),
    name: unquote(cleaned.slice(dot + 1)),
  };
}

function qualifiedTableKey(raw: string): string {
  const { schema, name } = splitQualified(raw);
  return `${schema ?? "public"}.${name}`;
}

function normalizeArgTypes(rawArgs: string): string {
  const trimmed = rawArgs.trim();
  if (trimmed === "") {
    return "";
  }
  return trimmed
    .split(",")
    .map((part) => {
      const withoutDefault = part.replace(/\s+default\s+[\s\S]*$/iu, "").trim();
      const withoutMode = withoutDefault.replace(
        /^(?:in|out|inout|variadic)\s+/iu,
        "",
      );
      const tokens = withoutMode.split(/\s+/u).filter((t) => t !== "");
      if (tokens.length <= 1) {
        return (tokens[0] ?? "").toLowerCase();
      }
      // If the first token is a parameter name (e.g. `p_grant text`), drop it.
      const rest = tokens.slice(1).join(" ").toLowerCase();
      return rest;
    })
    .join(", ");
}

function extractLeadingComments(prefix: string): {
  readonly leading: readonly string[];
  readonly header?: readonly string[];
} {
  const lines = prefix.split("\n");
  const groups: string[][] = [];
  let current: string[] = [];
  for (const raw of lines) {
    const line = raw.trimEnd();
    if (line.trim().startsWith("--")) {
      current.push(line);
    } else if (line.trim() === "" && current.length > 0) {
      groups.push(current);
      current = [];
    }
  }
  if (current.length > 0) {
    groups.push(current);
  }
  if (groups.length === 0) {
    return { leading: [] };
  }
  if (groups.length === 1) {
    return { leading: groups[0] ?? [] };
  }
  return { header: groups.slice(0, -1).flat(), leading: groups.at(-1) ?? [] };
}

const CREATE_SCHEMA =
  /^create\s+schema\s+(?:if\s+not\s+exists\s+)?(?<name>(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_EXTENSION =
  /^create\s+extension\s+(?:if\s+not\s+exists\s+)?(?<name>(?:"[^"]+"|[a-z_][\w$-]*))/iu;
const CREATE_TYPE =
  /^create\s+type\s+(?:if\s+not\s+exists\s+)?(?<name>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_TABLE =
  /^create\s+table\s+(?:if\s+not\s+exists\s+)?(?<name>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_VIEW =
  /^create\s+(?:or\s+replace\s+)?view\s+(?<name>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_FUNCTION =
  /^create\s+(?:or\s+replace\s+)?function\s+(?<name>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s*\((?<args>[^)]*)\)/iu;
const CREATE_INDEX =
  /^create\s+(?:unique\s+)?index\s+(?:if\s+not\s+exists\s+)?(?<name>(?:"[^"]+"|[a-z_][\w$]*))\s+on\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_POLICY =
  /^create\s+policy\s+(?<name>(?:"[^"]+"|[a-z_][\w$]*))\s+on\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_CONSTRAINT_TRIGGER =
  /^create\s+constraint\s+trigger\s+(?<name>(?:"[^"]+"|[a-z_][\w$]*))[\s\S]*?\bon\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const CREATE_TRIGGER =
  /^create\s+(?:or\s+replace\s+)?trigger\s+(?<name>(?:"[^"]+"|[a-z_][\w$]*))[\s\S]*?\bon\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))/iu;
const DROP_MIGRATION = /^drop\s+(?:trigger|policy|function)\s+if\s+exists\s+/iu;
const ALTER_ADD_COLUMN =
  /^alter\s+table\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s+add\s+column\s+if\s+not\s+exists\s+(?<def>[\s\S]+?);?$/iu;
const ALTER_DROP_CONSTRAINT =
  /^alter\s+table\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s+drop\s+constraint\s+if\s+exists\s+(?<name>(?:"[^"]+"|[a-z_][\w$]*));?$/iu;
const ALTER_ADD_CONSTRAINT =
  /^alter\s+table\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s+add\s+constraint\s+(?<name>(?:"[^"]+"|[a-z_][\w$]*))\s+(?<def>[\s\S]+?);?$/iu;
const ALTER_RLS =
  /^alter\s+table\s+(?<table>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s+(?:enable|force)\s+row\s+level\s+security;?$/iu;
const GRANT_REVOKE =
  /^(?:grant|revoke)\s+[\s\S]*?\bon\s+(?<kind>schema|table|function|sequence)?\s*(?<target>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*)(?:\s*\([^)]*\))?)\s+(?:to|from)\s+/iu;
const EXECUTE_FN =
  /\bexecute\s+(?:function|procedure)\s+(?<name>(?:(?:"[^"]+"|[a-z_][\w$]*)\.)?(?:"[^"]+"|[a-z_][\w$]*))\s*\(/iu;

function normalizeDeclarativeStatement(raw: string): string {
  return raw
    .replace(/^create trigger /iu, "create or replace trigger ")
    .replace(
      /^(create (?:unique index|index|table|type|extension)) if not exists /iu,
      "$1 ",
    );
}

/**
 * Inserts a column or table constraint into a `create table (...)` statement
 * before its closing `)`.
 */
function foldIntoCreateTable(createSql: string, item: string): string {
  const trimmed = createSql.trimEnd();
  const semi = trimmed.endsWith(";") ? ";" : "";
  const body = semi === ";" ? trimmed.slice(0, -1).trimEnd() : trimmed;
  if (!body.endsWith(")")) {
    return createSql;
  }
  const inner = body.slice(0, -1).trimEnd();
  const normalizedItem = item.trim().replace(/;$/u, "");
  return `${inner},\n  ${normalizedItem}\n)${semi}`;
}

type MutableDecl = {
  id: SqlObjectIdentity;
  key: string;
  owner: SqlObjectOwner;
  dependencies: Set<string>;
  grants: string[];
  comments: string[];
  sql: string;
  rlsStatements: string[];
  upgradeSql: string[];
};

function findGrantTarget(
  kindRaw: string | undefined,
  targetRaw: string,
  byKey: ReadonlyMap<string, MutableDecl>,
  byName: ReadonlyMap<string, MutableDecl>,
): MutableDecl | undefined {
  const kind = kindRaw?.toLowerCase();
  if (kind === "function") {
    const fnMatch = /^(?<name>[^(]+)\((?<args>[^)]*)\)$/u.exec(
      targetRaw.trim(),
    );
    if (fnMatch?.groups !== undefined) {
      const { schema, name } = splitQualified(fnMatch.groups["name"] ?? "");
      const sig = normalizeArgTypes(fnMatch.groups["args"] ?? "");
      const exact = byKey.get(
        identityKey({
          kind: "function",
          ...(schema === undefined ? {} : { schema }),
          name,
          signature: sig,
        }),
      );
      if (exact !== undefined) {
        return exact;
      }
      return byName.get(
        `function:${schema === undefined ? name : `${schema}.${name}`}`,
      );
    }
  }
  const { schema, name } = splitQualified(targetRaw);
  if (kind === "schema") {
    return byKey.get(`schema:${name}`);
  }
  const qualified = schema === undefined ? name : `${schema}.${name}`;
  return (
    byKey.get(`table:${qualified}`) ??
    byKey.get(`view:${qualified}`) ??
    byName.get(`table:${qualified}`) ??
    byName.get(`view:${qualified}`)
  );
}

/**
 * Parses SQL into structured declarations carrying object identity,
 * dependencies, owner (`permdock` or `external`), attached grants, and
 * separated migration upgrades.
 */
export function parseSqlDeclarations(
  sql: string,
  options: ParseDeclarationsOptions = {},
): DeclarativeDocument {
  const ranges = statementRanges(sql);
  const ownedTables = new Set<string>(options.ownedTables ?? []);

  // First pass: discover tables created in this document.
  for (const range of ranges) {
    const tableMatch = CREATE_TABLE.exec(range.text)?.groups;
    if (tableMatch?.["name"] !== undefined) {
      ownedTables.add(qualifiedTableKey(tableMatch["name"]));
    }
  }

  const header: string[] = [];
  const declarations: MutableDecl[] = [];
  const upgrades: string[] = [];
  const byKey = new Map<string, MutableDecl>();
  const byName = new Map<string, MutableDecl>();
  const tableByQualified = new Map<string, MutableDecl>();

  let prevEnd = 0;
  for (const [index, range] of ranges.entries()) {
    const rawStmt = sql.slice(range.start, range.end).trim();
    const prefix = sql.slice(prevEnd, range.start);
    prevEnd = range.end;
    const extracted = extractLeadingComments(prefix);
    if (index === 0 && extracted.header !== undefined) {
      header.push(...extracted.header);
    }
    const comments = [...extracted.leading];

    if (DROP_MIGRATION.test(range.text)) {
      upgrades.push(rawStmt);
      continue;
    }

    const addCol = ALTER_ADD_COLUMN.exec(range.text)?.groups;
    if (addCol?.["table"] !== undefined && addCol["def"] !== undefined) {
      const tableKey = qualifiedTableKey(addCol["table"]);
      const ownerDecl = tableByQualified.get(tableKey);
      if (ownerDecl !== undefined) {
        ownerDecl.sql = foldIntoCreateTable(ownerDecl.sql, addCol["def"]);
        ownerDecl.upgradeSql.push(rawStmt);
        upgrades.push(rawStmt);
        continue;
      }
    }

    const dropCon = ALTER_DROP_CONSTRAINT.exec(range.text)?.groups;
    if (dropCon?.["table"] !== undefined) {
      const tableKey = qualifiedTableKey(dropCon["table"]);
      const ownerDecl = tableByQualified.get(tableKey);
      if (ownerDecl !== undefined) {
        ownerDecl.upgradeSql.push(rawStmt);
        upgrades.push(rawStmt);
        continue;
      }
    }

    const addCon = ALTER_ADD_CONSTRAINT.exec(range.text)?.groups;
    if (
      addCon?.["table"] !== undefined &&
      addCon["name"] !== undefined &&
      addCon["def"] !== undefined
    ) {
      const tableKey = qualifiedTableKey(addCon["table"]);
      const ownerDecl = tableByQualified.get(tableKey);
      if (ownerDecl !== undefined) {
        ownerDecl.sql = foldIntoCreateTable(
          ownerDecl.sql,
          `constraint ${addCon["name"]} ${addCon["def"]}`,
        );
        ownerDecl.upgradeSql.push(rawStmt);
        upgrades.push(rawStmt);
        continue;
      }
    }

    const rlsMatch = ALTER_RLS.exec(range.text)?.groups;
    if (rlsMatch?.["table"] !== undefined) {
      const tableKey = qualifiedTableKey(rlsMatch["table"]);
      const ownerDecl = tableByQualified.get(tableKey);
      if (ownerDecl !== undefined) {
        ownerDecl.rlsStatements.push(rawStmt);
        continue;
      }
      const { schema, name } = splitQualified(rlsMatch["table"]);
      const id: SqlObjectIdentity = {
        kind: "rls",
        ...(schema === undefined ? {} : { schema }),
        name,
      };
      const key = `${identityKey(id)}:${String(declarations.length)}`;
      declarations.push({
        id,
        key,
        owner: "external",
        dependencies: new Set([`table:${tableKey}`]),
        grants: [],
        comments,
        sql: rawStmt,
        rlsStatements: [],
        upgradeSql: [],
      });
      continue;
    }

    const grantMatch = GRANT_REVOKE.exec(range.text)?.groups;
    if (grantMatch?.["target"] !== undefined) {
      const targetDecl = findGrantTarget(
        grantMatch["kind"],
        grantMatch["target"],
        byKey,
        byName,
      );
      if (targetDecl !== undefined) {
        targetDecl.grants.push(rawStmt);
        continue;
      }
      const { schema, name } = splitQualified(grantMatch["target"]);
      const id: SqlObjectIdentity = {
        kind: "grant",
        ...(schema === undefined ? {} : { schema }),
        name,
      };
      declarations.push({
        id,
        key: `${identityKey(id)}:${String(declarations.length)}`,
        owner: "external",
        dependencies: new Set(),
        grants: [rawStmt],
        comments,
        sql: "",
        rlsStatements: [],
        upgradeSql: [],
      });
      continue;
    }

    const decl = classifyDeclaration(
      rawStmt,
      range.text,
      comments,
      ownedTables,
    );
    declarations.push(decl);
    byKey.set(decl.key, decl);
    if (decl.id.kind === "function") {
      const qual =
        decl.id.schema === undefined
          ? decl.id.name
          : `${decl.id.schema}.${decl.id.name}`;
      byName.set(`function:${qual}`, decl);
    } else if (decl.id.kind === "table" || decl.id.kind === "view") {
      const qual =
        decl.id.schema === undefined
          ? decl.id.name
          : `${decl.id.schema}.${decl.id.name}`;
      byName.set(`${decl.id.kind}:${qual}`, decl);
      if (decl.id.kind === "table") {
        tableByQualified.set(
          `${decl.id.schema ?? "public"}.${decl.id.name}`,
          decl,
        );
      }
    }
  }

  // If the file had only comments and no statements, preserve them as header.
  if (ranges.length === 0 && sql.trim() !== "") {
    header.push(
      ...sql
        .split("\n")
        .map((line) => line.trimEnd())
        .filter((line) => line.trim().startsWith("--")),
    );
  }

  // Second pass: resolve cross-declaration dependencies (functions, views, tables).
  resolveBodyDependencies(declarations);

  const finalized: SqlDeclaration[] = declarations.map((decl) => ({
    id: decl.id,
    key: decl.key,
    owner: decl.owner,
    dependencies: [...decl.dependencies].toSorted(),
    grants: decl.grants,
    comments: decl.comments,
    sql: decl.sql,
    ...(decl.rlsStatements.length === 0
      ? {}
      : { rlsStatements: decl.rlsStatements }),
    ...(decl.upgradeSql.length === 0 ? {} : { upgradeSql: decl.upgradeSql }),
  }));

  return {
    header,
    declarations: finalized,
    upgrades,
    externalExtensions: finalized.filter((decl) => decl.owner === "external"),
  };
}

function classifyDeclaration(
  rawStmt: string,
  cleanText: string,
  comments: string[],
  ownedTables: ReadonlySet<string>,
): MutableDecl {
  const normalized = normalizeDeclarativeStatement(rawStmt);

  const schemaMatch = CREATE_SCHEMA.exec(cleanText)?.groups;
  if (schemaMatch?.["name"] !== undefined) {
    const id: SqlObjectIdentity = {
      kind: "schema",
      name: unquote(schemaMatch["name"]),
    };
    return makeDecl(id, "permdock", [], comments, normalized);
  }

  const extMatch = CREATE_EXTENSION.exec(cleanText)?.groups;
  if (extMatch?.["name"] !== undefined) {
    const id: SqlObjectIdentity = {
      kind: "extension",
      name: unquote(extMatch["name"]),
    };
    return makeDecl(id, "permdock", [], comments, normalized);
  }

  const typeMatch = CREATE_TYPE.exec(cleanText)?.groups;
  if (typeMatch?.["name"] !== undefined) {
    const { schema, name } = splitQualified(typeMatch["name"]);
    const id: SqlObjectIdentity = {
      kind: "type",
      ...(schema === undefined ? {} : { schema }),
      name,
    };
    const deps = schema === undefined ? [] : [`schema:${schema}`];
    return makeDecl(id, "permdock", deps, comments, normalized);
  }

  const tableMatch = CREATE_TABLE.exec(cleanText)?.groups;
  if (tableMatch?.["name"] !== undefined) {
    const { schema, name } = splitQualified(tableMatch["name"]);
    const id: SqlObjectIdentity = {
      kind: "table",
      ...(schema === undefined ? {} : { schema }),
      name,
    };
    const deps = schema === undefined ? [] : [`schema:${schema}`];
    return makeDecl(id, "permdock", deps, comments, normalized);
  }

  const viewMatch = CREATE_VIEW.exec(cleanText)?.groups;
  if (viewMatch?.["name"] !== undefined) {
    const { schema, name } = splitQualified(viewMatch["name"]);
    const id: SqlObjectIdentity = {
      kind: "view",
      ...(schema === undefined ? {} : { schema }),
      name,
    };
    const deps = schema === undefined ? [] : [`schema:${schema}`];
    return makeDecl(id, "permdock", deps, comments, normalized);
  }

  const fnMatch = CREATE_FUNCTION.exec(cleanText)?.groups;
  if (fnMatch?.["name"] !== undefined) {
    const { schema, name } = splitQualified(fnMatch["name"]);
    const id: SqlObjectIdentity = {
      kind: "function",
      ...(schema === undefined ? {} : { schema }),
      name,
      signature: normalizeArgTypes(fnMatch["args"] ?? ""),
    };
    const deps = schema === undefined ? [] : [`schema:${schema}`];
    return makeDecl(id, "permdock", deps, comments, normalized);
  }

  const indexMatch = CREATE_INDEX.exec(cleanText)?.groups;
  if (indexMatch?.["name"] !== undefined && indexMatch["table"] !== undefined) {
    const tableKey = qualifiedTableKey(indexMatch["table"]);
    const id: SqlObjectIdentity = {
      kind: "index",
      table: tableKey,
      name: unquote(indexMatch["name"]),
    };
    const owner: SqlObjectOwner = ownedTables.has(tableKey)
      ? "permdock"
      : "external";
    return makeDecl(id, owner, [`table:${tableKey}`], comments, normalized);
  }

  const policyMatch = CREATE_POLICY.exec(cleanText)?.groups;
  if (
    policyMatch?.["name"] !== undefined &&
    policyMatch["table"] !== undefined
  ) {
    const tableKey = qualifiedTableKey(policyMatch["table"]);
    const id: SqlObjectIdentity = {
      kind: "policy",
      table: tableKey,
      name: unquote(policyMatch["name"]),
    };
    const owner: SqlObjectOwner = ownedTables.has(tableKey)
      ? "permdock"
      : "external";
    return makeDecl(id, owner, [`table:${tableKey}`], comments, normalized);
  }

  const constraintTriggerMatch =
    CREATE_CONSTRAINT_TRIGGER.exec(cleanText)?.groups;
  if (
    constraintTriggerMatch?.["name"] !== undefined &&
    constraintTriggerMatch["table"] !== undefined
  ) {
    const tableKey = qualifiedTableKey(constraintTriggerMatch["table"]);
    const id: SqlObjectIdentity = {
      kind: "constraint-trigger",
      table: tableKey,
      name: unquote(constraintTriggerMatch["name"]),
    };
    const deps = [`table:${tableKey}`];
    const fn = EXECUTE_FN.exec(cleanText)?.groups?.["name"];
    if (fn !== undefined) {
      const { schema, name } = splitQualified(fn);
      deps.push(
        `function:${schema === undefined ? name : `${schema}.${name}`}`,
      );
    }
    const owner: SqlObjectOwner = ownedTables.has(tableKey)
      ? "permdock"
      : "external";
    return makeDecl(id, owner, deps, comments, normalized);
  }

  const triggerMatch = CREATE_TRIGGER.exec(cleanText)?.groups;
  if (
    triggerMatch?.["name"] !== undefined &&
    triggerMatch["table"] !== undefined
  ) {
    const tableKey = qualifiedTableKey(triggerMatch["table"]);
    const id: SqlObjectIdentity = {
      kind: "trigger",
      table: tableKey,
      name: unquote(triggerMatch["name"]),
    };
    const deps = [`table:${tableKey}`];
    const fn = EXECUTE_FN.exec(cleanText)?.groups?.["name"];
    if (fn !== undefined) {
      const { schema, name } = splitQualified(fn);
      deps.push(
        `function:${schema === undefined ? name : `${schema}.${name}`}`,
      );
    }
    const owner: SqlObjectOwner = ownedTables.has(tableKey)
      ? "permdock"
      : "external";
    return makeDecl(id, owner, deps, comments, normalized);
  }

  const id: SqlObjectIdentity = {
    kind: "other",
    name: cleanText.slice(0, 48).replaceAll(/\s+/gu, " "),
  };
  return makeDecl(id, "permdock", [], comments, normalized);
}

function makeDecl(
  id: SqlObjectIdentity,
  owner: SqlObjectOwner,
  deps: readonly string[],
  comments: string[],
  sql: string,
): MutableDecl {
  return {
    id,
    key: identityKey(id),
    owner,
    dependencies: new Set(deps),
    grants: [],
    comments,
    sql,
    rlsStatements: [],
    upgradeSql: [],
  };
}

function resolveBodyDependencies(declarations: readonly MutableDecl[]): void {
  const referable = declarations.filter(
    (decl) =>
      decl.id.kind === "function" ||
      decl.id.kind === "table" ||
      decl.id.kind === "view" ||
      decl.id.kind === "type",
  );
  for (const decl of declarations) {
    if (decl.sql === "") {
      continue;
    }
    const lower = decl.sql.toLowerCase();
    for (const target of referable) {
      if (target.key === decl.key) {
        continue;
      }
      const name = target.id.name;
      if (!lower.includes(name)) {
        continue;
      }
      const pattern =
        target.id.kind === "function"
          ? new RegExp(`\\b${escapeRegex(name)}\\s*\\(`, "iu")
          : new RegExp(`\\b${escapeRegex(name)}\\b`, "iu");
      if (pattern.test(decl.sql)) {
        decl.dependencies.add(target.key);
      }
    }
  }
}

function escapeRegex(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function renderOneDeclaration(decl: SqlDeclaration): string {
  const lines: string[] = [...decl.comments];
  if (decl.sql !== "") {
    lines.push(decl.sql);
  }
  if (decl.rlsStatements !== undefined) {
    lines.push(...decl.rlsStatements);
  }
  lines.push(...decl.grants);
  return lines.join("\n");
}

/**
 * Renders desired-state declarative SQL from a parsed
 * {@link DeclarativeDocument}. By default renders every declaration
 * (PermDock-owned and external extensions); pass `includeExternal: false` to
 * omit extensions on externally owned tables.
 */
export function renderDeclarative(
  doc: DeclarativeDocument,
  options: { readonly includeExternal?: boolean } = {},
): string {
  const includeExternal = options.includeExternal ?? true;
  const items = includeExternal
    ? doc.declarations
    : doc.declarations.filter((decl) => decl.owner === "permdock");
  const blocks: string[] = [];
  if (doc.header.length > 0) {
    blocks.push(doc.header.join("\n"));
  }
  for (const decl of items) {
    const rendered = renderOneDeclaration(decl);
    if (rendered !== "") {
      blocks.push(rendered);
    }
  }
  return blocks.length === 0 ? "" : `${blocks.join("\n\n")}\n`;
}

/**
 * Renders migration-only upgrade operations (drops, idempotent
 * column/constraint alters) separately from desired-state declarations.
 */
export function renderUpgradeSql(doc: DeclarativeDocument): string {
  return doc.upgrades.length === 0 ? "" : `${doc.upgrades.join("\n")}\n`;
}

/**
 * A migration's SQL as a declarative schema file: parses statements into
 * structured declarations carrying object identity, dependencies, owner and
 * grants, folds table-upgrade alters into `create table`, drops migration-only
 * `drop ... if exists` statements, and renders desired-state SQL for pg-delta.
 */
export function declarativeSql(sql: string): string {
  if (sql.trim() === "") {
    return sql;
  }
  return renderDeclarative(parseSqlDeclarations(sql));
}
