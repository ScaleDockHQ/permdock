import * as v from "valibot";

import type { JsonPath, Span } from "./json";

import { lineColumn, parseLocated, spanAt } from "./json";

/**
 * The playground's definition: the arguments of `resource`, `defineRoles`,
 * `definePolicy`, `allow` and `deny`, and of the `permdock/rls` builder and
 * presets, written as JSON. Permissions are named by key here and looked up as
 * references before any PermDock call.
 */

const NAME = /^[a-z][a-z0-9_]*$/u;
const name = v.pipe(
  v.string(),
  v.regex(
    NAME,
    "Use lower case letters, digits and underscores, starting with a letter.",
  ),
);
const field = v.pipe(
  v.string(),
  v.regex(
    /^[A-Za-z_][A-Za-z0-9_]*$/u,
    "Use letters, digits and underscores, starting with a letter or underscore.",
  ),
);
const key = v.pipe(
  v.string(),
  v.regex(
    /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/u,
    "A permission key is resource.action, such as invoice.read.",
  ),
);
const table = v.pipe(
  v.string(),
  v.regex(
    /^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/u,
    "A table is schema.table, such as public.invoices.",
  ),
);
const names = (max: number) => v.pipe(v.array(name), v.maxLength(max));

const fieldType = v.picklist([
  "string",
  "number",
  "boolean",
  "string?",
  "number?",
  "boolean?",
]);

const resourceSchema = v.strictObject({
  table: v.optional(table),
  id: v.optional(field),
  fields: v.record(field, fieldType),
  actions: v.optional(names(32)),
  collection: v.optional(names(32)),
  tenant: v.optional(v.strictObject({ field, scope: name })),
});

const roleSchema = v.strictObject({ on: v.optional(name) });

const grantSchema = v.pipe(
  v.strictObject({
    allow: v.optional(key),
    deny: v.optional(key),
    to: v.union([
      v.string(),
      v.pipe(v.array(v.string()), v.minLength(1), v.maxLength(32)),
    ]),
    where: v.optional(v.unknown()),
    check: v.optional(v.unknown()),
  }),
  v.check(
    (grant) => (grant.allow === undefined) !== (grant.deny === undefined),
    "A grant names one permission, under allow or under deny.",
  ),
);

const commandPermissions = {
  select: v.optional(key),
  insert: v.optional(key),
  update: v.optional(key),
  delete: v.optional(key),
};
const rowCommands = v.array(
  v.picklist(["select", "insert", "update", "delete"]),
);

const presetSchema = v.variant("preset", [
  v.strictObject({
    preset: v.literal("ownerOnly"),
    table,
    column: field,
    commands: v.optional(rowCommands),
  }),
  v.strictObject({
    preset: v.literal("tenantMember"),
    table,
    column: field,
    scope: v.optional(name),
    commands: v.optional(rowCommands),
  }),
  v.strictObject({
    preset: v.literal("tenantRole"),
    table,
    column: field,
    scope: v.optional(name),
    permissions: v.strictObject(commandPermissions),
  }),
  v.strictObject({
    preset: v.literal("publicReadTenantWrite"),
    table,
    column: field,
    scope: v.optional(name),
    permissions: v.strictObject({
      insert: commandPermissions.insert,
      update: commandPermissions.update,
      delete: commandPermissions.delete,
    }),
  }),
  v.strictObject({
    preset: v.literal("softDeleteTenant"),
    table,
    column: field,
    scope: v.optional(name),
    deletedAt: v.optional(field),
    permissions: v.strictObject({
      select: commandPermissions.select,
      insert: commandPermissions.insert,
      update: commandPermissions.update,
    }),
  }),
  v.strictObject({
    preset: v.literal("storageTenantFolder"),
    bucket: v.pipe(v.string(), v.minLength(1), v.maxLength(63)),
    scope: v.optional(name),
    permissions: v.strictObject(commandPermissions),
  }),
]);

/**
 * A hand-written policy. `using` and `check` are clause trees; which of them a
 * command takes is left to the `permdock/rls` builder, whose own check reports
 * a missing or extra clause.
 */
const handWrittenSchema = v.strictObject({
  name: v.string(),
  table,
  command: v.picklist(["select", "insert", "update", "delete", "all"]),
  as: v.optional(v.picklist(["permissive", "restrictive"])),
  to: v.optional(v.pipe(v.array(v.string()), v.maxLength(8))),
  using: v.optional(v.unknown()),
  check: v.optional(v.unknown()),
});

/**
 * A policy with a `preset` key is read as that preset, any other as a
 * hand-written policy, so an issue names the field at fault instead of the
 * union.
 */
const policySchema = v.lazy((input) =>
  typeof input === "object" && input !== null && "preset" in input
    ? presetSchema
    : handWrittenSchema,
);

const id = v.pipe(v.string(), v.minLength(1), v.maxLength(128));

const membershipSchema = v.strictObject({ scope: name, id, roles: names(16) });

const personaSchema = v.union([
  v.literal("anonymous"),
  v.strictObject({
    id,
    roles: v.optional(names(16)),
    /** The active tenant, the id a root-scoped role is checked in. */
    tenant: v.optional(id),
    memberships: v.optional(v.pipe(v.array(membershipSchema), v.maxLength(16))),
  }),
]);

const primitive = v.union([v.string(), v.number(), v.boolean(), v.null()]);

export const definitionSchema = v.strictObject({
  scopes: v.optional(v.record(name, v.strictObject({ key: field }))),
  resources: v.record(name, resourceSchema),
  roles: v.optional(v.record(name, roleSchema)),
  grants: v.pipe(v.array(grantSchema), v.maxLength(200)),
  /** Hand-written policies; present, the SQL is the helpers-only output. */
  policies: v.optional(v.pipe(v.array(policySchema), v.maxLength(100))),
  rls: v.optional(
    v.strictObject({
      scope: v.optional(name),
      user: v.optional(v.picklist(["auth", "permdock"])),
      idSet: v.optional(v.picklist(["array", "id-array"])),
    }),
  ),
  personas: v.record(
    v.pipe(v.string(), v.regex(NAME, "A persona name is lower case.")),
    personaSchema,
  ),
  rows: v.record(name, v.record(field, primitive)),
});

export type Definition = v.InferOutput<typeof definitionSchema>;
export type ResourceDefinition = v.InferOutput<typeof resourceSchema>;
export type GrantDefinition = v.InferOutput<typeof grantSchema>;
export type PolicyDefinition = v.InferOutput<typeof policySchema>;
export type PresetDefinition = v.InferOutput<typeof presetSchema>;
export type HandWrittenDefinition = v.InferOutput<typeof handWrittenSchema>;
export type PersonaDefinition = v.InferOutput<typeof personaSchema>;

/** Where a diagnostic comes from: the JSON text, its shape, or PermDock. */
export type DiagnosticSource = "json" | "definition" | "permdock" | "rls";

export type Diagnostic = {
  readonly source: DiagnosticSource;
  readonly message: string;
  /** The definition path, such as `grants.2.where`; empty for the whole text. */
  readonly path: string;
  readonly start: number;
  readonly end: number;
  readonly line: number;
  readonly column: number;
};

export type Locator = (
  path: JsonPath,
  source: DiagnosticSource,
  message: string,
) => Diagnostic;

/** The most problems one evaluation reports. */
const MAX_DIAGNOSTICS = 20;

function diagnostic(
  text: string,
  source: DiagnosticSource,
  message: string,
  path: JsonPath,
  span: Span,
): Diagnostic {
  const { line, column } = lineColumn(text, span.start);
  return {
    source,
    message,
    path: path.join("."),
    start: span.start,
    end: span.end,
    line,
    column,
  };
}

function issuePath(issue: v.BaseIssue<unknown>): JsonPath {
  const out: (string | number)[] = [];
  for (const item of issue.path ?? []) {
    if (typeof item.key === "string" || typeof item.key === "number") {
      out.push(item.key);
    }
  }
  return out;
}

export type ReadDefinition =
  | {
      readonly ok: true;
      readonly definition: Definition;
      readonly locate: Locator;
    }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

/**
 * Reads the definition text: JSON within the size, depth and count limits, then
 * the shape above. Every problem carries its position in `text`.
 */
export function readDefinition(text: string): ReadDefinition {
  const parsed = parseLocated(text);
  if (!parsed.ok) {
    return {
      ok: false,
      diagnostics: [diagnostic(text, "json", parsed.message, [], parsed.span)],
    };
  }
  const { spans, value } = parsed.located;
  const whole: Span = { start: 0, end: Math.min(text.length, 1) };
  const locate: Locator = (path, source, message) =>
    diagnostic(text, source, message, path, spanAt(spans, path) ?? whole);
  const checked = v.safeParse(definitionSchema, value);
  if (!checked.success) {
    return {
      ok: false,
      diagnostics: checked.issues
        .slice(0, MAX_DIAGNOSTICS)
        .map((issue) => locate(issuePath(issue), "definition", issue.message)),
    };
  }
  return { ok: true, definition: checked.output, locate };
}
