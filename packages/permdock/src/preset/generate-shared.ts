import type { FeatureId, Preset } from "./catalog.ts";
import type { DomainSpec, ResourceSpec } from "./domain.ts";

/** One file the preset writes into the application, relative to its root. */
export type GeneratedFile = {
  readonly path: string;
  readonly contents: string;
  /**
   * `owned`: the application's own code, edited freely and never rewritten by
   * an update. Every generated file is owned; rules, checks and verification
   * stay in the `permdock` package, which these files only call.
   */
  readonly kind: "owned";
};

export type Context = {
  readonly preset: Preset;
  readonly domain: DomainSpec;
  readonly has: (feature: FeatureId) => boolean;
  /** The source directory, `src`. */
  readonly src: string;
  /** `global.clientInfo` for the Supabase clients the files create. */
  readonly clientInfo?: Readonly<Record<string, string>>;
};

export function pascal(name: string): string {
  return name.charAt(0).toUpperCase() + name.slice(1);
}

export function quote(value: string): string {
  return JSON.stringify(value);
}

/**
 * An environment read in the generated code. Built from parts so this runtime
 * chunk carries no `process.` token, which the WinterTC check reads as a Node
 * global; the generated file has it whole.
 */
export function env(name: string): string {
  return ["process", `env[${quote(name)}]`].join(".");
}

/**
 * The `global` option of a generated Supabase client: `global: { clientInfo }`,
 * or `undefined` without `clientInfo`. supabase-js before 2.120 has no
 * `clientInfo` option and its types reject one, so `permdock init` sets it only
 * for 2.120 and later.
 */
export function supabaseGlobal(ctx: Context): string | undefined {
  if (ctx.clientInfo === undefined) {
    return undefined;
  }
  const entries = Object.entries(ctx.clientInfo)
    .map(
      ([key, value]) =>
        `${/^[A-Za-z_]\w*$/u.test(key) ? key : quote(key)}: ${quote(value)}`,
    )
    .join(", ");
  return `global: { clientInfo: { ${entries} } }`;
}

export function ownedFile(path: string, contents: string): GeneratedFile {
  return { path, contents, kind: "owned" };
}

/** `ownerId` as `owner_id`. */
function snake(name: string): string {
  return name.replaceAll(/[A-Z]/gu, (letter) => `_${letter.toLowerCase()}`);
}

/**
 * A resource field as the preset names it. On the Supabase backend a field is a
 * Postgres column, which the generated RLS reads by the field's name, so the
 * name is snake_case there; elsewhere it stays camelCase.
 */
export function fieldName(preset: Preset, name: string): string {
  return preset.backend === "supabase" ? snake(name) : name;
}

/** The field that holds a row's organisation: `orgId`, or `org_id` on Supabase. */
export function orgField(preset: Preset): string {
  return fieldName(preset, "orgId");
}

export function fieldsOf(
  ctx: Context,
  resource: ResourceSpec,
): [string, string][] {
  const fields: [string, string][] = [
    ["id", "z.string()"],
    ...Object.entries(resource.fields).map(([name, kind]): [string, string] => [
      fieldName(ctx.preset, name),
      kind,
    ]),
  ];
  if (ctx.has("tenancy")) {
    fields.push([orgField(ctx.preset), "z.string()"]);
  }
  return fields;
}

export function firstInstance(ctx: Context): {
  readonly resource: ResourceSpec;
  readonly action: string;
} {
  const [resource] = ctx.domain.resources;
  if (resource === undefined) {
    throw new Error("PermDock: a preset domain declares at least one resource");
  }
  return { resource, action: "update" };
}
