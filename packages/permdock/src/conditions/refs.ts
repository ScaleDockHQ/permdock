import type { Subject } from "../core/subject.ts";
import type { ConditionRef } from "./ast.ts";

import { freezeDeep } from "../core/freeze.ts";
import { assertSafeKey, readPath, splitPath } from "../core/paths.ts";

const REF_BRAND: unique symbol = Symbol.for("permdock.ref");

// Declared so `principal.id` stays `SubjectRef` under noUncheckedIndexedAccess;
// other fields go through the index signature, and claim names through `claim()`.
type KnownRefField =
  | "id"
  | "issuer"
  | "kind"
  | "tenant"
  | "team"
  | "roles"
  | "plans"
  | "memberships"
  | "assurance"
  | "binding"
  | "session"
  | "claims";

export type SubjectRef = ConditionRef & {
  readonly [K in KnownRefField]: SubjectRef;
} & { readonly [key: string]: SubjectRef };

function createRef(path: string): SubjectRef {
  const segments = splitPath(path);
  for (const segment of segments) {
    assertSafeKey(segment, "subject path");
  }
  const target: ConditionRef = freezeDeep({ ref: path });
  // SAFETY: the get trap below answers every other string key with a nested SubjectRef.
  const proxy: SubjectRef = new Proxy(target as SubjectRef, {
    get(object, property, receiver): unknown {
      if (property === "ref" || property === REF_BRAND) {
        return Reflect.get(
          object,
          property === REF_BRAND ? "ref" : property,
          receiver,
        );
      }
      if (
        property === "toJSON" ||
        property === "valueOf" ||
        property === Symbol.toStringTag
      ) {
        return undefined;
      }
      if (typeof property !== "string") {
        return undefined;
      }
      assertSafeKey(property, "subject path");
      return createRef(`${path}.${property}`);
    },
    getOwnPropertyDescriptor(object, property): PropertyDescriptor | undefined {
      if (property === "ref") {
        return Reflect.getOwnPropertyDescriptor(object, property);
      }
      return undefined;
    },
    ownKeys(): (string | symbol)[] {
      return ["ref"];
    },
  });
  return proxy;
}

export const principal: SubjectRef = createRef("principal");
export const context: SubjectRef = createRef("context");

export type TenantRef = SubjectRef & { readonly settings: SubjectRef };

// SAFETY: createRef returns a Proxy whose `.settings.<key>` produces `{ ref: "tenant.settings.<key>" }`.
export const tenant: TenantRef = createRef("tenant") as TenantRef;

/**
 * `principal.claims.<path>` for a dot path such as `team_ids` or
 * `attrs.region`, typed `SubjectRef` under `noUncheckedIndexedAccess` and
 * `noPropertyAccessFromIndexSignature`.
 */
export function claim(path: string): SubjectRef {
  const segments = splitPath(path);
  if (segments.length === 0) {
    throw new Error("PermDock: claim() needs a claim path");
  }
  return createRef(["principal", "claims", ...segments].join("."));
}

export function isSubjectRef(value: unknown): value is ConditionRef {
  if (
    value === null ||
    typeof value !== "object" ||
    !("ref" in value) ||
    typeof value.ref !== "string"
  ) {
    return false;
  }
  const ref = value.ref;
  return (
    ref === "principal" ||
    ref.startsWith("principal.") ||
    ref === "context" ||
    ref.startsWith("context.") ||
    ref === "tenant" ||
    ref.startsWith("tenant.")
  );
}

export function resolveConditionRef(
  ref: string,
  resolved: Subject | undefined,
): unknown {
  if (resolved === undefined) {
    return undefined;
  }
  if (ref === "principal" || ref.startsWith("principal.")) {
    const path = ref === "principal" ? "" : ref.slice("principal.".length);
    if (path === "") {
      return resolved.principal;
    }
    if (resolved.principal === null) {
      return undefined;
    }
    return readPath(resolved.principal, path);
  }
  if (ref === "context" || ref.startsWith("context.")) {
    const path = ref === "context" ? "" : ref.slice("context.".length);
    if (path === "") {
      return resolved.context;
    }
    return readPath(resolved.context, path);
  }
  if (ref.startsWith("tenant.settings.")) {
    const path = ref.slice("tenant.settings.".length);
    if (resolved.tenantSettings === undefined) {
      return undefined;
    }
    return readPath(resolved.tenantSettings, path);
  }
  return undefined;
}
