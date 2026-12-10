import type { DeniedDecision } from "../core/decision.ts";
import type { Permission } from "../core/permission-types.ts";
import type { McpAuthInfo, McpConfiguration, McpOnError } from "./types.ts";

import { annotationsFor } from "../core/permission-leaf.ts";

type Resolver = (
  authInfo: McpAuthInfo,
) => McpConfiguration | undefined | Promise<McpConfiguration | undefined>;

/**
 * What resolving the configuration answered: none applies, one does, or the
 * resolver threw and the caller must fail closed.
 */
export type ResolvedConfiguration =
  | { readonly kind: "none" }
  | { readonly kind: "applies"; readonly configuration: McpConfiguration }
  | { readonly kind: "failed" };

/** The name an error report gives when the resolver throws. */
const FAILED_NAME = "configuration";

function validShape(value: unknown): value is McpConfiguration {
  if (value === null || typeof value !== "object") {
    return false;
  }
  const name: unknown = Reflect.get(value, "name");
  const tools: unknown = Reflect.get(value, "tools");
  const editTools: unknown = Reflect.get(value, "editTools");
  return (
    typeof name === "string" &&
    name !== "" &&
    Array.isArray(tools) &&
    tools.every((tool: unknown) => typeof tool === "string") &&
    (editTools === undefined || typeof editTools === "boolean")
  );
}

/**
 * Resolves the configuration for one request from the verified auth info. A
 * resolver that throws, or answers anything but `undefined` or a
 * `McpConfiguration`, fails closed: every guarded tool is out of
 * configuration.
 */
export async function resolveConfiguration(
  resolver: Resolver | undefined,
  authInfo: McpAuthInfo | undefined,
  onError?: McpOnError,
): Promise<ResolvedConfiguration> {
  if (resolver === undefined) {
    return { kind: "none" };
  }
  try {
    const configuration: unknown = await resolver(authInfo ?? {});
    if (configuration === undefined) {
      return { kind: "none" };
    }
    if (validShape(configuration)) {
      return { kind: "applies", configuration };
    }
    throw new TypeError(
      "permdock/mcp: configuration must answer undefined or { name, tools, editTools? }",
    );
  } catch (error) {
    try {
      onError?.(error, { permission: null, name: FAILED_NAME, tenant: null });
    } catch {
      // A failing sink must not turn a failure into a throw (invariant 1).
    }
    return { kind: "failed" };
  }
}

/**
 * Whether the configuration refuses the guarded tool `tool`: it does not list
 * the tool, or a permission the tool needs is not read-only and the
 * configuration has not unblocked edit tools.
 */
export function configurationRefuses(
  resolved: ResolvedConfiguration,
  tool: string,
  permissions: readonly Permission[],
): boolean {
  switch (resolved.kind) {
    case "none":
      return false;
    case "failed":
      return true;
    case "applies": {
      const { configuration } = resolved;
      return (
        !configuration.tools.includes(tool) ||
        (configuration.editTools !== true &&
          permissions.some(
            (permission) => !annotationsFor(permission).readOnlyHint,
          ))
      );
    }
    default: {
      const exhaustive: never = resolved;
      return exhaustive;
    }
  }
}

/**
 * The permissions of a guarded entry that `editTools` gates: all of them, or
 * none for an any-of entry with a read-only alternative, which a configuration
 * without edit tools still serves through that alternative.
 */
export function editsOf(access: {
  readonly permissions: readonly Permission[];
  readonly anyOf: boolean;
}): readonly Permission[] {
  return access.anyOf &&
    access.permissions.some(
      (permission) => annotationsFor(permission).readOnlyHint,
    )
    ? []
    : access.permissions;
}

/**
 * The denial `not-in-configuration` for a tool the configuration refuses. Its
 * `detail` names the configuration, and carries `editTools: false` when the
 * configuration lists the tool but has not unblocked edit tools.
 */
export function configurationDenial(
  resolved: ResolvedConfiguration,
  tool: string,
  permission: Permission,
): DeniedDecision {
  const configuration =
    resolved.kind === "applies" ? resolved.configuration : undefined;
  const listed = configuration?.tools.includes(tool) === true;
  return {
    outcome: "denied",
    permission: permission.key,
    denials: [
      {
        role: null,
        reason: "not-in-configuration",
        ...(configuration === undefined
          ? {}
          : {
              detail: {
                configuration: configuration.name,
                ...(listed ? { editTools: false as const } : {}),
              },
            }),
      },
    ],
    alternatives: [],
  };
}
