import type {
  OpenApiDescribe,
  OpenApiFactory,
  OpenApiSecurityRequirement,
} from "./types.ts";

import {
  asList,
  catalogOf,
  describeOf,
  securityOf,
  securityProfileRequirementsOf,
  securitySchemesOf,
} from "./emit.ts";
import { overlayOf } from "./overlay.ts";

function extendOperation(
  operation: Readonly<Record<string, unknown>>,
  extra: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(operation)) {
    result[key] = value;
  }
  for (const [key, value] of Object.entries(extra)) {
    result[key] = value;
  }
  return result;
}

export const createPermDock: OpenApiFactory = (policy, options) => {
  return {
    securitySchemes(): Readonly<Record<string, unknown>> {
      return securitySchemesOf(policy, options);
    },
    security(permission, extra): readonly OpenApiSecurityRequirement[] {
      return securityOf(policy, options, asList(permission), extra?.anyOf);
    },
    describe(permission, extra): OpenApiDescribe {
      return describeOf(policy, options, asList(permission), extra?.anyOf);
    },
    spec(permission) {
      return (operation) =>
        extendOperation(
          operation,
          describeOf(policy, options, asList(permission)),
        );
    },
    overlay(overlayOptions): Record<string, unknown> {
      return overlayOf(policy, options, overlayOptions ?? {});
    },
    securityProfileRequirements(
      scopeSets,
    ): Readonly<Record<string, unknown>> | undefined {
      return securityProfileRequirementsOf(policy, options, scopeSets);
    },
    catalog(): Record<string, unknown> {
      return catalogOf(options);
    },
  };
};
