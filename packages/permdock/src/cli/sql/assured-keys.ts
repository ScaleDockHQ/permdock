import type { AssuranceGrantee } from "../../core/grantee.ts";

export type AssuranceRequirement = {
  readonly acr?: readonly string[];
  readonly amr?: readonly string[];
  readonly maxAge?: number;
};

function mergeAssurance(
  grantees: readonly AssuranceGrantee[],
): AssuranceRequirement | undefined {
  let acr: readonly string[] | undefined;
  const amr = new Set<string>();
  let maxAge: number | undefined;
  for (const grantee of grantees) {
    if (grantee.acr !== undefined && grantee.acr.length > 0) {
      const levels = grantee.acr;
      acr =
        acr === undefined
          ? [...new Set(levels)]
          : acr.filter((level) => levels.includes(level));
      if (acr.length === 0) {
        return undefined;
      }
    }
    for (const method of grantee.amr ?? []) {
      amr.add(method);
    }
    if (grantee.maxAge !== undefined) {
      const seconds = Math.floor(grantee.maxAge);
      maxAge = maxAge === undefined ? seconds : Math.min(maxAge, seconds);
    }
  }
  return {
    ...(acr === undefined ? {} : { acr: acr.toSorted() }),
    ...(amr.size === 0 ? {} : { amr: [...amr].toSorted() }),
    ...(maxAge === undefined ? {} : { maxAge }),
  };
}

function sameList(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): boolean {
  return (a ?? []).join("\u0000") === (b ?? []).join("\u0000");
}

function sameRequirement(
  a: AssuranceRequirement,
  b: AssuranceRequirement,
): boolean {
  return (
    sameList(a.acr, b.acr) && sameList(a.amr, b.amr) && a.maxAge === b.maxAge
  );
}

type AssuredCandidate = {
  readonly grantKey: string;
  readonly permission: string;
  readonly requirement: AssuranceRequirement | undefined;
};

function describe(requirement: AssuranceRequirement): string {
  return [
    ...(requirement.acr === undefined
      ? []
      : [`acr ${requirement.acr.join("|")}`]),
    ...(requirement.amr === undefined
      ? []
      : [`amr ${requirement.amr.join("+")}`]),
    ...(requirement.maxAge === undefined
      ? []
      : [`maxAge ${String(requirement.maxAge)}`]),
  ].join(", ");
}

function assuredKeys(
  candidates: readonly AssuredCandidate[],
  warnings: string[],
): ReadonlyMap<string, AssuranceRequirement> {
  const seen = new Map<string, AssuranceRequirement | null>();
  const eligible = new Map<string, string>();
  for (const { grantKey, permission, requirement } of candidates) {
    if (requirement !== undefined) {
      eligible.set(grantKey, permission);
    }
    const known = seen.get(grantKey);
    if (
      requirement === undefined ||
      known === null ||
      (known !== undefined && !sameRequirement(known, requirement))
    ) {
      seen.set(grantKey, null);
      continue;
    }
    seen.set(grantKey, requirement);
  }
  for (const [grantKey, permission] of eligible) {
    if (seen.get(grantKey) === null) {
      warnings.push(
        `assurance on ${permission} (${grantKey}) shares its grant key with an unconditional grant or another assurance requirement, so the helpers by permission key treat the key as conditioned and refuse it`,
      );
    }
  }
  const assured = new Map(
    [...seen].flatMap(([key, requirement]) =>
      requirement === null ? [] : [[key, requirement] as const],
    ),
  );
  const byPermission = new Map<string, Set<string>>();
  for (const [grantKey, permission] of eligible) {
    const requirement = assured.get(grantKey);
    if (requirement !== undefined) {
      byPermission.set(
        permission,
        (byPermission.get(permission) ?? new Set()).add(describe(requirement)),
      );
    }
  }
  for (const [permission, requirements] of byPermission) {
    if (requirements.size > 1) {
      warnings.push(
        `${permission} asks for different sign-in assurance per grant (${[...requirements].join("; ")}); each role gets its own requirement`,
      );
    }
  }
  return assured;
}

type AssuredEntry = {
  readonly using?: unknown;
  readonly check?: unknown;
  readonly purpose?: unknown;
  readonly item: {
    readonly assurance?: readonly AssuranceGrantee[];
    readonly plans?: readonly unknown[];
    readonly grant: {
      readonly permission: { readonly key: string };
      readonly effect: "allow" | "deny";
      readonly breakGlass?: unknown;
      readonly validity?: unknown;
      readonly requires?: unknown;
    };
  };
};

function requirementOf(
  entry: AssuredEntry,
  grantKey: string,
): AssuranceRequirement | undefined {
  const { item } = entry;
  return !grantKey.includes("@") &&
    item.grant.effect === "allow" &&
    item.grant.breakGlass === undefined &&
    item.assurance !== undefined &&
    entry.using === undefined &&
    entry.check === undefined &&
    item.grant.validity === undefined &&
    item.grant.requires === undefined &&
    entry.purpose === undefined &&
    item.plans === undefined
    ? mergeAssurance(item.assurance)
    : undefined;
}

export function assuredKeysOf(
  dialect: string,
  keys: ReadonlyMap<AssuredEntry, string>,
  conditioned: ReadonlySet<string>,
  warnings: string[],
): ReadonlyMap<string, AssuranceRequirement> {
  if (dialect !== "supabase") {
    return new Map();
  }
  return assuredKeys(
    [...keys]
      .filter(([, grantKey]) => conditioned.has(grantKey))
      .map(([entry, grantKey]) => ({
        grantKey,
        permission: entry.item.grant.permission.key,
        requirement: requirementOf(entry, grantKey),
      })),
    warnings,
  );
}
