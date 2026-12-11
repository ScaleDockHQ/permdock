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
  readonly requirement: AssuranceRequirement | undefined;
};

function assuredKeys(
  candidates: readonly AssuredCandidate[],
): ReadonlyMap<string, AssuranceRequirement> {
  const seen = new Map<string, AssuranceRequirement | null>();
  for (const { grantKey, requirement } of candidates) {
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
  return new Map(
    [...seen].flatMap(([key, requirement]) =>
      requirement === null ? [] : [[key, requirement] as const],
    ),
  );
}

type AssuredEntry = {
  readonly using?: unknown;
  readonly check?: unknown;
  readonly purpose?: unknown;
  readonly item: {
    readonly assurance?: readonly AssuranceGrantee[];
    readonly plans?: readonly unknown[];
    readonly grant: {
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
): ReadonlyMap<string, AssuranceRequirement> {
  if (dialect !== "supabase") {
    return new Map();
  }
  return assuredKeys(
    [...keys]
      .filter(([, grantKey]) => conditioned.has(grantKey))
      .map(([entry, grantKey]) => ({
        grantKey,
        requirement: requirementOf(entry, grantKey),
      })),
  );
}
