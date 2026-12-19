import { SignJWT, importJWK } from "jose";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { AuthEvent } from "../../src/core/event-types.ts";
import type { VercelPassportSubjectOptions } from "../../src/jwt/index.ts";

import {
  subjectFromCiOidc,
  subjectFromVercelOidc,
  subjectFromVercelPassport,
  VERCEL_PASSPORT_COOKIE,
  VERCEL_PASSPORT_HEADER,
} from "../../src/jwt/index.ts";

const PRIVATE_JWK = {
  crv: "Ed25519",
  d: "qco_Uh5slpzay2a-eC3woOxpC4DlS6aEzLtBRjrdtd4",
  x: "79ab4WR6Eb9LkefWpmh5ZlvjXg7wqVGNMwIEHQqduIQ",
  kty: "OKP",
  kid: "vercel",
  alg: "Ed25519",
} as const;

const JWKS = {
  keys: [
    {
      crv: "Ed25519",
      x: "79ab4WR6Eb9LkefWpmh5ZlvjXg7wqVGNMwIEHQqduIQ",
      kty: "OKP",
      kid: "vercel",
      alg: "Ed25519",
    },
  ],
};

const TEAM_AUDIENCE = "https://vercel.com/acme";
const PASSPORT_ISSUER = "https://passport.vercel.com/acme";
const PROJECT = "prj_7Gw5ZMBpQA8h9GF832KGp7nwbuh3";
const OWNER = "team_7Gw5ZMzpQA8h90F832KGp7nwbuh3";

async function sign(
  issuer: string,
  claims: Record<string, unknown>,
  audience = TEAM_AUDIENCE,
): Promise<string> {
  const key = await importJWK({ ...PRIVATE_JWK }, "Ed25519");
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "Ed25519", kid: "vercel", typ: "JWT" })
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(key);
}

function passportClaims(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    typ: "passport",
    sub: "owner:acme:connector:okta:principal:00u1",
    owner: "acme",
    owner_id: OWNER,
    project_id: PROJECT,
    environment: "production",
    sid: "sess_1",
    connector_id: "okta",
    external_sub: "00u1",
    email: "ada@acme.dev",
    email_verified: true,
    name: "Ada",
    groups: ["eng", "finance"],
    ...overrides,
  };
}

function recorder(): {
  readonly events: AuthEvent[];
  readonly onAuth: (event: AuthEvent) => void;
} {
  const events: AuthEvent[] = [];
  return {
    events,
    onAuth: (event) => {
      events.push(event);
    },
  };
}

const PASSPORT_OPTIONS: VercelPassportSubjectOptions = {
  team: "acme",
  projectId: PROJECT,
  environment: "production",
  jwks: JWKS,
};

describe(subjectFromVercelOidc, () => {
  it("maps a deployment token to a workload with the team and project ids", async () => {
    const token = await sign("https://oidc.vercel.com", {
      sub: "owner:acme:project:api:environment:preview",
      owner: "acme",
      owner_id: OWNER,
      project: "api",
      project_id: PROJECT,
      environment: "preview",
      user_id: "u_should_not_appear",
    });
    const subject = await subjectFromVercelOidc(token, {
      audience: TEAM_AUDIENCE,
      jwks: JWKS,
    });
    expect(subject.principal).toStrictEqual({
      id: "owner:acme:project:api:environment:preview",
      kind: "workload",
      issuer: "https://oidc.vercel.com",
      owner: OWNER,
      project: PROJECT,
      environment: "preview",
    });
  });

  it("accepts a team issuer only when it is configured", async () => {
    const token = await sign("https://oidc.vercel.com/acme", {
      sub: "owner:acme:project:api:environment:production",
    });
    const global = await subjectFromVercelOidc(token, {
      audience: TEAM_AUDIENCE,
      jwks: JWKS,
    });
    const team = await subjectFromVercelOidc(token, {
      issuer: "https://oidc.vercel.com/acme",
      audience: TEAM_AUDIENCE,
      jwks: JWKS,
    });
    expect({
      global: global.principal,
      team: team.principal?.kind,
    }).toStrictEqual({ global: null, team: "workload" });
  });

  it("refuses a Passport token, which names a person", async () => {
    const { events, onAuth } = recorder();
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const subject = await subjectFromVercelOidc(token, {
      issuer: PASSPORT_ISSUER,
      audience: TEAM_AUDIENCE,
      jwks: JWKS,
      onAuth,
    });
    expect({
      principal: subject.principal,
      events: events.map(({ source, cause }) => ({ source, cause })),
    }).toStrictEqual({
      principal: null,
      events: [{ source: "vercel-oidc", cause: "wrong-token-type" }],
    });
  });

  it("is anonymous without a token or an audience, or for a failing schema", async () => {
    const token = await sign("https://oidc.vercel.com", {
      sub: "owner:acme:project:api:environment:preview",
      project_id: PROJECT,
    });
    const results = await Promise.all([
      subjectFromVercelOidc(undefined, { audience: TEAM_AUDIENCE }),
      subjectFromVercelOidc(token, { audience: [], jwks: JWKS }),
      subjectFromVercelOidc(token, {
        audience: TEAM_AUDIENCE,
        jwks: JWKS,
        schema: z.object({ project_id: z.literal("prj_other") }),
      }),
    ]);
    expect(results.map((s) => s.principal)).toStrictEqual([null, null, null]);
  });

  it("is no longer a CI OIDC provider", async () => {
    const token = await sign("https://oidc.vercel.com", { sub: "owner:acme" });
    const subject = await subjectFromCiOidc(token, {
      // SAFETY: `vercel` left the union; a JavaScript caller can still pass it.
      provider: "vercel" as "github",
      audience: TEAM_AUDIENCE,
      jwks: JWKS,
    });
    expect(subject.principal).toBeNull();
  });
});

describe(subjectFromVercelPassport, () => {
  it("maps a Passport token from the request header to a user", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const request = new Request("https://app.acme.dev/", {
      headers: { [VERCEL_PASSPORT_HEADER]: token },
    });
    const subject = await subjectFromVercelPassport(request, {
      ...PASSPORT_OPTIONS,
      ownerId: OWNER,
      groupRoles: { eng: ["editor"], finance: ["viewer", "editor"] },
    });
    expect(subject.principal).toStrictEqual({
      id: "owner:acme:connector:okta:principal:00u1",
      kind: "user",
      issuer: PASSPORT_ISSUER,
      email: "ada@acme.dev",
      name: "Ada",
      groups: ["eng", "finance"],
      roles: ["editor", "viewer"],
      session: "sess_1",
    });
  });

  it("reads Headers or a forwarded token string, and never Authorization from a request", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const headers = new Headers({ [VERCEL_PASSPORT_HEADER]: token });
    const bearerOnly = new Request("https://api.acme.dev/", {
      headers: { authorization: `Bearer ${token}` },
    });
    const results = await Promise.all([
      subjectFromVercelPassport(headers, PASSPORT_OPTIONS),
      subjectFromVercelPassport(token, PASSPORT_OPTIONS),
      subjectFromVercelPassport(bearerOnly, PASSPORT_OPTIONS),
    ]);
    expect(results.map((s) => s.principal?.kind ?? null)).toStrictEqual([
      "user",
      "user",
      null,
    ]);
  });

  it("drops an unverified email and roles for unmapped groups", async () => {
    const token = await sign(
      PASSPORT_ISSUER,
      passportClaims({ email_verified: false, groups: ["eng", 7] }),
    );
    const subject = await subjectFromVercelPassport(token, {
      ...PASSPORT_OPTIONS,
      groupRoles: { finance: ["viewer"] },
    });
    expect(subject.principal).toStrictEqual({
      id: "owner:acme:connector:okta:principal:00u1",
      kind: "user",
      issuer: PASSPORT_ISSUER,
      name: "Ada",
      groups: ["eng"],
      session: "sess_1",
    });
  });

  it("refuses a deployment token, another project, environment, owner or team", async () => {
    const { events, onAuth } = recorder();
    const options = { ...PASSPORT_OPTIONS, ownerId: OWNER, onAuth };
    const tokens = await Promise.all([
      sign(PASSPORT_ISSUER, passportClaims({ typ: undefined })),
      sign(PASSPORT_ISSUER, passportClaims({ project_id: "prj_other" })),
      sign(PASSPORT_ISSUER, passportClaims({ environment: "preview" })),
      sign(PASSPORT_ISSUER, passportClaims({ owner_id: "team_other" })),
      sign("https://passport.vercel.com/other", passportClaims()),
    ]);
    const results = [];
    for (const token of tokens) {
      results.push((await subjectFromVercelPassport(token, options)).principal);
    }
    expect({
      results,
      causes: events.map((event) => event.cause),
      sources: [...new Set(events.map((event) => event.source))],
    }).toStrictEqual({
      results: [null, null, null, null, null],
      causes: [
        "wrong-token-type",
        "invalid-claims",
        "invalid-claims",
        "invalid-claims",
        "wrong-issuer",
      ],
      sources: ["vercel-passport"],
    });
  });

  it("is anonymous without a team, project or environment", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const results = await Promise.all([
      subjectFromVercelPassport(undefined, PASSPORT_OPTIONS),
      subjectFromVercelPassport(token, { ...PASSPORT_OPTIONS, team: "" }),
      subjectFromVercelPassport(token, { ...PASSPORT_OPTIONS, team: "a/b" }),
      subjectFromVercelPassport(token, { ...PASSPORT_OPTIONS, projectId: "" }),
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        environment: "",
      }),
    ]);
    expect(results.map((s) => s.principal)).toStrictEqual([
      null,
      null,
      null,
      null,
      null,
    ]);
  });

  it("ends a session early through sessionEnded, failing closed", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const noSid = await sign(
      PASSPORT_ISSUER,
      passportClaims({ sid: undefined }),
    );
    const results = await Promise.all([
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        sessionEnded: (sid) => sid === "sess_1",
      }),
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        sessionEnded: async () => false,
      }),
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        sessionEnded: () => {
          throw new Error("store down");
        },
      }),
      subjectFromVercelPassport(noSid, {
        ...PASSPORT_OPTIONS,
        sessionEnded: () => false,
      }),
    ]);
    expect(results.map((s) => s.principal?.kind ?? null)).toStrictEqual([
      null,
      "user",
      null,
      null,
    ]);
  });

  it("requires the audience only when one is set", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const results = await Promise.all([
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        audience: TEAM_AUDIENCE,
      }),
      subjectFromVercelPassport(token, {
        ...PASSPORT_OPTIONS,
        audience: "https://vercel.com/other",
      }),
    ]);
    expect(results.map((s) => s.principal?.kind ?? null)).toStrictEqual([
      "user",
      null,
    ]);
  });

  it("reads an explicit cookie source, reassembles chunked cookies, and keeps header default isolated", async () => {
    const token = await sign(PASSPORT_ISSUER, passportClaims());
    const partSize = Math.ceil(token.length / 3);
    const c0 = token.slice(0, partSize);
    const c1 = token.slice(partSize, partSize * 2);
    const c2 = token.slice(partSize * 2);

    const singleCookieReq = new Request("https://app.acme.dev/", {
      headers: { cookie: `other=1; ${VERCEL_PASSPORT_COOKIE}=${token}` },
    });
    const customCookieReq = new Request("https://app.acme.dev/", {
      headers: { cookie: `acme_passport=${encodeURIComponent(token)}` },
    });
    const chunkedReq = new Request("https://app.acme.dev/", {
      headers: {
        cookie: `${VERCEL_PASSPORT_COOKIE}.2=${c2}; ${VERCEL_PASSPORT_COOKIE}.0=${c0}; theme=dark; ${VERCEL_PASSPORT_COOKIE}.1=${c1}`,
      },
    });
    const gappedChunkReq = new Request("https://app.acme.dev/", {
      headers: {
        cookie: `${VERCEL_PASSPORT_COOKIE}.0=${c0}; ${VERCEL_PASSPORT_COOKIE}.2=${c2}`,
      },
    });
    const duplicateChunkReq = new Request("https://app.acme.dev/", {
      headers: {
        cookie: `${VERCEL_PASSPORT_COOKIE}.0=${c0}; ${VERCEL_PASSPORT_COOKIE}.0=${c0}; ${VERCEL_PASSPORT_COOKIE}.1=${c1}${c2}`,
      },
    });
    const headerOnlyReq = new Request("https://app.acme.dev/", {
      headers: { [VERCEL_PASSPORT_HEADER]: token },
    });

    const results = await Promise.all([
      // Default header mode ignores cookies
      subjectFromVercelPassport(singleCookieReq, PASSPORT_OPTIONS),
      // Explicit cookie mode reads single cookie
      subjectFromVercelPassport(singleCookieReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie" },
      }),
      // Explicit cookie mode with custom name
      subjectFromVercelPassport(customCookieReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie", name: "acme_passport" },
      }),
      // Chunked cookies reassembled in index order
      subjectFromVercelPassport(chunkedReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie" },
      }),
      // Gap in chunk sequence fails closed
      subjectFromVercelPassport(gappedChunkReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie" },
      }),
      // Duplicate chunk index fails closed
      subjectFromVercelPassport(duplicateChunkReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie" },
      }),
      // Cookie mode ignores header-only request
      subjectFromVercelPassport(headerOnlyReq, {
        ...PASSPORT_OPTIONS,
        source: { type: "cookie" },
      }),
    ]);

    expect(results.map((s) => s.principal?.kind ?? null)).toStrictEqual([
      null,
      "user",
      "user",
      "user",
      null,
      null,
      null,
    ]);
  });

  it("enforces all verification checks on cookie-sourced Passport tokens", async () => {
    const wrongEnv = await sign(
      PASSPORT_ISSUER,
      passportClaims({ environment: "preview" }),
    );
    const wrongTyp = await sign(
      PASSPORT_ISSUER,
      passportClaims({ typ: undefined }),
    );
    const ended = await sign(PASSPORT_ISSUER, passportClaims());

    const results = await Promise.all([
      subjectFromVercelPassport(
        new Headers({ cookie: `${VERCEL_PASSPORT_COOKIE}=${wrongEnv}` }),
        { ...PASSPORT_OPTIONS, source: { type: "cookie" } },
      ),
      subjectFromVercelPassport(
        new Headers({ cookie: `${VERCEL_PASSPORT_COOKIE}=${wrongTyp}` }),
        { ...PASSPORT_OPTIONS, source: { type: "cookie" } },
      ),
      subjectFromVercelPassport(
        new Headers({ cookie: `${VERCEL_PASSPORT_COOKIE}=${ended}` }),
        {
          ...PASSPORT_OPTIONS,
          source: { type: "cookie" },
          sessionEnded: (sid) => sid === "sess_1",
        },
      ),
    ]);
    expect(results.map((s) => s.principal)).toStrictEqual([null, null, null]);
  });
});
