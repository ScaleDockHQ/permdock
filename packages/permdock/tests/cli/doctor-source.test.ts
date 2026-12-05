import { describe, expect, it } from "vitest";

import type {
  DoctorFinding,
  DoctorSource,
} from "../../src/cli/shared/doctor-types.ts";

import {
  pd007,
  pd008,
  pd010,
  pd011,
  pd013,
  pd036,
  pd038,
  pd041,
  pd057,
} from "../../src/cli/doctor/source-readers.ts";
import {
  isClientSource,
  pd001,
  pd014,
  pd015,
} from "../../src/cli/doctor/source.ts";

function src(file: string, text: string): DoctorSource {
  return { file, text };
}

function messages(findings: readonly DoctorFinding[]): readonly string[] {
  return findings.map((item) => item.message);
}

describe(isClientSource, () => {
  it.each([
    [src("a.ts", "'use client'\n"), true],
    [src("a.ts", '"use client"\n'), true],
    [src("a.client.ts", ""), true],
    [src("entry.ts", ""), true],
    [src("server.ts", "'use server'\n"), false],
  ])("%o is client: %s", (source, expected) => {
    expect(isClientSource(source, new Set(["entry.ts"]))).toBe(expected);
  });
});

describe("PD001 server imports in client entries", () => {
  it("names each server specifier a client file imports, in either quote", () => {
    const findings = pd001([
      src(
        "a.client.ts",
        `import 'permdock/jwt'\nimport x from "permdock/mcp"\n`,
      ),
      src("server.ts", `import 'permdock/jwt'\n`),
      src("b.client.ts", `import 'permdock/react'\n`),
    ]);
    expect(messages(findings)).toStrictEqual([
      "a.client.ts imports permdock/jwt",
      "a.client.ts imports permdock/mcp",
    ]);
  });
});

describe("PD007 validate never next to an adapter", () => {
  it("needs both the mode and an adapter import", () => {
    const never = src("policy.ts", `export const o = { validate: "never" }\n`);
    const adapter = src("app.ts", `import 'permdock/express'\n`);
    expect(pd007([never, adapter])).toHaveLength(1);
    expect(pd007([never])).toStrictEqual([]);
    expect(pd007([adapter])).toStrictEqual([]);
  });
});

describe("PD008 reserved export names", () => {
  it("flags dock, ability and $ members only in files that mention permdock", () => {
    expect(
      messages(
        pd008([
          src(
            "a.ts",
            `import 'permdock'\nexport function ability() {}\nexport type $Infer = 1\n`,
          ),
          src("b.ts", `export const dock = 1\n`),
          src("c.ts", `import 'permdock'\nexport const docker = 1\n`),
        ]),
      ),
    ).toStrictEqual([
      "a.ts exports a reserved name (dock or ability)",
      "a.ts exports a $ prefixed member",
    ]);
  });
});

describe("PD010 untrusted claims", () => {
  it("flags each untrusted claim next to roles or tenant, outside comments", () => {
    expect(
      messages(
        pd010([
          src("a.ts", "export const r = claims.unsafeMetadata.roles;\n"),
          src(
            "b.ts",
            "export const t = claims.clientMetadata;\nexport const tenant = 1;\n",
          ),
          src("c.ts", "/* user_metadata.roles */\nexport const x = 1;\n"),
          src("d.ts", "export const name = claims.preferred_username;\n"),
        ]),
      ),
    ).toStrictEqual([
      "a.ts reads roles or tenant from unsafeMetadata",
      "b.ts reads roles or tenant from clientMetadata",
    ]);
  });
});

describe("PD011 optional issuer tenant", () => {
  it("flags the hd claim and a Google issuer read as tenant", () => {
    expect(
      messages(
        pd011([
          src("a.ts", `export const o = { tenant: 'hd' }\n`),
          src("b.ts", `export const o = { "tenant": "hd" }\n`),
          src(
            "c.ts",
            `const issuer = 'https://accounts.google.com';\nexport const tenant = claims.org;\n`,
          ),
          src("d.ts", `const issuer = 'https://accounts.google.com';\n`),
          src("e.ts", `export const o = { tenant: 'org_id' }\n`),
        ]),
      ),
    ).toStrictEqual([
      "a.ts reads tenant from an optional issuer claim",
      "b.ts reads tenant from an optional issuer claim",
      "c.ts reads tenant from an optional issuer claim",
    ]);
  });
});

describe("PD013 algorithms", () => {
  it("warns on EdDSA, errors on none, and accepts Ed25519", () => {
    const findings = pd013([
      src("a.ts", `export const o = { algorithms: ['EdDSA'] };`),
      src("b.ts", `export const o = { algorithms: ["none"] };`),
      src("c.ts", `export const o = { algorithms: ['Ed25519'] };`),
    ]);
    expect(findings.map((item) => [item.severity, item.message])).toStrictEqual(
      [
        ["warning", "a.ts lists polymorphic EdDSA"],
        ["error", "b.ts allows alg none"],
      ],
    );
  });
});

describe("PD014 discovery and jwks", () => {
  const verifier = (options: string): string =>
    `import { joseTokenVerifier } from "permdock/jwt";\nexport const v = joseTokenVerifier(${options});`;

  it.each([
    [verifier(`{ discovery: 'https://issuer.example' }`), []],
    [
      verifier(`{ discovery: 'https://i.example', jwks: { keys: [] } }`),
      ["a.ts sets discovery together with jwks or issuer"],
    ],
    [
      verifier(
        `{ discovery: 'https://i.example', issuer: 'https://i.example' }`,
      ),
      ["a.ts sets discovery together with jwks or issuer"],
    ],
    [verifier(`{ jwks: { keys: [] } }`), ["a.ts sets jwks without issuer"]],
    [verifier(`{ jwks: { keys: [] }, issuer: 'https://i' }`), []],
    [verifier(`{ jwks: url, issuer }`), []],
    [verifier(`{ discovery: 1 }`), []],
    [
      verifier(`{ discovery: "http://i.example" }`),
      ["a.ts uses a plain-HTTP discovery URL"],
    ],
    [
      verifier("{ discovery: `http://i.example` }"),
      ["a.ts uses a plain-HTTP discovery URL"],
    ],
  ])("%s", (text, expected) => {
    expect(messages(pd014([src("a.ts", text)]))).toStrictEqual(expected);
  });

  it("reads nested options, a named const, a namespace import and a cast", () => {
    expect(
      messages(
        pd014([
          src(
            "a.ts",
            `import * as jwt from "permdock/jwt";\nconst options = { jwks: { keys: [] } } as const;\nexport const r = jwt.subjectFromJwt(options);`,
          ),
          src(
            "b.ts",
            `import { createPermDock } from "permdock/server";\nexport const p = createPermDock(policy, { verifier: { jwks: url } });`,
          ),
        ]),
      ),
    ).toStrictEqual([
      "a.ts sets jwks without issuer",
      "b.ts sets jwks without issuer",
    ]);
  });

  it("skips the Standard Webhooks jwks of the webhook verifiers", () => {
    expect(
      messages(
        pd014([
          src(
            "a.ts",
            `import { cloudApprovalWaiter, verifyWebhook } from "permdock/cloud";\nimport { webhookVerifier as verifier } from "permdock/server";\nexport const w = cloudApprovalWaiter({ store, jwks: url, replay });\nexport const v = verifyWebhook(request, { jwks: url, replay });\nexport const x = verifier({ jwks: url, replay });`,
          ),
        ]),
      ),
    ).toStrictEqual([]);
  });

  it("reads quoted keys and skips spread, computed and non-string keys", () => {
    expect(
      messages(
        pd014([
          src(
            "a.ts",
            `import verify, { type Options, subjectFromJwt } from "permdock/jwt";\nexport const a = subjectFromJwt(({ ...base, [key]: 1, 2: 3, "jwks": url }) satisfies Options);\nexport const b = verify({ discovery: issuerUrl });`,
          ),
          src(
            "b.ts",
            `import type { joseTokenVerifier } from "permdock/jwt";\nexport const c = joseTokenVerifier({ jwks: url });`,
          ),
          src(
            "c.ts",
            `import { type joseTokenVerifier } from "permdock/jwt";\nexport const c = joseTokenVerifier({ jwks: url });`,
          ),
        ]),
      ),
    ).toStrictEqual(["a.ts sets jwks without issuer"]);
  });

  it("ignores objects that never reach a PermDock call", () => {
    expect(
      messages(
        pd014([
          src("a.ts", `export const o = { jwks: { keys: [] } }`),
          src(
            "b.ts",
            `import { createClient } from "@supabase/server";\nimport { can } from "permdock";\nexport const env = { url, jwks: process.env.JWKS };\ncreateClient({ jwks: url });\nvoid can;`,
          ),
          src(
            "c.ts",
            `import type { JoseTokenVerifierOptions } from "permdock/jwt";\nconst options: JoseTokenVerifierOptions = { jwks: url };\nfetchKeys(options);`,
          ),
          src("d.ts", `import { x } from "permdock"; x({ discovery: `),
        ]),
      ),
    ).toStrictEqual([]);
  });
});

describe("PD015 id tokens on an API resolver", () => {
  it("warns on accept id-token only", () => {
    expect(
      messages(
        pd015([
          src("a.ts", `accept: "id-token"`),
          src("b.ts", `accept: 'access-token'`),
        ]),
      ),
    ).toStrictEqual([
      "a.ts accepts id-token on what looks like an API resolver",
    ]);
  });
});

describe("PD038 tenant claim", () => {
  const run = (text: string): readonly string[] =>
    messages(pd038([src("s.ts", text)], "org_id", "tenant_id"));

  it("reads quoted tenant options, the fallback and skips what it cannot read", () => {
    expect(run(`subjectFromSupabase(claims)`)).toStrictEqual([
      "s.ts:1 reads the tenant from 'tenant_id', but rls.tenantClaim is 'org_id'",
    ]);
    expect(
      run(`subjectFromSupabase(claims, {
claims: {
roles: 'r',
},
})`),
    ).toHaveLength(1);
    expect(
      run(`subjectFromSupabase(claims, {
claims: {
tenant: 'org_id',
},
})`),
    ).toStrictEqual([]);
    expect(
      run(`subjectFromSupabase(claims, {
claims: {
tenant: claim,
},
})`),
    ).toStrictEqual([]);
    expect(run(`subjectFromSupabase(claims, options)`)).toStrictEqual([]);
    expect(run(`subjectFromSupabase(claims, { tenant: 'x'`)).toStrictEqual([]);
    expect(
      run(`subjectFromSupabase(f('a\\'b', [1, 2]), { tenant: "team_id" })`),
    ).toStrictEqual([
      "s.ts:1 reads the tenant from 'team_id', but rls.tenantClaim is 'org_id'",
    ]);
  });
});

describe("PD057 anonymous sign-ins", () => {
  const run = (text: string): readonly string[] =>
    messages(pd057([src("s.ts", text)]));

  it("warns on a subject call without anonymousSignIns: 'deny' and skips options it cannot read", () => {
    expect(run(`subjectFromSupabase(claims)`)).toStrictEqual([
      "s.ts:1 maps anonymous sign-ins as users, but rls.anonymousSignIns is 'deny'",
    ]);
    expect(
      run(`subjectFromSupabaseSession(session, {
claims: {
tenant: 'org_id',
},
})`),
    ).toHaveLength(1);
    expect(
      run(`subjectFromSupabaseSession(session, { anonymousSignIns: "deny" })`),
    ).toStrictEqual([]);
    expect(
      run(
        `subjectFromSupabase(claims, { roles: 'r', anonymousSignIns: 'deny' })`,
      ),
    ).toStrictEqual([]);
    expect(run(`subjectFromSupabase(claims, options)`)).toStrictEqual([]);
    expect(run(`subjectFromSupabase(claims, { tenant: 'x'`)).toStrictEqual([]);
  });
});

describe("PD041 HS256 capability tokens", () => {
  it("reads a call whose name is spelled with an escape", () => {
    expect(
      pd041([
        src("l.ts", String.raw`exchangeCap\u0061bility(s, { alg: "HS256" })`),
      ]),
    ).toHaveLength(1);
  });

  it("warns on HS256 only", () => {
    expect(
      messages(
        pd041([
          src(
            "l.ts",
            `exchangeCapability(s, { alg: "HS256" })\nexchangeCapability(s)\nexchangeCapability(s, { alg: 'ES256' })\n`,
          ),
        ]),
      ),
    ).toStrictEqual([
      "l.ts:1 signs capability tokens with HS256, the project's shared JWT secret: whoever holds it can mint any user's token",
    ]);
  });
});

describe("PD036 BOLA", () => {
  it("skips files without permdock, loaders and routes without an id", () => {
    expect(
      pd036([src("a.ts", `app.get('/posts/:id', protect(p.read), h);\n`)]),
    ).toStrictEqual([]);
    expect(
      pd036([
        src(
          "b.ts",
          `import 'permdock/hono';\napp.get('/posts', protect(p.list), h);\napp.get('/posts/:id', protect(p.read, load), h);\napp.post('/chats/:id', protect(null), h);\n`,
        ),
      ]),
    ).toStrictEqual([]);
    expect(
      messages(
        pd036([
          src(
            "c.ts",
            `import 'permdock/hono';\napp.get(\`/orgs/{orgId}/posts\`, protect(p.list), h);\n`,
          ),
        ]),
      ),
    ).toStrictEqual([
      "c.ts:2 protects /orgs/{orgId}/posts with p.list and no row loader, so the check never sees the row the id names (BOLA, OWASP API1)",
    ]);
  });
});

describe("source readers read code, not comments or strings", () => {
  it("PD007 needs a validate property and an adapter import", () => {
    const adapter = src("app.ts", `import 'permdock/express'\n`);
    expect(
      pd007([
        src("a.ts", `// validate: "never"\nexport const x = 1;\n`),
        adapter,
      ]),
    ).toStrictEqual([]);
    expect(
      pd007([
        src("policy.ts", `export const o = { validate: "never" }\n`),
        src("b.ts", `export const doc = "permdock/express";\n`),
      ]),
    ).toStrictEqual([]);
  });

  it("PD008 reads export names, not a comment", () => {
    expect(
      pd008([src("a.ts", `import 'permdock'\n// export const dock = 1\n`)]),
    ).toStrictEqual([]);
    expect(
      pd008([
        src(
          "b.ts",
          `import 'permdock'\nconst x = 1;\nexport { x as ability };\n`,
        ),
      ]).map((item) => item.message),
    ).toStrictEqual(["b.ts exports a reserved name (dock or ability)"]);
  });

  it("PD010 skips a claim named only in a string", () => {
    expect(
      pd010([src("a.ts", `export const doc = "user_metadata holds roles";\n`)]),
    ).toStrictEqual([]);
  });

  it("PD011 skips a tenant named only in a comment", () => {
    expect(
      pd011([
        src(
          "a.ts",
          `// the tenant comes from the org claim\nexport const issuer = 'https://accounts.google.com';\n`,
        ),
      ]),
    ).toStrictEqual([]);
  });

  it("PD013 reads the algorithms list, not a later none", () => {
    expect(
      pd013([
        src(
          "a.ts",
          `export const o = { algorithms: ["RS256"], mode: "none" };\n`,
        ),
      ]),
    ).toStrictEqual([]);
  });

  it("PD038, PD057 and PD041 skip a call in a string and a key in a comment", () => {
    expect(
      pd038(
        [
          src(
            "s.ts",
            `export const doc = "subjectFromSupabase(claims)";\nsubjectFromSupabase(claims, { /* tenant: 'x' */ claims: { tenant: 'org_id' } });\n`,
          ),
        ],
        "org_id",
        "tenant_id",
      ),
    ).toStrictEqual([]);
    expect(
      pd057([
        src(
          "s.ts",
          `subjectFromSupabase(claims, { anonymousSignIns: "deny" /* , anonymousSignIns: 'allow' */ });\n// subjectFromSupabase(claims)\n`,
        ),
      ]),
    ).toStrictEqual([]);
    expect(
      pd041([
        src(
          "l.ts",
          `exchangeCapability(s, { /* alg: "HS256" */ alg: "ES256" });\n`,
        ),
      ]),
    ).toStrictEqual([]);
  });

  it("PD036 skips a protect call in a comment", () => {
    expect(
      pd036([
        src(
          "b.ts",
          `import 'permdock/hono';\n// app.get('/posts/:id', protect(p.read), h);\n`,
        ),
      ]),
    ).toStrictEqual([]);
  });
});
