import { readFileSync } from "node:fs";
import path from "node:path";
import {
  afterAll,
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import { getPermDockSync } from "../../src/core/permdock.ts";
import {
  SUPABASE_AMR,
  subjectFromSupabase,
  supabaseAssurance,
  supabaseMfa,
  supabasePasskey,
  supabaseRecentSignIn,
} from "../../src/supabase/index.ts";
import { project, removeProjects } from "../cli/doctor-kit.ts";
import { rlsGenerate } from "../cli/rls-call.ts";
import { reasonOf } from "../fixtures/decisions.ts";
import { permissions, policy, policyWith } from "../fixtures/supabase-mfa.ts";

const NOW = 1_800_000_000;

const invoice = { id: "i1", organization_id: "acme" };

function claims(extra: Record<string, unknown>): Record<string, unknown> {
  return {
    sub: "u1",
    role: "authenticated",
    session_id: "7f8e9d6c-5b4a-4321-9876-543210fedcba",
    exp: NOW + 3600,
    tenant_id: "acme",
    memberships: [{ scope: "organization", id: "acme", roles: ["member"] }],
    ...extra,
  };
}

describe(supabaseAssurance, () => {
  it("reads aal, every amr method and the latest amr timestamp", () => {
    expect(
      supabaseAssurance({
        aal: "aal2",
        amr: [
          { method: "password", timestamp: NOW - 600 },
          { method: "totp", timestamp: NOW - 30 },
        ],
      }),
    ).toStrictEqual({
      acr: "aal2",
      amr: ["mfa", "password", "totp"],
      authTime: NOW - 30,
    });
  });

  it("adds mfa only at aal2 and keeps plain string entries", () => {
    expect(
      supabaseAssurance({
        aal: "aal1",
        amr: [{ method: "passkey", timestamp: NOW }, "hwk"],
      }),
    ).toStrictEqual({ acr: "aal1", amr: ["hwk", "passkey"], authTime: NOW });
  });

  it("skips malformed entries and returns undefined with nothing to read", () => {
    expect(
      supabaseAssurance({
        amr: [null, 7, { method: "" }, { timestamp: "now" }, ""],
      }),
    ).toBeUndefined();
    expect(supabaseAssurance({})).toBeUndefined();
    expect(supabaseAssurance({ amr: "password" })).toBeUndefined();
  });

  it("fills principal.assurance in subjectFromSupabase", () => {
    const subject = subjectFromSupabase(
      claims({
        aal: "aal1",
        amr: [{ method: SUPABASE_AMR.passkey, timestamp: NOW - 10 }],
      }),
    );
    expect(subject.principal?.assurance).toStrictEqual({
      acr: "aal1",
      amr: ["passkey"],
      authTime: NOW - 10,
    });
  });
});

describe("supabaseMfa and supabasePasskey", () => {
  it("build assurance grantees", () => {
    expect(supabaseMfa()).toStrictEqual({ kind: "assurance", acr: ["aal2"] });
    expect(supabaseMfa({ maxAge: 60 })).toStrictEqual({
      kind: "assurance",
      acr: ["aal2"],
      maxAge: 60,
    });
    expect(supabasePasskey({ maxAge: 300 })).toStrictEqual({
      kind: "assurance",
      amr: ["passkey"],
      maxAge: 300,
    });
  });

  function permdockFor(extra: Record<string, unknown>) {
    return getPermDockSync(policy, subjectFromSupabase(claims(extra)));
  }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("grants update only after an MFA step", () => {
    const password = permdockFor({
      aal: "aal1",
      amr: [{ method: "password", timestamp: NOW - 60 }],
    });
    expect(password.can(permissions.invoice.read, invoice)).toBe(true);
    expect(password.can(permissions.invoice.update, invoice)).toBe(false);
    expect(reasonOf(password.decide(permissions.invoice.update, invoice))).toBe(
      "insufficient-user-authentication",
    );
    const stepped = permdockFor({
      aal: "aal2",
      amr: [
        { method: "password", timestamp: NOW - 600 },
        { method: "totp", timestamp: NOW - 60 },
      ],
    });
    expect(stepped.can(permissions.invoice.update, invoice)).toBe(true);
  });

  it("grants delete only after a recent passkey sign-in", () => {
    const fresh = permdockFor({
      aal: "aal1",
      amr: [{ method: "passkey", timestamp: NOW - 60 }],
    });
    expect(fresh.can(permissions.invoice.delete, invoice)).toBe(true);
    const stale = permdockFor({
      aal: "aal1",
      amr: [{ method: "passkey", timestamp: NOW - 600 }],
    });
    expect(stale.can(permissions.invoice.delete, invoice)).toBe(false);
    const mfa = permdockFor({
      aal: "aal2",
      amr: [{ method: "totp", timestamp: NOW - 60 }],
    });
    expect(mfa.can(permissions.invoice.delete, invoice)).toBe(false);
  });
});

describe(supabaseRecentSignIn, () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("builds an assurance grantee with only maxAge", () => {
    expect(supabaseRecentSignIn({ maxAge: 600 })).toStrictEqual({
      kind: "assurance",
      maxAge: 600,
    });
  });

  it("refuses a missing or negative maxAge", () => {
    expect(() => supabaseRecentSignIn({ maxAge: -1 })).toThrow(/maxAge/u);
    expect(() => supabaseRecentSignIn({ maxAge: Number.NaN })).toThrow(
      /maxAge/u,
    );
  });

  it("accepts any method within maxAge and refuses an older sign-in", () => {
    const recent = supabaseRecentSignIn({ maxAge: 600 });
    const session = (amr: unknown) =>
      getPermDockSync(
        policyWith(recent),
        subjectFromSupabase(claims({ aal: "aal1", amr })),
      );
    for (const method of ["password", "passkey", "otp", "magiclink"]) {
      expect(
        session([{ method, timestamp: NOW - 60 }]).can(
          permissions.invoice.update,
          invoice,
        ),
      ).toBe(true);
    }
    const stale = session([{ method: "password", timestamp: NOW - 601 }]);
    expect(stale.can(permissions.invoice.update, invoice)).toBe(false);
    expect(reasonOf(stale.decide(permissions.invoice.update, invoice))).toBe(
      "insufficient-user-authentication",
    );
    expect(session(["pwd"]).can(permissions.invoice.update, invoice)).toBe(
      false,
    );
  });
});

describe("rls generate with assurance grantees", () => {
  afterAll(removeProjects);

  const fixture = path.join(import.meta.dirname, "../fixtures/supabase-mfa.ts");

  async function generate(
    dialect: string,
  ): Promise<{ code: number; sql: string; output: string }> {
    const cwd = project({
      "permdock.config.ts": `export default ${JSON.stringify({
        permissions: fixture,
        policy: fixture,
        rls: { dialect },
      })};\n`,
    });
    const result = await rlsGenerate(["--out", "rls.sql"], { cwd });
    let sql = "";
    try {
      sql = readFileSync(path.join(cwd, "rls.sql"), "utf8");
    } catch {
      sql = "";
    }
    return { code: result.code, sql, output: result.stdout + result.stderr };
  }

  it("calls permdock_assurance_met in the policies and emits it once", async () => {
    const { code, sql, output } = await generate("supabase");
    expect({ code, output }).toMatchObject({ code: 0 });
    expect(sql).toContain(
      "permdock_assurance_met(array['aal2']::text[], null::text[], null::integer)",
    );
    expect(sql).toContain(
      "permdock_assurance_met(null::text[], array['passkey']::text[], 300)",
    );
    expect(
      sql.match(/create or replace function \S*permdock_assurance_met\(/gu),
    ).toHaveLength(1);
  });

  it("refuses an assurance grantee outside the supabase dialect", async () => {
    const { code, output } = await generate("neon");
    expect(code).not.toBe(0);
    expect(output).toContain("only in the supabase dialect");
  });
});
