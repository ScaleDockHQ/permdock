import { agentClaims, toSession } from "better-supabase/server";
import { actCases, supabaseClaimFixtures } from "better-supabase/testing";
import { describe, expect, it } from "vitest";

import { actorOf, delegationOf } from "../../src/supabase/index.ts";

type Claims = { readonly sub: string; readonly [claim: string]: unknown };

/** The actor better-supabase's own session reader takes from `claims`. */
function betterSupabaseActor(claims: Claims): unknown {
  const session = toSession({
    kind: "user",
    token: "test",
    claims,
    user: { id: claims.sub },
    source: "bearer",
    expiresAt: null,
  });
  return session.kind === "user" ? session.actor : undefined;
}

const IDENTITY = new Set(["openid", "email", "profile"]);
const agentRun = supabaseClaimFixtures.agentRun.claims;
// SAFETY: the agentRun fixture's act claim is an object, as agentClaims mints it.
const agentAct = agentRun["act"] as Readonly<Record<string, unknown>>;
const withAgent = (extra: Readonly<Record<string, unknown>>): Claims => ({
  ...agentRun,
  act: { ...agentAct, ...extra },
});

describe("act claim parity with better-supabase", () => {
  it.each(Object.entries(supabaseClaimFixtures))(
    "reads the %s fixture as better-supabase does",
    (_, fixture) => {
      const read = actorOf(fixture.claims);
      expect(read.ok).toBe(true);
      expect(read.ok && read.actor).toMatchObject(fixture.expect.actor);
      expect(betterSupabaseActor(fixture.claims)).toStrictEqual(
        fixture.expect.actor,
      );
      const scopes = fixture.expect.delegation?.scopes.filter(
        (scope) => !IDENTITY.has(scope),
      );
      expect(delegationOf(fixture.claims)?.scopes).toStrictEqual(scopes);
    },
  );

  it("defaults an agent run to read-only and no tools, as better-supabase reads it", () => {
    const claims: Claims = {
      sub: agentRun.sub,
      act: { kind: "agent", sub: "agent-7" },
    };
    const agent = { kind: "agent", id: "agent-7", tools: [], readOnly: true };
    expect(actorOf(claims)).toMatchObject({ ok: true, actor: agent });
    expect(betterSupabaseActor(claims)).toMatchObject(agent);
    expect(actorOf(withAgent({ read_only: false }))).toMatchObject({
      ok: true,
      actor: { readOnly: false },
    });
  });

  it("reads what agentClaims mints, with the tools it lists", () => {
    const minted = agentClaims(
      { sub: agentRun.sub },
      { agent: "agent-7", tools: ["search_knowledge"] },
    );
    expect(actorOf(minted)).toMatchObject({
      ok: true,
      actor: {
        kind: "agent",
        id: "agent-7",
        tools: ["search_knowledge"],
        readOnly: true,
      },
    });
    expect(
      actorOf(
        agentClaims({ sub: agentRun.sub }, { agent: "a", readOnly: false }),
      ),
    ).toMatchObject({
      ok: true,
      actor: { kind: "agent", id: "a", tools: [], readOnly: false },
    });
  });

  const KEPT_DIVERGENCES = new Set(["session_id without kind (0.5.0 support)"]);

  it.each(actCases.cases.filter((c) => !KEPT_DIVERGENCES.has(c.name)))(
    "reads the $name act case as better-supabase does",
    (actCase) => {
      const read = actorOf({ sub: agentRun.sub, ...actCase.claims });
      if (!actCase.valid) {
        expect(read).toStrictEqual({ ok: false, reason: "invalid-chain" });
        return;
      }
      expect(read.ok).toBe(true);
      const actor = read.ok ? read.actor : undefined;
      expect(actor?.kind ?? null).toBe(actCase.kind);
      expect(
        actor !== undefined && "readOnly" in actor ? actor.readOnly : null,
      ).toBe(actCase.readOnly);
      expect(actor?.kind === "agent" ? actor.tools : null).toStrictEqual(
        actCase.tools,
      );
      // The SQL half of `mayWrite` runs in tests/integration/src/act-parity.test.ts.
      if (actor?.kind === "agent") {
        expect(!actor.readOnly).toBe(actCase.mayWrite);
      }
    },
  );

  it("covers every kept divergence with an act case", () => {
    const names = new Set(actCases.cases.map((c) => c.name));
    expect(
      [...KEPT_DIVERGENCES].filter((name) => !names.has(name)),
    ).toStrictEqual([]);
  });

  it.each([
    ["a session_id", { session_id: "sess-1" }],
    ["an empty tool name", { tools: [""] }],
    ["tools that are not an array", { tools: "search_knowledge" }],
    ["a non-boolean read_only", { read_only: "true" }],
  ])(
    "refuses an agent level with %s, which better-supabase drops",
    (_, extra) => {
      const claims = withAgent(extra);
      expect(actorOf(claims)).toStrictEqual({
        ok: false,
        reason: "invalid-chain",
      });
      expect(betterSupabaseActor(claims)).toBeUndefined();
    },
  );

  // Divergences a maintainer decided to keep; a change on either side fails here.
  it("reads session_id without kind as support, which better-supabase drops", () => {
    const claims: Claims = {
      sub: agentRun.sub,
      act: { sub: "admin-1", session_id: "sess-1" },
    };
    expect(actorOf(claims)).toMatchObject({
      ok: true,
      actor: { kind: "support", sessionId: "sess-1", readOnly: true },
    });
    expect(betterSupabaseActor(claims)).toBeUndefined();
  });
});
