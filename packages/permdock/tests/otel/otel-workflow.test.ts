import { describe, expect, it } from "vitest";

import type { OtelApi } from "../../src/otel/types.ts";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { joseTokenSigner } from "../../src/jwt/signer.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";
import { instrument, withOtel } from "../../src/otel/index.ts";
import { createPermDock } from "../../src/workflow/index.ts";
import {
  invoice,
  operations,
  permissions as autoPermissions,
  person,
  policy as autoPolicy,
  userSubject,
} from "../fixtures/automation.ts";
import {
  memberUser,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const PRIVATE_JWK = {
  crv: "Ed25519",
  d: "qco_Uh5slpzay2a-eC3woOxpC4DlS6aEzLtBRjrdtd4",
  x: "79ab4WR6Eb9LkefWpmh5ZlvjXg7wqVGNMwIEHQqduIQ",
  kty: "OKP",
  kid: "2026-09",
  alg: "Ed25519",
};
const { d: _d, ...PUBLIC_JWK } = PRIVATE_JWK;
const ISSUER = "https://app.example.com";
const AUDIENCE = "https://runs.example.com";

const signer = joseTokenSigner({
  key: PRIVATE_JWK,
  alg: "Ed25519",
  kid: "2026-09",
  issuer: ISSUER,
  audience: AUDIENCE,
});
const verifier = joseTokenVerifier({
  jwks: { keys: [PUBLIC_JWK] },
  algorithms: ["Ed25519"],
});

type RecordedSpan = {
  readonly name: string;
  readonly attributes: Record<string, unknown>;
  readonly startTime: number | undefined;
  readonly endTime: number | undefined;
  readonly ended: boolean;
};

function fakeApi(): {
  readonly api: OtelApi;
  readonly spans: RecordedSpan[];
  readonly histograms: {
    readonly name: string;
    readonly value: number;
    readonly attributes: Record<string, unknown>;
  }[];
} {
  const spans: RecordedSpan[] = [];
  const histograms: {
    name: string;
    value: number;
    attributes: Record<string, unknown>;
  }[] = [];

  const api: OtelApi = {
    trace: {
      getTracer() {
        return {
          startSpan(name: string, spanOptions?: { startTime?: number }) {
            const attributes: Record<string, unknown> = {};
            const recorded: RecordedSpan = {
              name,
              attributes,
              startTime: spanOptions?.startTime,
              endTime: undefined,
              ended: false,
            };
            // SAFETY: recorded is this test double's own object; callers see only the readonly view.
            const mutable = recorded as {
              endTime: number | undefined;
              ended: boolean;
            };
            spans.push(recorded);
            return {
              setAttribute(key: string, value: unknown) {
                attributes[key] = value;
              },
              setAttributes(next: Record<string, unknown>) {
                Object.assign(attributes, next);
              },
              end(endTime?: number) {
                mutable.endTime = endTime;
                mutable.ended = true;
              },
            };
          },
        };
      },
    },
    metrics: {
      getMeter() {
        return {
          createCounter() {
            return { add: () => undefined };
          },
          createHistogram(name: string) {
            return {
              record(value: number, attributes?: Record<string, unknown>) {
                histograms.push({ name, value, attributes: attributes ?? {} });
              },
            };
          },
        };
      },
    },
  };

  return { api, spans, histograms };
}

describe("otel decision duration and workflow getPermDock span", () => {
  it("records span timing and duration histogram from DecisionEvent.durationMs under instrument()", () => {
    const { api, spans, histograms } = fakeApi();
    const permdock = getPermDockSync(policy, memberUser);
    instrument(permdock, { api });

    expect(permdock.can(permissions.post.read, ownPost)).toBe(true);
    expect(spans).toHaveLength(1);
    expect(spans[0]?.startTime).toBeTypeOf("number");
    expect(spans[0]?.endTime).toBeGreaterThanOrEqual(
      spans[0]?.startTime ?? Infinity,
    );
    expect(histograms[0]?.name).toBe("permdock.decide.duration");
    expect(histograms[0]?.value).toBeGreaterThanOrEqual(0);
  });

  it("wraps workflow getPermDock(ticket) in a timed span and instruments returned instances", async () => {
    const { api, spans, histograms } = fakeApi();
    const owner = person("u_1", ["owner"]);
    const base = createPermDock(autoPolicy, {
      signer,
      verifier,
      principals: { principal: (id) => (id === owner.id ? owner : null) },
      audience: AUDIENCE,
      issuer: ISSUER,
    });
    const workflow = withOtel(base, { api });

    const started = await workflow.startRun({
      subject: userSubject(owner.id, ["owner"]),
      actor: {
        id: "agent_1",
        kind: "agent",
        tools: [operations.read_invoice.name],
      },
      delegation: { scopes: [autoPermissions.invoice.read.scope] },
    });
    expect(started.outcome).toBe("started");
    if (started.outcome !== "started") {
      return;
    }

    const instance = await workflow.getPermDock(started.ticket);
    expect(instance.can(autoPermissions.invoice.read, invoice)).toBe(true);

    const hydrateSpan = spans.find(
      (span) => span.name === "permdock.workflow.get_permdock",
    );
    expect(hydrateSpan).toBeDefined();
    expect(hydrateSpan?.ended).toBe(true);
    expect(hydrateSpan?.startTime).toBeTypeOf("number");
    expect(hydrateSpan?.endTime).toBeGreaterThanOrEqual(
      hydrateSpan?.startTime ?? Infinity,
    );
    expect(hydrateSpan?.attributes["permdock.workflow.authenticated"]).toBe(
      true,
    );
    expect(
      histograms.some(
        (entry) => entry.name === "permdock.workflow.get_permdock.duration",
      ),
    ).toBe(true);
    expect(spans.some((span) => span.name === "permdock.decide")).toBe(true);
  });

  it("supports the otel option on workflow createPermDock", async () => {
    const { api, spans } = fakeApi();
    const owner = person("u_1", ["owner"]);
    const workflow = createPermDock(autoPolicy, {
      signer,
      verifier,
      principals: { principal: (id) => (id === owner.id ? owner : null) },
      audience: AUDIENCE,
      issuer: ISSUER,
      otel: (permdock) => withOtel(permdock, { api }),
    });

    const started = await workflow.startRun({
      subject: userSubject(owner.id, ["owner"]),
      actor: {
        id: "agent_1",
        kind: "agent",
        tools: [operations.read_invoice.name],
      },
      delegation: { scopes: [autoPermissions.invoice.read.scope] },
    });
    expect(started.outcome).toBe("started");
    if (started.outcome !== "started") {
      return;
    }

    const verdict = await workflow.decideStep(
      started.ticket,
      operations.read_invoice,
      undefined,
      { stepId: "step_1" },
    );
    expect(verdict.outcome).toBe("granted");
    expect(spans.some((span) => span.name === "permdock.decide")).toBe(true);
  });
});
