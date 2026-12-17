import { describe, expect, it } from "vitest";

import type { Automation } from "../../src/core/automation.ts";

import { decideAutomation } from "../../src/core/automation.ts";
import { joseTokenSigner } from "../../src/jwt/signer.ts";
import { joseTokenVerifier } from "../../src/jwt/verifier.ts";
import {
  createPermDock,
  memoryAutomationSource,
} from "../../src/workflow/index.ts";
import {
  invoice,
  permdockFor,
  permissions,
  policy,
  userSubject,
} from "../fixtures/automation.ts";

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

const systemRecord: Automation = {
  v: 1,
  id: "auto-sys-1",
  version: 1,
  mode: "system",
  principal: "automation:auto-sys-1",
  publishedBy: "removed-admin",
  publishedAt: "2026-09-01T00:00:00Z",
  tenant: "o_1",
  roles: ["owner"],
  operations: ["read_invoice"],
  permissions: [permissions.invoice.read.key],
};

function makeSignerVerifier() {
  return {
    signer: joseTokenSigner({
      key: PRIVATE_JWK,
      alg: "Ed25519",
      kid: "2026-09",
      issuer: ISSUER,
      audience: AUDIENCE,
    }),
    verifier: joseTokenVerifier({
      jwks: { keys: [PUBLIC_JWK] },
      algorithms: ["Ed25519"],
    }),
    audience: AUDIENCE,
    issuer: ISSUER,
  };
}

describe("P9: AutomationMode 'system' and systemAutomations", () => {
  it("denies system automations unless systemAutomations: true is set", async () => {
    const automations = memoryAutomationSource([systemRecord]);
    const principals = { principal: () => null };

    const disabled = createPermDock(policy, {
      ...makeSignerVerifier(),
      principals,
      automations,
    });
    const startDenied = await disabled.start("auto-sys-1", { tenant: "o_1" });
    expect(startDenied.outcome).toBe("denied");
  });

  it("runs system automations as a service principal narrowed to operations with no live publisher check", async () => {
    const automations = memoryAutomationSource([systemRecord]);
    // Publisher does not exist in principals — a service-mode automation would fail here
    const principals = { principal: () => null };

    const enabled = createPermDock(policy, {
      ...makeSignerVerifier(),
      principals,
      automations,
      systemAutomations: true,
    });
    const started = await enabled.start("auto-sys-1", { tenant: "o_1" });
    expect(started.outcome).toBe("started");
    if (started.outcome !== "started") {
      return;
    }

    const pd = await enabled.getPermDock(started.ticket);
    expect(pd.can(permissions.invoice.read, invoice)).toBe(true);
    // Narrowed to operations: invoice.send is not in systemRecord.permissions
    expect(pd.can(permissions.invoice.send, invoice)).toBe(false);

    // A workflow adapter without systemAutomations: true still denies the ticket
    const strict = createPermDock(policy, {
      ...makeSignerVerifier(),
      principals,
      automations,
    });
    const strictPd = await strict.getPermDock(started.ticket);
    expect(strictPd.can(permissions.invoice.read, invoice)).toBe(false);
  });

  it("refuses mode: 'system' in decideAutomation (server-authored only)", async () => {
    const owner = permdockFor(userSubject("u_1", ["owner"]));
    const decision = await decideAutomation(owner, {
      id: "auto-sys-2",
      version: 1,
      mode: "system",
      tenant: "o_1",
      roles: ["owner"],
      operations: [
        { name: "read_invoice", permission: permissions.invoice.read },
      ],
    });
    expect(decision.outcome).toBe("denied");
  });
});
