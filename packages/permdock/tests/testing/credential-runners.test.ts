import { describe } from "vitest";

import { memorySettingsSource } from "../../src/core/memory-sources.ts";
import {
  generateApiKey,
  memoryCredentialStore,
} from "../../src/server/credentials.ts";
import { testCredentialVerifier } from "../../src/testing/conformance/credentials.ts";
import { testSettingsSource } from "../../src/testing/conformance/identity.ts";

const NOW = Math.floor(Date.now() / 1000);
const iso = (seconds: number): string => new Date(seconds * 1000).toISOString();

describe(testSettingsSource, () => {
  describe("a tenant with credential rules", () => {
    testSettingsSource(
      memorySettingsSource({
        o_1: {
          credentials: {
            maxTtl: 86_400,
            kinds: ["user", "service"],
            approval: true,
          },
        },
      }),
      { tenant: "o_1", unknown: "o_9" },
    );
  });

  describe("a tenant with membership rules", () => {
    testSettingsSource(
      memorySettingsSource({
        o_1: {
          memberships: {
            verifiedDomains: ["acme.test"],
            defaultRole: "member",
            joinByDomain: true,
            restrictInvitations: false,
          },
        },
      }),
      { tenant: "o_1", unknown: "o_9" },
    );
  });

  describe("a tenant with settings but no credential rules", () => {
    testSettingsSource(memorySettingsSource({ o_1: {} }), { tenant: "o_1" });
  });

  describe("a tenant without settings", () => {
    testSettingsSource(memorySettingsSource({}), { tenant: "o_1" });
  });

  describe("an async source", () => {
    const settings = memorySettingsSource({ o_1: { credentials: {} } });
    testSettingsSource(
      {
        settingsFor: (tenant) => Promise.resolve(settings.settingsFor(tenant)),
      },
      { tenant: "o_1" },
    );
  });
});

describe("testCredentialVerifier without revoke", () => {
  const store = memoryCredentialStore();
  testCredentialVerifier(store, {
    key: () =>
      store.issue({
        v: 1,
        id: "key_1",
        kind: "user",
        principal: "u_1",
        permissions: [{ permission: "repo.read" }],
        createdBy: "u_1",
        createdAt: iso(NOW),
        expiresAt: iso(NOW + 3600),
      }),
  });
});

describe("testCredentialVerifier with a key given as a string", () => {
  const key = generateApiKey("A_1");
  testCredentialVerifier(
    {
      verify: (secret) =>
        secret === key
          ? {
              v: 1,
              id: "A_1",
              kind: "user",
              principal: "u_1",
              permissions: [{ permission: "repo.read" }],
              createdBy: "u_1",
              createdAt: iso(NOW),
            }
          : null,
    },
    { key },
  );
});
