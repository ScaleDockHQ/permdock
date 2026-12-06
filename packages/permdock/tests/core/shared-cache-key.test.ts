import { describe, expect, it } from "vitest";
import { z } from "zod";

import { grantFingerprint } from "../../src/core/grant-fingerprint.ts";
import { sharedCacheKey } from "../../src/core/shared-cache-key.ts";
import {
  allow,
  claim,
  definePermissions,
  definePolicy,
  defineRoles,
  getPermDock,
  principal,
  resource,
  role,
} from "../../src/index.ts";

const ORG = "11111111-1111-4111-8111-111111111111";
const OTHER = "33333333-3333-4333-8333-333333333333";

const Note = z.object({
  id: z.string(),
  organization_id: z.string(),
  owner_id: z.string(),
  region: z.string(),
});
const permissions = definePermissions({
  note: resource(Note, {
    id: "id",
    actions: ["read", "list"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});
const { note } = permissions;
const roles = defineRoles({
  author: { on: "organization" },
  reader: { on: "organization" },
  admin: { on: "organization" },
  regional: { on: "organization" },
});
const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    // SAFETY: the test passes a Subject, which this resolver returns unchanged.
    subject: (subject: unknown) => subject as never,
    roles: [
      role(
        roles.author,
        [allow(note.read, { where: { owner_id: principal.id } })],
        { on: "organization" },
      ),
      role(roles.reader, [allow([note.read, note.list])], {
        on: "organization",
      }),
      role(roles.admin, [allow([note.read, note.list])], {
        on: "organization",
      }),
      role(
        roles.regional,
        [allow(note.read, { where: { region: claim("attrs.region") } })],
        { on: "organization" },
      ),
    ],
  },
);

const make = (
  sub: string,
  roleName: string,
  tenant = ORG,
  attrs: Record<string, unknown> = {},
) =>
  getPermDock(policy, {
    id: sub,
    kind: "user",
    tenant,
    claims: { attrs },
    memberships: [{ scope: "organization", id: tenant, roles: [roleName] }],
  });

describe(sharedCacheKey, () => {
  it("gives each caller of a grant that reads the principal a key of their own", async () => {
    const [first, second] = await Promise.all([
      make("u1", "author"),
      make("u2", "author"),
    ]);
    const row = {
      id: "n1",
      organization_id: ORG,
      owner_id: "u2",
      region: "eu",
    };

    // The fingerprint cannot tell them apart; the key must.
    expect(grantFingerprint(first, [note.read])).toBe(
      grantFingerprint(second, [note.read]),
    );
    expect(first.can(note.read, row)).not.toBe(second.can(note.read, row));
    const key = sharedCacheKey(first, [note.read]);
    expect(key).toMatch(/^sck1:/u);
    expect(key).not.toBe(sharedCacheKey(second, [note.read]));
  });

  it("shares one key between callers whose grants read nothing of the caller", async () => {
    const [reader, admin, author] = await Promise.all([
      make("u1", "reader"),
      make("u2", "admin"),
      make("u3", "author"),
    ]);
    const keys = [note.read, note.list];

    expect(sharedCacheKey(reader, keys)).toBe(sharedCacheKey(admin, keys));
    expect(sharedCacheKey(reader, keys)).not.toBe(sharedCacheKey(author, keys));
  });

  it("shares a key between callers whose bound attributes are equal", async () => {
    const [eu1, eu2, us] = await Promise.all([
      make("u1", "regional", ORG, { region: "eu" }),
      make("u2", "regional", ORG, { region: "eu" }),
      make("u3", "regional", ORG, { region: "us" }),
    ]);

    expect(sharedCacheKey(eu1, [note.read])).toBe(
      sharedCacheKey(eu2, [note.read]),
    );
    expect(sharedCacheKey(eu1, [note.read])).not.toBe(
      sharedCacheKey(us, [note.read]),
    );
  });

  it("keeps tenants apart", async () => {
    const [here, there] = await Promise.all([
      make("u1", "reader"),
      make("u1", "reader", OTHER),
    ]);

    expect(sharedCacheKey(here, [note.read])).not.toBe(
      sharedCacheKey(there, [note.read]),
    );
  });

  it("is null wherever the fingerprint is null", async () => {
    const reader = await make("u1", "reader");
    const anonymous = await getPermDock(policy, null);

    expect(sharedCacheKey(reader, [])).toBeNull();
    expect(sharedCacheKey(reader, ["note.missing"])).toBeNull();
    expect(sharedCacheKey(anonymous, [note.read])).toBeNull();
  });
});
