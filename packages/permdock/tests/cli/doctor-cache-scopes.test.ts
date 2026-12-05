import { describe, expect, it } from "vitest";

import {
  pd141,
  pd142,
  pd143,
  pd144,
} from "../../src/cli/doctor/cache-scopes.ts";

const src = (file: string, text: string) => ({ file, text });
const targets = (findings: readonly { readonly target?: string }[]) =>
  findings.map((finding) => finding.target);

describe("PD141 requirePermission in a layout", () => {
  it("flags the call in a layout file and passes a page", () => {
    const body =
      "export default async function Segment({ children }) {\n  await requirePermission(permissions.org.read);\n  return children;\n}\n";
    expect(
      targets(
        pd141([
          src("app/[org]/layout.tsx", body),
          src("app/[org]/page.tsx", body),
          src("app/[org]/settings/layout.tsx", "// requirePermission()\n"),
        ]),
      ),
    ).toStrictEqual(["app/[org]/layout.tsx:2"]);
  });
});

describe("PD142 a permission read in a shared cache scope", () => {
  it("flags a read keyed on no version, in 'use cache' and 'use cache: remote'", () => {
    const text = [
      "export async function toolbar(userId: string, org: string) {",
      "  'use cache';",
      "  const permdock = await getPermDock({ tenant: org });",
      "  return permdock.can(permissions.project.update);",
      "}",
      "export const list = async (org: string) => {",
      '  "use cache: remote";',
      "  return snapshotFor(policy, subject, { tenant: org });",
      "};",
    ].join("\n");
    expect(targets(pd142([src("lib/data.ts", text)]))).toStrictEqual([
      "lib/data.ts:1",
      "lib/data.ts:6",
    ]);
  });

  it("passes a scope that takes the version or a fingerprint, and a private scope", () => {
    const text = [
      "export async function a(userId: string, authzVersion: number, org: string) {",
      "  'use cache';",
      "  return snapshotFor(policy, subjectOf(userId), { tenant: org });",
      "}",
      "export async function b({ org, grantFingerprint }: Key) {",
      "  'use cache: remote';",
      "  return (await instance()).can(permissions.quote.read);",
      "}",
      "export async function c(org: string) {",
      "  'use cache: private';",
      "  return (await getPermDock({ tenant: org })).can(permissions.quote.read);",
      "}",
      "export async function d(org: string) {",
      "  'use cache';",
      "  return db.orgs.find(org);",
      "}",
    ].join("\n");
    expect(pd142([src("lib/data.ts", text)])).toStrictEqual([]);
  });

  it("reads a file-level directive as covering every top-level function", () => {
    const text =
      "'use cache';\nexport async function nav(org: string) {\n  return (await getPermDock({ tenant: org })).can(permissions.nav.read);\n}\n";
    expect(targets(pd142([src("lib/nav.ts", text)]))).toStrictEqual([
      "lib/nav.ts:2",
    ]);
  });
});

describe("PD143 gated pages with no sync", () => {
  const page = src(
    "app/[org]/settings/page.tsx",
    "export default async function Page() {\n  await requirePermission(permissions.org.update);\n  return null;\n}\n",
  );

  it("notes a project that gates a page and never calls useAuthzSync", () => {
    const findings = pd143([page]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("info");
  });

  it("is quiet once a client component calls useAuthzSync, and without a gated page", () => {
    expect(
      pd143([
        page,
        src("app/authz-sync.tsx", "'use client';\nuseAuthzSync({ on });\n"),
      ]),
    ).toStrictEqual([]);
    expect(pd143([src("lib/x.ts", "requirePermission(p);")])).toStrictEqual([]);
  });
});

describe("PD144 a private snapshot with no tag", () => {
  it("flags snapshotFor in a private scope that sets no tag", () => {
    const text = [
      "export async function loadSnapshot(org: string) {",
      "  'use cache: private';",
      "  const snapshot = snapshotFor(policy, subjectOf(await getClaims()), { tenant: org });",
      "  cacheLife(cacheLifeFor(snapshot));",
      "  return snapshot;",
      "}",
    ].join("\n");
    expect(targets(pd144([src("lib/snapshot.ts", text)]))).toStrictEqual([
      "lib/snapshot.ts:1",
    ]);
  });

  it("passes a loader that tags the entry, uses getSnapshot or bsb.cached", () => {
    const text = [
      "export async function a(org: string) {",
      "  'use cache: private';",
      "  const snapshot = snapshotFor(policy, subject, { tenant: org });",
      "  cacheTag(snapshotTag(sub));",
      "  return snapshot;",
      "}",
      "export async function b(org: string) {",
      "  'use cache: private';",
      "  return getSnapshot({ tenant: org });",
      "}",
      "export async function c(org: string) {",
      "  'use cache: private';",
      "  const { session } = await bsb.cached({ tags: [org] });",
      "  return snapshotFor(policy, subjectOf(session), { tenant: org });",
      "}",
    ].join("\n");
    expect(pd144([src("lib/snapshot.ts", text)])).toStrictEqual([]);
  });
});
