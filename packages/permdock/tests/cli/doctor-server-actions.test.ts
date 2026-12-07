import { describe, expect, it } from "vitest";

import { pd116 } from "../../src/cli/doctor/server-actions.ts";

const ACTIONS = `// actions for the post page
"use server";

import { permdock } from "@/permdock";

export const publish = permdock.protectAction(permissions.post.publish, {
  input: PostId,
})(async ({ id }) => db.publish(id));

export async function archive(id: string) {
  await permdock.requirePermission(permissions.post.archive, await load(id));
  return db.archive(id);
}

export async function remove(id: string) {
  return db.remove(id);
}
`;

describe("PD116 unguarded Server Actions", () => {
  it("flags the export that checks no permission and passes the guarded ones", () => {
    const findings = pd116([{ file: "app/posts/actions.ts", text: ACTIONS }]);
    expect(findings.map((finding) => finding.target)).toStrictEqual([
      "app/posts/actions.ts:15",
    ]);
    expect(findings[0]?.message).toContain("Server Action remove");
  });

  it("ignores a module without a file-level directive", () => {
    expect(
      pd116([
        {
          file: "lib/db.ts",
          text: "export async function remove(id: string) {\n  'use server';\n  return db.remove(id);\n}\n",
        },
      ]),
    ).toStrictEqual([]);
  });

  it("accepts assert on an instance as a guard", () => {
    expect(
      pd116([
        {
          file: "app/actions.ts",
          text: "'use server'\nexport async function send(id: string) {\n  (await permdock.getPermDock()).assert(permissions.invoice.send, await load(id));\n}\n",
        },
      ]),
    ).toStrictEqual([]);
  });

  it("passes an export that calls a guard named in doctor.actionGuards", () => {
    const text = [
      "'use server'",
      "export const rename = tenantAction(Rename, async (input) => db.rename(input));",
      "export const invite = guards.tenantAction<typeof Invite>(Invite, send);",
      "export async function remove(id: string) {",
      "  return db.remove(id);",
      "}",
      "",
    ].join("\n");
    const sources = [{ file: "app/actions.ts", text }];
    expect(pd116(sources)).toHaveLength(3);
    expect(
      pd116(sources, ["tenantAction"]).map((finding) => finding.target),
    ).toStrictEqual(["app/actions.ts:4"]);
  });

  it("matches a listed guard as a whole name only", () => {
    const text =
      "'use server'\nexport const save = untenantAction(Save, write);\nexport const load = tenantActions(Load, read);\n";
    expect(
      pd116([{ file: "app/actions.ts", text }], ["tenantAction"]),
    ).toHaveLength(2);
  });

  it("ignores a listed name that is not an identifier", () => {
    const text = "'use server'\nexport const save = anything(Save, write);\n";
    expect(
      pd116([{ file: "app/actions.ts", text }], [".*", "any|thing", "", "*"]),
    ).toHaveLength(1);
  });

  it("matches a listed name with * against any identifier characters", () => {
    const text = [
      "'use server'",
      "export const create = tenantCreateAction(Create, write);",
      "export const read = tenantReadAction(Read, load);",
      "export const save = untenantSaveAction(Save, write);",
      "",
    ].join("\n");
    expect(
      pd116([{ file: "app/actions.ts", text }], ["tenant*Action"]).map(
        (finding) => finding.target,
      ),
    ).toStrictEqual(["app/actions.ts:4"]);
  });

  it("passes an export that reaches a guard through a function of the module", () => {
    const text = [
      "'use server'",
      "async function authorize(id: string) {",
      "  await requirePermission(permissions.post.update, await load(id));",
      "}",
      "const prepare = async (id: string) => {",
      "  await authorize(id);",
      "  return id;",
      "};",
      "export async function update(id: string) {",
      "  return db.update(await prepare(id));",
      "}",
      "export async function remove(id: string) {",
      "  return helpers.prepare(id);",
      "}",
      "export async function again(id: string) {",
      "  return again(id);",
      "}",
      "",
    ].join("\n");
    expect(
      pd116([{ file: "app/actions.ts", text }]).map(
        (finding) => finding.target,
      ),
    ).toStrictEqual(["app/actions.ts:12", "app/actions.ts:15"]);
  });
});
