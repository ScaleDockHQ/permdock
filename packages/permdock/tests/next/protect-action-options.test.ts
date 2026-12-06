import type * as NextCache from "next/cache.js";

import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import type { SubmissionStore } from "../../src/next/index.ts";

import { createPermDock, memorySubmissionStore } from "../../src/next/index.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const next = vi.hoisted(() => ({
  updateTag: vi.fn<typeof NextCache.updateTag>(),
  refresh: vi.fn<typeof NextCache.refresh>(),
}));

vi.mock(import("next/cache.js"), async (original) => ({
  ...(await original()),
  updateTag: next.updateTag,
  refresh: next.refresh,
}));

const POSTS = new Map([ownPost, otherPost].map((post) => [post.id, post]));
const Rename = z.object({
  id: z.string(),
  title: z.string(),
  submissionId: z.string().optional(),
});

function factory(
  subject: () => typeof memberUser | null = () => memberUser,
  submissions?: SubmissionStore,
) {
  return createPermDock(policy, {
    subject,
    ...(submissions === undefined ? {} : { submissions }),
  });
}

describe("protectAction options", () => {
  it("updates the tags from the input once the handler returned", async () => {
    next.updateTag.mockClear();
    const rename = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      updateTags: (input) => [`post:${input.id}`, "posts"],
    })((input) => input.title);

    await expect(rename({ id: "p1", title: "Launch" })).resolves.toStrictEqual({
      ok: true,
      value: "Launch",
    });
    expect(next.updateTag.mock.calls).toStrictEqual([["post:p1"], ["posts"]]);
  });

  it("updates no tag for a denial or a failed handler", async () => {
    next.updateTag.mockClear();
    const action = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      updateTags: () => ["posts"],
    });
    const denied = action(() => "never");
    const broken = action(() => {
      throw new Error("boom");
    });

    await expect(denied({ id: "p2", title: "x" })).resolves.toMatchObject({
      ok: false,
      problem: { status: 403 },
    });
    await expect(broken({ id: "p1", title: "x" })).resolves.toMatchObject({
      ok: false,
      problem: { status: 500 },
    });
    expect(next.updateTag).not.toHaveBeenCalled();
  });

  it("answers 500 when a tag cannot be updated", async () => {
    next.updateTag.mockImplementationOnce(() => {
      throw new Error("updateTag can only be called from a Server Action");
    });
    const rename = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      updateTags: () => ["posts"],
    })(() => "ran");

    await expect(rename({ id: "p1", title: "x" })).resolves.toMatchObject({
      ok: false,
      problem: { status: 500 },
    });
  });

  it("calls refresh() only when asked", async () => {
    next.refresh.mockClear();
    const action = (refresh?: boolean) =>
      factory().protectAction(permissions.post.update, {
        input: Rename,
        data: (input) => POSTS.get(input.id),
        ...(refresh === undefined ? {} : { refresh }),
      })(() => "ok");

    await action()({ id: "p1", title: "x" });
    expect(next.refresh).not.toHaveBeenCalled();
    await action(true)({ id: "p1", title: "x" });
    expect(next.refresh).toHaveBeenCalledOnce();
  });

  it("answers a replayed submission with the first result and runs once", async () => {
    let runs = 0;
    const rename = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      submission: (input) => input.submissionId,
    })((input) => {
      runs += 1;
      return { title: input.title, run: runs };
    });
    const call = { id: "p1", title: "Launch", submissionId: "s1" };

    const first = await rename(call);
    const replay = await rename({ ...call, title: "Changed" });
    expect(first).toStrictEqual({
      ok: true,
      value: { title: "Launch", run: 1 },
    });
    expect(replay).toStrictEqual(first);
    expect(runs).toBe(1);

    await rename({ ...call, submissionId: "s2" });
    await rename({ id: "p1", title: "No key" });
    expect(runs).toBe(3);
  });

  it("answers 409 while the first call of a submission still runs", async () => {
    const started = Promise.withResolvers<undefined>();
    const gate = Promise.withResolvers<string>();
    const rename = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      submission: (input) => input.submissionId,
    })(() => {
      started.resolve(undefined);
      return gate.promise;
    });
    const call = { id: "p1", title: "x", submissionId: "s1" };

    const first = rename(call);
    await started.promise;
    await expect(rename(call)).resolves.toMatchObject({
      ok: false,
      problem: { status: 409 },
    });
    gate.resolve("done");
    await expect(first).resolves.toStrictEqual({ ok: true, value: "done" });
  });

  it("releases the key when the handler throws, so a retry runs", async () => {
    let runs = 0;
    const rename = factory().protectAction(permissions.post.update, {
      input: Rename,
      data: (input) => POSTS.get(input.id),
      submission: (input) => input.submissionId,
    })(() => {
      runs += 1;
      if (runs === 1) {
        throw new Error("transient");
      }
      return "ok";
    });
    const call = { id: "p1", title: "x", submissionId: "s1" };

    await expect(rename(call)).resolves.toMatchObject({ ok: false });
    await expect(rename(call)).resolves.toStrictEqual({
      ok: true,
      value: "ok",
    });
    expect(runs).toBe(2);
  });

  it("never answers one caller's key with another caller's result", async () => {
    const store = memorySubmissionStore();
    const action = (user: typeof memberUser) =>
      factory(() => user, store).protectAction(permissions.post.update, {
        input: Rename,
        data: (input) => POSTS.get(input.id),
        submission: (input) => input.submissionId,
      })(() => user.id);
    const call = { id: "p1", title: "x", submissionId: "shared" };

    await expect(action(memberUser)(call)).resolves.toStrictEqual({
      ok: true,
      value: "u1",
    });
    await expect(action(adminUser)(call)).resolves.toStrictEqual({
      ok: true,
      value: "u2",
    });
  });

  it("reads the key only after the decision, so a denial claims nothing", async () => {
    const claim = vi.fn<SubmissionStore["claim"]>(() =>
      Promise.resolve({ status: "new" }),
    );
    const store: SubmissionStore = {
      claim,
      settle: () => Promise.resolve(),
      release: () => Promise.resolve(),
    };
    const rename = factory(() => memberUser, store).protectAction(
      permissions.post.update,
      {
        input: Rename,
        data: (input) => POSTS.get(input.id),
        submission: (input) => input.submissionId,
      },
    )(() => "never");

    await rename({ id: "p2", title: "x", submissionId: "s1" });
    expect(claim).not.toHaveBeenCalled();
  });

  it("refuses to run when the store cannot claim the key", async () => {
    let ran = false;
    const store: SubmissionStore = {
      claim: () => Promise.reject(new Error("store down")),
      settle: () => Promise.resolve(),
      release: () => Promise.resolve(),
    };
    const rename = factory(() => memberUser, store).protectAction(
      permissions.post.update,
      {
        input: Rename,
        data: (input) => POSTS.get(input.id),
        submission: (input) => input.submissionId,
      },
    )(() => {
      ran = true;
    });

    await expect(
      rename({ id: "p1", title: "x", submissionId: "s1" }),
    ).resolves.toMatchObject({ ok: false, problem: { status: 500 } });
    expect(ran).toBe(false);
  });
});
