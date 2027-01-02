import { expect, test } from "@playwright/test";

import { admin, person, realtimeReady, seat, signIn, world } from "./people.ts";

test("the sign-in page loads no PermDock code", async ({ page }) => {
  const scripts: string[] = [];
  const withPermDock: string[] = [];
  page.on("response", async (response) => {
    // A 304 has no body to read; its 200 was seen before.
    if (
      response.request().resourceType() !== "script" ||
      response.status() !== 200
    ) {
      return;
    }
    const url = response.url();
    scripts.push(url);
    const body = await response.text();
    if (body.includes("PermDock")) {
      withPermDock.push(url);
    }
  });
  await page.goto("/", { waitUntil: "networkidle" });
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  expect(scripts.length).toBeGreaterThan(0);
  expect(withPermDock).toEqual([]);

  await signIn(page, await person("lazy"));
  await expect(page.getByText("Open a world")).toBeVisible();
  await expect.poll(() => withPermDock.length).toBeGreaterThan(0);
});

test("the database refuses what the page hides from a player", async ({
  page,
}) => {
  const owner = await person("owner");
  const player = await person("player");
  const other = await person("other");
  const id = await world(owner, "Harbour");
  await seat(id, player, "player");
  await seat(id, other, "player");

  await signIn(page, player);
  const row = page.getByRole("listitem", { name: "Harbour" });
  await row.getByRole("button", { name: "Open" }).click();
  await expect(
    page.getByRole("list", { name: "Members" }).getByRole("listitem"),
  ).toHaveCount(3);
  await expect(
    page.getByRole("button", { name: /^(?:Rename|Delete|Kick)$/u }),
  ).toHaveCount(0);

  // The same session, past the page.
  const renamed = await player.client
    .from("worlds")
    .update({ name: "Mine" })
    .eq("id", id)
    .select("id");
  const kicked = await player.client
    .from("world_members")
    .delete()
    .eq("world_id", id)
    .eq("user_id", other.id)
    .select("user_id");
  const removed = await player.client
    .from("worlds")
    .delete()
    .eq("id", id)
    .select("id");
  expect([renamed.data, kicked.data, removed.data]).toEqual([[], [], []]);

  // A refused write touches no row and reports none, so read what is stored.
  const stored = await admin
    .from("worlds")
    .select("name, world_members(user_id)")
    .eq("id", id)
    .single();
  expect(stored.data?.name).toBe("Harbour");
  expect(stored.data?.world_members).toHaveLength(3);
});

test("two worlds on one screen, and switching without a reload", async ({
  page,
}) => {
  const me = await person("me");
  const friend = await person("friend");
  const mine = await world(me, "Mine");
  const theirs = await world(friend, "Theirs");
  await seat(theirs, me, "player");
  expect(mine).not.toBe(theirs);

  await signIn(page, me);
  const mineRow = page.getByRole("listitem", { name: "Mine" });
  const theirsRow = page.getByRole("listitem", { name: "Theirs" });
  await expect(mineRow.getByRole("button", { name: "Rename" })).toBeVisible();
  await expect(theirsRow.getByRole("button", { name: "Open" })).toBeVisible();
  await expect(theirsRow.getByRole("button", { name: "Rename" })).toHaveCount(
    0,
  );

  let loads = 0;
  const memberships: string[] = [];
  page.on("load", () => {
    loads += 1;
  });
  page.on("request", (request) => {
    if (request.url().includes(`user_id=eq.${me.id}`)) {
      memberships.push(request.url());
    }
  });
  await mineRow.getByRole("button", { name: "Open" }).click();
  await expect(mineRow).toHaveAttribute("aria-current", "true");
  await theirsRow.getByRole("button", { name: "Open" }).click();
  await expect(theirsRow).toHaveAttribute("aria-current", "true");
  await expect(mineRow).toHaveAttribute("aria-current", "false");
  await expect(mineRow.getByRole("button", { name: "Rename" })).toBeVisible();
  expect(loads).toBe(0);
  // `tenants: "all"` already lists both worlds: switching reads no membership.
  expect(memberships).toEqual([]);
});

test("a role change and a removal reach an open tab", async ({ page }) => {
  await realtimeReady();
  const owner = await person("owner");
  const member = await person("member");
  const id = await world(owner, "Island");
  await seat(id, member, "player");

  const joined = page.waitForEvent("websocket");
  await signIn(page, member);
  const socket = await joined;
  // The trigger fires only for a tab that has joined its `authz:<uid>` topic.
  await socket.waitForEvent("framereceived", {
    predicate: ({ payload }) =>
      String(payload).includes(`authz:${member.id}`) &&
      String(payload).includes('"ok"'),
  });
  const row = page.getByRole("listitem", { name: "Island" });
  await expect(row.getByRole("button", { name: "Open" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Rename" })).toHaveCount(0);

  const promoted = await owner.client
    .from("world_members")
    .update({ role: "helper" })
    .eq("world_id", id)
    .eq("user_id", member.id)
    .select("role");
  expect(promoted.data).toEqual([{ role: "helper" }]);
  await expect(row.getByRole("button", { name: "Rename" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Delete" })).toHaveCount(0);

  const removed = await owner.client
    .from("world_members")
    .delete()
    .eq("world_id", id)
    .eq("user_id", member.id)
    .select("user_id");
  expect(removed.data).toHaveLength(1);
  await expect(row).toHaveCount(0);
});

test("a join link lets one person in, as a player", async ({
  page,
  browser,
}) => {
  const owner = await person("owner");
  const guest = await person("guest");
  const late = await person("late");
  const id = await world(owner, "Lagoon");

  await signIn(page, owner);
  const row = page.getByRole("listitem", { name: "Lagoon" });
  await row.getByRole("button", { name: "Open" }).click();
  await page.getByRole("button", { name: "Invite a player" }).click();
  const link = await page.getByLabel("Join link").textContent();
  expect(link).toMatch(/#join=[0-9a-f]{64}$/u);

  const open = async (who: typeof guest) => {
    const context = await browser.newContext();
    const tab = await context.newPage();
    await signIn(tab, who, link ?? "");
    await tab.getByRole("button", { name: "Join this world" }).click();
    return tab;
  };
  const guestTab = await open(guest);
  const joined = guestTab.getByRole("listitem", { name: "Lagoon" });
  await expect(joined).toHaveAttribute("aria-current", "true");
  await expect(joined.getByRole("button", { name: "Rename" })).toHaveCount(0);
  expect(new URL(guestTab.url()).hash).toBe("");

  const lateTab = await open(late);
  await expect(lateTab.getByRole("alert")).toHaveText(
    "This link does not work.",
  );
  const stored = await admin
    .from("world_members")
    .select("user_id, role")
    .eq("world_id", id)
    .order("role");
  expect(stored.data).toEqual([
    { user_id: owner.id, role: "owner" },
    { user_id: guest.id, role: "player" },
  ]);
});
