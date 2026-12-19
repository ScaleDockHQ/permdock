import { expect, test } from "@playwright/test";

import { signIn } from "./session.ts";
import { loadedAt } from "./warm.ts";

const QUOTE_BY_PROJECT = {
  desktop: {
    id: "00000000-0000-4000-8000-0000000000f1",
    original: "Initech rollout",
  },
  mobile: {
    id: "00000000-0000-4000-8000-0000000000f2",
    original: "Umbrella audit",
  },
} as const;

test("proxy emits Server-Timing and enforces org-scoped access on quotes", async ({
  page,
}) => {
  await signIn(page, "olivia");

  const staffResponse = await page.goto("/en/acme/staff");
  expect(staffResponse?.headers()["server-timing"]).toContain("bsb-proxy");

  // Olivia is a member of Globex without quotes.list. `mayAccess` stays
  // optimistic in the proxy because quotes.list has a customer relation grant,
  // and the page's Protected boundary renders the denial.
  const globexQuotes = await page.goto("/en/globex/quotes");
  expect(globexQuotes?.headers()["server-timing"]).toContain("bsb-proxy");
  await expect(
    page.getByText("Only owners can see every quote."),
  ).toBeVisible();
});

test("renaming a quote expires the org cache tag and refreshes the list", async ({
  page,
}, testInfo) => {
  const quote =
    testInfo.project.name === "mobile"
      ? QUOTE_BY_PROJECT.mobile
      : QUOTE_BY_PROJECT.desktop;

  await signIn(page, "olivia");
  await page.goto("/en/acme/quotes");
  const row = page.locator(`[data-quote="${quote.id}"]`);
  await expect(row).toContainText(quote.original);
  const before = await loadedAt(page, "Quotes");

  await page.goto(`/en/acme/quotes/${quote.id}`);
  await expect(page.getByTestId("page-title")).toHaveText(quote.original);
  const renameButton = page.getByRole("button", { name: "Rename" });
  await expect(renameButton).toBeEnabled();
  const [actionResponse] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.request().method() === "POST" && response.status() === 200,
    ),
    renameButton.click(),
  ]);
  const actionBody = await actionResponse.text();
  expect(actionBody).toContain('"ok":true');

  await page.goto("/en/acme/quotes");
  await expect(row).toContainText(`${quote.original} revised`);
  expect(await loadedAt(page, "Quotes")).not.toBe(before);
});
