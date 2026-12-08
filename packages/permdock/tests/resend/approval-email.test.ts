import { describe, expect, it } from "vitest";

import type { ApprovalPrompt } from "../../src/delivery/index.ts";

import { approvalEmail } from "../../src/resend/index.ts";

const prompt: ApprovalPrompt = {
  v: 1,
  id: "apr_1",
  permission: "invoice.pay",
  scope: "tenant",
  resource: { type: "invoice", id: "i1" },
  requester: {
    principal: { id: "u_2" },
    actor: { id: "agent_1", kind: "agent" },
  },
  tenant: "o1",
  detail: "Pay <invoice> i1 & more",
  createdAt: "2026-10-14T10:00:00.000Z",
  expiresAt: "2026-10-15T10:00:00.000Z",
  operation: { name: "invoice.pay", title: "Pay an invoice", risk: "high" },
};

describe(approvalEmail, () => {
  it("renders an approval-category email that links to the approval page", () => {
    const email = approvalEmail(prompt, {
      approvalUrl: "https://acme.test/approvals",
    });
    expect(email.category).toBe("approval");
    expect(email.subject).toBe("Approval needed: Pay an invoice");
    expect(email.text).toContain("https://acme.test/approvals/apr_1");
    expect(email.text).toContain("Pay <invoice> i1 & more");
    expect(email.text).toContain("Requested by u_2 through agent agent_1");
    expect(email.text).toContain("Expires 2026-10-15T10:00:00.000Z");
    expect(email.html).toContain('href="https://acme.test/approvals/apr_1"');
    expect(email.html).toContain("Pay &lt;invoice&gt; i1 &amp; more");
    expect(email.html).not.toContain("<invoice>");
    expect(email.unsubscribe).toBeUndefined();
  });

  it("lists what the operation says about itself, escaped and on one line", () => {
    const email = approvalEmail(
      {
        ...prompt,
        operation: {
          name: "invoice.pay",
          title: "Pay an invoice",
          risk: "high",
          description: "Pays the <b>invoice</b>\nfrom the main account.",
          reversible: true,
          undoWindow: 7200,
          explanation: {
            intent: "Settle a due invoice.",
            impact: "Money leaves the account.",
            data: "Invoice total and IBAN.",
            rollback: "Recall the payment.",
          },
          tags: ["finance", "external"],
        },
      },
      { approvalUrl: "https://acme.test/approvals" },
    );
    const facts = email.text.split("\n");
    expect(facts).toContain(
      "Description: Pays the <b>invoice</b> from the main account.",
    );
    expect(facts).toContain("Risk: high");
    expect(facts).toContain("Reversible: yes, within 2 hours");
    expect(facts).toContain("Intent: Settle a due invoice.");
    expect(facts).toContain("Impact: Money leaves the account.");
    expect(facts).toContain("Data: Invoice total and IBAN.");
    expect(facts).toContain("Rollback: Recall the payment.");
    expect(facts).toContain("Tags: finance, external");
    expect(email.html).toContain(
      "<li>Description: Pays the &lt;b&gt;invoice&lt;/b&gt; from the main account.</li>",
    );
    expect(email.html).toContain("<li>Reversible: yes, within 2 hours</li>");
  });

  it("says when an operation cannot be undone", () => {
    const email = approvalEmail(
      { ...prompt, operation: { name: "invoice.pay", reversible: false } },
      { approvalUrl: "https://acme.test/approvals" },
    );
    expect(email.text).toContain("Reversible: no");
    expect(
      approvalEmail(
        { ...prompt, operation: { name: "invoice.pay", undoWindow: 90 } },
        { approvalUrl: "https://acme.test/approvals" },
      ).text,
    ).toContain("Reversible: yes, within 90 seconds");
  });

  it("shows the requester's display name beside the id", () => {
    const email = approvalEmail(
      {
        ...prompt,
        requester: { principal: { id: "u_2", name: "Ben <b>Okri</b>" } },
      },
      { approvalUrl: "https://acme.test/approvals" },
    );
    expect(email.text).toContain("Requested by Ben <b>Okri</b> (u_2).");
    expect(email.html).toContain("Ben &lt;b&gt;Okri&lt;/b&gt; (u_2)");
    expect(email.html).not.toContain("<b>Okri</b>");
  });

  it("shows the operation's meta and the requester's display name in one email", () => {
    const email = approvalEmail(
      {
        ...prompt,
        requester: {
          principal: { id: "u_2", name: "Ben Okri" },
          actor: { id: "agent_1", kind: "agent" },
        },
        operation: {
          name: "invoice.pay",
          title: "Pay an invoice",
          risk: "high",
          reversible: false,
          tags: ["finance"],
        },
      },
      { approvalUrl: "https://acme.test/approvals" },
    );
    expect(email.subject).toBe("Approval needed: Pay an invoice");
    expect(email.text).toContain(
      "Requested by Ben Okri (u_2) through agent agent_1",
    );
    expect(email.text).toContain("Risk: high");
    expect(email.text).toContain("Reversible: no");
    expect(email.text).toContain("Tags: finance");
  });

  it("names no approve or reject action: the page decides", () => {
    const email = approvalEmail(prompt, {
      approvalUrl: (entry) => `https://acme.test/review?id=${entry.id}`,
    });
    const links = [...(email.html ?? "").matchAll(/href="([^"]+)"/gu)].map(
      (match) => match[1],
    );
    expect(links).toStrictEqual(["https://acme.test/review?id=apr_1"]);
    expect(email.text).not.toMatch(/approve=|decision=|token/iu);
  });

  it("falls back to the detail for the subject and drops line breaks", () => {
    const { operation: _operation, ...bare } = prompt;
    const email = approvalEmail(
      { ...bare, detail: "Delete\r\nproject p1" },
      { approvalUrl: "https://acme.test/approvals" },
    );
    expect(email.subject).toBe("Approval needed: Delete project p1");
  });

  it("throws for an approval page that is not https", () => {
    expect(() =>
      approvalEmail(prompt, { approvalUrl: "http://acme.test/approvals" }),
    ).toThrow(TypeError);
  });
});
