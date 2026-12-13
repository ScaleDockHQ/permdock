import type { AiChat } from "better-supabase/blocks/ai-chat";
import type { Workflows } from "better-supabase/blocks/workflows";

import { describe, expectTypeOf, it } from "vitest";

import type { AppToolApproval } from "../../src/ai-sdk/index.ts";
import type { RunSource } from "../../src/workflow/index.ts";

import {
  blockRunSource,
  blockToolApproval,
} from "../../src/better-supabase/index.ts";

declare const aiChat: AiChat;
declare const workflows: Workflows;

describe("ai-chat and workflows bridges", () => {
  it("take the blocks' clients as they are", () => {
    expectTypeOf(
      blockToolApproval(aiChat.approvals, { tenant: "o_1" }),
    ).toEqualTypeOf<AppToolApproval>();
    expectTypeOf(blockRunSource(workflows.runs)).toEqualTypeOf<RunSource>();
  });
});
