# 0015. Ask AI input built from `InputGroup`

- Status: withdrawn
- Date: 2026-09-30
- Withdrawn: 2026-12-06

## Context

The standard builds chat UIs from AI Elements. Its `prompt-input` component is typed against Radix and does not compile against the Base UI primitives in `packages/ui`.

## Decision

`/docs/ask` uses the AI Elements `conversation` and `message` components. The input is `InputGroup`, `InputGroupTextarea` and `InputGroupButton` from `packages/ui`. `prompt-input` is not vendored.

## Consequences

The input has no attachments or model picker, which Ask AI does not need. Revisit when AI Elements ships a Base UI variant.

## Alternatives considered

- Porting `prompt-input` to Base UI by hand: every AI Elements update becomes a merge.
- Vendoring Radix for one component: two primitive libraries in the docs bundle.

## Withdrawn

AI Elements moved into shadcn/ui, and the `vercel/ai-elements` registry is deprecated. The shadcn/ui patterns at `ui.shadcn.com/docs/ai-elements/base/<name>` are built on Base UI. Their Prompt Input is `InputGroup`, `InputGroupTextarea` and `InputGroupButton` in a form, with attachments and a model picker as optional additions, which is what `/docs/ask` already used. There is no separate `prompt-input` component to vendor, so Ask AI matches the standard without this record.

`packages/ui` now holds the shadcn/ui `message`, `bubble` and `message-scroller` components, added with the shadcn CLI. `ai-elements/conversation.tsx` and `ai-elements/message.tsx` are thin wrappers over them that follow the Chat and Message patterns, and `use-stick-to-bottom` and the Radix-style tooltip nesting are gone. The input sends on Enter through `requestSubmit()`, as the Prompt Input pattern does.
