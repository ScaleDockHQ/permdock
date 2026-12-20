"use client";

import type { HighlighterCore } from "shiki/core";

import { createShikiHighlighter } from "fumadocs-core/highlight/shiki";
import { DynamicCodeBlock } from "fumadocs-ui/components/dynamic-codeblock.core";
import { createHighlighterCore } from "shiki/core";
import { createJavaScriptRegexEngine } from "shiki/engine/javascript";

let highlighter: Promise<HighlighterCore> | undefined;

/**
 * One SQL grammar and the two themes the docs code blocks use, so the page
 * loads neither the full Shiki bundle nor its WebAssembly engine.
 */
const sqlHighlighter = createShikiHighlighter(
  () => {
    highlighter ??= createHighlighterCore({
      themes: [
        import("shiki/themes/github-light-high-contrast.mjs"),
        import("shiki/themes/github-dark.mjs"),
      ],
      langs: [import("shiki/langs/sql.mjs")],
      engine: createJavaScriptRegexEngine(),
    });
    return highlighter;
  },
  { themes: { light: "github-light-high-contrast", dark: "github-dark" } },
);

export function SqlBlock({
  code,
  label,
}: {
  readonly code: string;
  readonly label: string;
}) {
  return (
    <DynamicCodeBlock
      lang="sql"
      code={code}
      highlighter={sqlHighlighter}
      codeblock={{ title: label, className: "max-h-[40rem]" }}
    />
  );
}
