import { describe, expect, test } from "vitest";

import {
  DEFINITION_LIMITS,
  lineColumn,
  parseLocated,
  pathKey,
  spanAt,
} from "../../lib/playground/json";

describe(parseLocated, () => {
  test("reads JSON and keeps the span of every value", () => {
    const text = '{\n  "a": [1, {"b": "x"}],\n  "c": true\n}';
    const parsed = parseLocated(text);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) {
      return;
    }
    expect(parsed.located.value).toStrictEqual({ a: [1, { b: "x" }], c: true });
    const span = parsed.located.spans.get(pathKey(["a", 1, "b"]));
    expect(span === undefined ? "" : text.slice(span.start, span.end)).toBe(
      '"x"',
    );
    expect(spanAt(parsed.located.spans, ["a", 1, "missing"])).toStrictEqual(
      parsed.located.spans.get(pathKey(["a", 1])),
    );
  });

  test("reports a syntax error with its position", () => {
    const text = '{\n  "a": 1,\n  "b": }';
    const parsed = parseLocated(text);
    expect(parsed.ok).toBe(false);
    if (parsed.ok) {
      return;
    }
    expect(parsed.message).toBe('Expected a value, found "}".');
    expect(lineColumn(text, parsed.span.start)).toStrictEqual({
      line: 3,
      column: 8,
    });
  });

  test("refuses keys that reach Object.prototype", () => {
    for (const key of ["__proto__", "constructor", "prototype"]) {
      const parsed = parseLocated(`{"${key}": {"polluted": true}}`);
      expect(parsed.ok).toBe(false);
    }
    expect(Object.prototype).not.toHaveProperty("polluted");
  });

  test("refuses a duplicate key instead of keeping the last", () => {
    const parsed = parseLocated('{"a": 1, "a": 2}');
    expect(parsed.ok ? "" : parsed.message).toBe('The key "a" appears twice.');
  });

  test("stops at the size limit before reading", () => {
    const text = `"${"x".repeat(DEFINITION_LIMITS.maxLength)}"`;
    const parsed = parseLocated(text);
    expect(parsed.ok ? "" : parsed.message).toContain("at most 32768");
  });

  test("stops deep nesting without growing the stack", () => {
    const text = `${"[".repeat(5000)}${"]".repeat(5000)}`;
    const parsed = parseLocated(text);
    expect(parsed.ok ? "" : parsed.message).toBe(
      "Nesting is deeper than 12 levels; the playground stops there.",
    );
  });

  test("stops at the value count", () => {
    const text = `[${Array.from({ length: 5000 }, () => "0").join(",")}]`;
    const parsed = parseLocated(text);
    expect(parsed.ok ? "" : parsed.message).toBe(
      "The definition holds more than 4000 values; the playground stops there.",
    );
  });

  test("keeps text that looks like code as a plain string", () => {
    const code = "${globalThis.x = 1}</script><script>alert(1)</script>";
    const parsed = parseLocated(JSON.stringify({ name: code }));
    expect(parsed.ok ? parsed.located.value : undefined).toStrictEqual({
      name: code,
    });
    expect(globalThis).not.toHaveProperty("x");
  });

  test("reads escapes and refuses raw control characters", () => {
    const parsed = parseLocated('"a\\u00e9\\n\\ud83d\\ude00"');
    expect(parsed.ok ? parsed.located.value : undefined).toBe("aé\n😀");
    expect(parseLocated('"a\nb"').ok).toBe(false);
    expect(parseLocated('"\\x41"').ok).toBe(false);
    expect(parseLocated('"open').ok).toBe(false);
    expect(parseLocated("[1] 2").ok).toBe(false);
  });
});
