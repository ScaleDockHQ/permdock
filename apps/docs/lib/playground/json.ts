/**
 * A JSON reader that keeps where each value sits in the text, so a diagnostic
 * for `grants.2.where` can point at the right line. It reads data only: the
 * text is never run, and the limits below bound the work a link can ask for.
 */

export type JsonPath = readonly (string | number)[];

export type Span = { readonly start: number; readonly end: number };

export type JsonLimits = {
  /** UTF-16 code units of the whole text. */
  readonly maxLength: number;
  /** Arrays and objects nested in one another. */
  readonly maxDepth: number;
  /** Values of any kind, counted as they are read. */
  readonly maxValues: number;
};

export const DEFINITION_LIMITS: JsonLimits = {
  maxLength: 32_768,
  maxDepth: 12,
  maxValues: 4000,
};

/** Keys that would reach `Object.prototype` if a consumer assigned them. */
const RESERVED_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export type Located = {
  readonly value: unknown;
  /** Each value's span, keyed by `pathKey(path)`. */
  readonly spans: ReadonlyMap<string, Span>;
};

export type JsonFailure = { readonly message: string; readonly span: Span };

export function pathKey(path: JsonPath): string {
  return path.join("\u0000");
}

/** The span of the value at `path`, or of its nearest ancestor. */
export function spanAt(
  spans: ReadonlyMap<string, Span>,
  path: JsonPath,
): Span | undefined {
  for (let length = path.length; length >= 0; length -= 1) {
    const span = spans.get(pathKey(path.slice(0, length)));
    if (span !== undefined) {
      return span;
    }
  }
  return undefined;
}

/** 1-based line and column of `offset`. */
export function lineColumn(
  text: string,
  offset: number,
): { readonly line: number; readonly column: number } {
  let line = 1;
  let lineStart = 0;
  const end = Math.min(offset, text.length);
  for (let index = 0; index < end; index += 1) {
    if (text.codePointAt(index) === 10) {
      line += 1;
      lineStart = index + 1;
    }
  }
  return { line, column: end - lineStart + 1 };
}

class Failure extends Error {
  public readonly span: Span;
  public constructor(message: string, start: number, end = start + 1) {
    super(message);
    this.span = { start, end };
  }
}

const ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/uy;

/**
 * Parses `text` as JSON (RFC 8259) within `limits`. Objects are plain objects
 * whose keys are never `__proto__`, `constructor` or `prototype`.
 */
export function parseLocated(
  text: string,
  limits: JsonLimits = DEFINITION_LIMITS,
):
  | { readonly ok: true; readonly located: Located }
  | ({ readonly ok: false } & JsonFailure) {
  if (text.length > limits.maxLength) {
    return {
      ok: false,
      message: `The definition is ${String(text.length)} characters; the playground reads at most ${String(limits.maxLength)}.`,
      span: { start: limits.maxLength, end: text.length },
    };
  }
  const spans = new Map<string, Span>();
  let position = 0;
  let values = 0;

  const skipSpace = (): void => {
    while (position < text.length) {
      const code = text.codePointAt(position);
      if (code === 32 || code === 9 || code === 10 || code === 13) {
        position += 1;
      } else {
        return;
      }
    }
  };

  const readString = (): string => {
    const start = position;
    position += 1;
    let out = "";
    while (position < text.length) {
      const char = text[position];
      if (char === '"') {
        position += 1;
        return out;
      }
      if (char === "\\") {
        const next = text[position + 1] ?? "";
        if (next === "u") {
          const hex = text.slice(position + 2, position + 6);
          if (!/^[0-9a-fA-F]{4}$/u.test(hex)) {
            throw new Failure(
              "A \\u escape needs four hex digits.",
              position,
              position + 6,
            );
          }
          out += String.fromCodePoint(Number.parseInt(hex, 16));
          position += 6;
          continue;
        }
        const escaped = ESCAPES[next];
        if (escaped === undefined) {
          throw new Failure(
            `Unknown escape \\${next}.`,
            position,
            position + 2,
          );
        }
        out += escaped;
        position += 2;
        continue;
      }
      if ((char?.codePointAt(0) ?? 0) < 32) {
        throw new Failure(
          "A string cannot hold a raw control character or line break.",
          position,
        );
      }
      out += char;
      position += 1;
    }
    throw new Failure("This string is never closed.", start, text.length);
  };

  const readValue = (path: (string | number)[], depth: number): unknown => {
    skipSpace();
    values += 1;
    if (values > limits.maxValues) {
      throw new Failure(
        `The definition holds more than ${String(limits.maxValues)} values; the playground stops there.`,
        position,
      );
    }
    const start = position;
    const char = text[position];
    let value: unknown;
    if (char === "{" || char === "[") {
      if (depth >= limits.maxDepth) {
        throw new Failure(
          `Nesting is deeper than ${String(limits.maxDepth)} levels; the playground stops there.`,
          position,
        );
      }
      value =
        char === "{" ? readObject(path, depth + 1) : readArray(path, depth + 1);
    } else if (char === '"') {
      value = readString();
    } else if (text.startsWith("true", position)) {
      position += 4;
      value = true;
    } else if (text.startsWith("false", position)) {
      position += 5;
      value = false;
    } else if (text.startsWith("null", position)) {
      position += 4;
      value = null;
    } else {
      NUMBER.lastIndex = position;
      const match = NUMBER.exec(text);
      if (match === null) {
        throw new Failure(
          char === undefined
            ? "The text ends where a value should start."
            : `Expected a value, found ${JSON.stringify(char)}.`,
          position,
        );
      }
      position += match[0].length;
      value = Number(match[0]);
    }
    spans.set(pathKey(path), { start, end: position });
    return value;
  };

  const readObject = (path: (string | number)[], depth: number): object => {
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    position += 1;
    skipSpace();
    if (text[position] === "}") {
      position += 1;
      return out;
    }
    for (;;) {
      skipSpace();
      if (text[position] !== '"') {
        throw new Failure("Expected a quoted key.", position);
      }
      const keyStart = position;
      const key = readString();
      if (RESERVED_KEYS.has(key)) {
        throw new Failure(
          `The key ${JSON.stringify(key)} is reserved.`,
          keyStart,
          position,
        );
      }
      if (seen.has(key)) {
        throw new Failure(
          `The key ${JSON.stringify(key)} appears twice.`,
          keyStart,
          position,
        );
      }
      seen.add(key);
      skipSpace();
      if (text[position] !== ":") {
        throw new Failure("Expected a colon after the key.", position);
      }
      position += 1;
      out[key] = readValue([...path, key], depth);
      skipSpace();
      if (text[position] === ",") {
        position += 1;
        continue;
      }
      if (text[position] === "}") {
        position += 1;
        return out;
      }
      throw new Failure("Expected a comma or a closing brace.", position);
    }
  };

  const readArray = (path: (string | number)[], depth: number): unknown[] => {
    const out: unknown[] = [];
    position += 1;
    skipSpace();
    if (text[position] === "]") {
      position += 1;
      return out;
    }
    for (;;) {
      out.push(readValue([...path, out.length], depth));
      skipSpace();
      if (text[position] === ",") {
        position += 1;
        continue;
      }
      if (text[position] === "]") {
        position += 1;
        return out;
      }
      throw new Failure("Expected a comma or a closing bracket.", position);
    }
  };

  try {
    const value = readValue([], 0);
    skipSpace();
    if (position < text.length) {
      throw new Failure(
        "Text follows the end of the definition.",
        position,
        text.length,
      );
    }
    return { ok: true, located: { value, spans } };
  } catch (error) {
    if (error instanceof Failure) {
      return { ok: false, message: error.message, span: error.span };
    }
    throw error;
  }
}
