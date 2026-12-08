/** Where `permdock supabase inspect --out` writes the manifest by default. */
export const MANIFEST_FILE = "permdock.manifest.json";

/** The line width of the repo formatters (oxfmt and Prettier default to 80). */
const WIDTH = 80;
const INDENT = "  ";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function isObject(value: Json): value is { [key: string]: Json } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function size(value: Json): number {
  if (Array.isArray(value)) {
    return value.length;
  }
  return isObject(value) ? Object.keys(value).length : 0;
}

/**
 * An array of two or more objects, or of two or more arrays, each with more
 * than one entry, always breaks one element per line in Prettier and oxfmt.
 */
function breaksAlways(value: Json): boolean {
  if (!Array.isArray(value) || value.length < 2) {
    return false;
  }
  const [first] = value;
  const array = Array.isArray(first);
  return value.every(
    (item) => (array ? Array.isArray(item) : isObject(item)) && size(item) > 1,
  );
}

/** Whether nothing in `value` forces a line break. */
function canFlatten(value: Json): boolean {
  if (breaksAlways(value)) {
    return false;
  }
  if (Array.isArray(value)) {
    return value.every(canFlatten);
  }
  // A formatter keeps an object on several lines when its first entry starts
  // on a new line, so every non-empty object stays expanded, as
  // `JSON.stringify(value, null, 2)` writes it.
  return !isObject(value) || size(value) === 0;
}

function flat(value: Json): string {
  if (Array.isArray(value)) {
    return `[${value.map(flat).join(", ")}]`;
  }
  if (isObject(value)) {
    const entries = Object.entries(value).map(
      ([key, item]) => `${JSON.stringify(key)}: ${flat(item)}`,
    );
    return entries.length === 0 ? "{}" : `{ ${entries.join(", ")} }`;
  }
  return JSON.stringify(value);
}

/** Numbers that do not fit on one line fill each line, as Prettier does. */
function filled(values: readonly number[], indent: string): string {
  const inner = `${indent}${INDENT}`;
  const lines: string[] = [];
  let line = "";
  for (const [index, item] of values.entries()) {
    const text = `${String(item)}${index < values.length - 1 ? "," : ""}`;
    const next = line === "" ? text : `${line} ${text}`;
    if (line !== "" && inner.length + next.length > WIDTH) {
      lines.push(line);
      line = text;
    } else {
      line = next;
    }
  }
  lines.push(line);
  return `[\n${lines.map((text) => `${inner}${text}`).join("\n")}\n${indent}]`;
}

function isNumbers(value: readonly Json[]): value is readonly number[] {
  return value.length > 1 && value.every((item) => typeof item === "number");
}

/**
 * `value` at `indent`, after `before` characters on its line and with `after`
 * characters (a comma) behind it: on one line when that fits in the width,
 * otherwise one entry per line.
 */
function print(
  value: Json,
  indent: string,
  before: number,
  after: number,
): string {
  if (size(value) === 0) {
    return flat(value);
  }
  if (
    canFlatten(value) &&
    indent.length + before + flat(value).length + after <= WIDTH
  ) {
    return flat(value);
  }
  const inner = `${indent}${INDENT}`;
  if (Array.isArray(value)) {
    if (isNumbers(value)) {
      return filled(value, indent);
    }
    const items = value.map((item, index) => {
      const comma = index < value.length - 1 ? "," : "";
      return `${inner}${print(item, inner, 0, comma.length)}${comma}`;
    });
    return `[\n${items.join("\n")}\n${indent}]`;
  }
  const entries = Object.entries(isObject(value) ? value : {});
  const items = entries.map(([key, item], index) => {
    const name = `${JSON.stringify(key)}: `;
    const comma = index < entries.length - 1 ? "," : "";
    return `${inner}${name}${print(item, inner, name.length, comma.length)}${comma}`;
  });
  return `{\n${items.join("\n")}\n${indent}}`;
}

/**
 * The bytes `permdock supabase inspect --out` and `permdock cloud pull` write:
 * JSON laid out as oxfmt and Prettier lay out a `.json` file at 80 columns, so
 * a formatter run over a project leaves the manifest unchanged and `generate
 * --check` stays clean.
 */
export function formatManifestJson(manifest: unknown): string {
  // SAFETY: a JSON round trip turns any value into plain JSON data.
  const value = JSON.parse(JSON.stringify(manifest) ?? "null") as Json;
  return `${print(value, "", 0, 0)}\n`;
}
