/**
 * The part of Structured Fields (RFC 9651) that HTTP Message Signatures and
 * `Signature-Agent` use: dictionaries, inner lists, items and parameters. Each
 * value keeps its canonical serialization, which a signature base is built
 * from.
 */

export type BareItem = {
  readonly kind: "string" | "token" | "number" | "boolean" | "bytes";
  readonly value: string | number | boolean | Uint8Array;
  readonly text: string;
};

export type Parameters = ReadonlyMap<string, BareItem>;

export type Item = { readonly bare: BareItem; readonly params: Parameters };

export type InnerList = {
  readonly items: readonly Item[];
  readonly params: Parameters;
};

export type Member = Item | InnerList;

type Cursor = { readonly input: string; at: number };

const TRUE: BareItem = { kind: "boolean", value: true, text: "?1" };
const MAX_INTEGER_DIGITS = 15;

class FieldSyntaxError extends Error {
  public override readonly name = "FieldSyntaxError" as const;
}

/** Consumes a match of the sticky `pattern` at the cursor. */
function take(cursor: Cursor, pattern: RegExp): string | undefined {
  const sticky = new RegExp(pattern.source, "uy");
  sticky.lastIndex = cursor.at;
  const match = sticky.exec(cursor.input)?.[0];
  cursor.at += match?.length ?? 0;
  return match;
}

function expectMatch(cursor: Cursor, pattern: RegExp): string {
  const match = take(cursor, pattern);
  if (match === undefined) {
    throw new FieldSyntaxError("not a structured field");
  }
  return match;
}

function bytesItem(raw: string): BareItem {
  const binary = atob(raw.slice(1, -1));
  return {
    kind: "bytes",
    value: Uint8Array.from(binary, (char) => char.codePointAt(0) ?? 0),
    text: `:${btoa(binary)}:`,
  };
}

function numberItem(raw: string): BareItem {
  const value = Number(raw);
  if (
    raw.replace(/^-/u, "").replace(/\..*$/u, "").length > MAX_INTEGER_DIGITS
  ) {
    throw new FieldSyntaxError("number out of range");
  }
  const text =
    raw.includes(".") && Number.isInteger(value)
      ? value.toFixed(1)
      : String(value);
  return { kind: "number", value, text };
}

function parseBare(cursor: Cursor): BareItem {
  const quoted = take(
    cursor,
    /"(?:[\u0020\u0021\u0023-\u005B\u005D-\u007E]|\\["\\])*"/u,
  );
  if (quoted !== undefined) {
    const value = quoted.slice(1, -1).replaceAll(/\\(["\\])/gu, "$1");
    return { kind: "string", value, text: quoted };
  }
  const token = take(cursor, /[A-Za-z*][\w!#$%&'*+\-.^`|~:/]*/u);
  if (token !== undefined) {
    return { kind: "token", value: token, text: token };
  }
  const number = take(cursor, /-?\d+(?:\.\d{1,3})?/u);
  if (number !== undefined) {
    return numberItem(number);
  }
  const bytes = take(cursor, /:[A-Za-z0-9+/=]*:/u);
  if (bytes !== undefined) {
    return bytesItem(bytes);
  }
  const boolean = expectMatch(cursor, /\?[01]/u);
  return { kind: "boolean", value: boolean === "?1", text: boolean };
}

const KEY = /[a-z*][a-z0-9_\-.*]*/u;

function parseParams(cursor: Cursor): Parameters {
  const params = new Map<string, BareItem>();
  while (take(cursor, /; */u) !== undefined) {
    const key = expectMatch(cursor, KEY);
    const value = take(cursor, /[=]/u) === undefined ? TRUE : parseBare(cursor);
    params.delete(key);
    params.set(key, value);
  }
  return params;
}

function parseItem(cursor: Cursor): Item {
  const bare = parseBare(cursor);
  return { bare, params: parseParams(cursor) };
}

function parseMember(cursor: Cursor): Member {
  if (take(cursor, /\( */u) === undefined) {
    return parseItem(cursor);
  }
  const items: Item[] = [];
  while (take(cursor, /\)/u) === undefined) {
    items.push(parseItem(cursor));
    // Items are separated by spaces; the list may end right after one.
    if (take(cursor, / +/u) === undefined && cursor.input[cursor.at] !== ")") {
      throw new FieldSyntaxError("unclosed inner list");
    }
  }
  return { items, params: parseParams(cursor) };
}

function parsed<T>(field: string, read: (cursor: Cursor) => T): T | undefined {
  const cursor: Cursor = { input: field.trim(), at: 0 };
  try {
    const value = read(cursor);
    return cursor.at === cursor.input.length ? value : undefined;
  } catch {
    return undefined;
  }
}

/** A Dictionary field, or `undefined` when it does not parse. */
export function parseDictionary(
  field: string,
): ReadonlyMap<string, Member> | undefined {
  return parsed(field, (cursor) => {
    const members = new Map<string, Member>();
    while (cursor.at < cursor.input.length) {
      const key = expectMatch(cursor, KEY);
      const member =
        take(cursor, /[=]/u) === undefined
          ? { bare: TRUE, params: parseParams(cursor) }
          : parseMember(cursor);
      members.delete(key);
      members.set(key, member);
      if (cursor.at < cursor.input.length) {
        expectMatch(cursor, /[ \t]*,[ \t]*(?!$)/u);
      }
    }
    return members;
  });
}

/** An Item field, or `undefined` when it does not parse. */
export function parseItemField(field: string): Item | undefined {
  return parsed(field, parseItem);
}

export function serializeParams(params: Parameters): string {
  return [...params]
    .map(([key, { kind, value, text }]) =>
      kind === "boolean" && value === true ? `;${key}` : `;${key}=${text}`,
    )
    .join("");
}

export function serializeMember(member: Member): string {
  return "items" in member
    ? `(${member.items.map(serializeMember).join(" ")})${serializeParams(member.params)}`
    : `${member.bare.text}${serializeParams(member.params)}`;
}

export function stringOf(item: BareItem | undefined): string | undefined {
  return item?.kind === "string" && typeof item.value === "string"
    ? item.value
    : undefined;
}
