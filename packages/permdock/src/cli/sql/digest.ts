import { bundleDigest } from "./policy-bundle.ts";

const DIGEST = /^(-- permdock helpers \(.*\)) (sha-256:[A-Za-z0-9_-]+)$/u;
const HELPERS_HEAD =
  /^(-- permdock helpers \(.*\))(?: sha-256:[A-Za-z0-9_-]+)?$/u;

/**
 * Adds (or replaces) the `sha-256:` digest of everything after the first line
 * on that line, so a reader can tell a generated helpers file from an edited or
 * older one. The digest covers the text a database executes, not the version of
 * the CLI, so a release that writes the same helpers writes the same bytes.
 */
export function stampHelpers(text: string): string {
  const newline = text.indexOf("\n");
  if (newline < 0) {
    return text;
  }
  const rawFirst = text.slice(0, newline);
  const first = rawFirst.replace(/ sha-256:[A-Za-z0-9_-]+$/u, "");
  const rest = text.slice(newline + 1);
  return `${first} ${bundleDigest(rest)}\n${rest}`;
}

/**
 * Re-stamps a helpers SQL file on its final bytes after splitting and
 * transformations (such as `declarativeSql`, `unguardAuthAdminGrants`, or
 * `moveUndiffed`). If line 1 is `-- permdock helpers (...)`, stamps line 1; if
 * that marker sits after a generated header, stamps that line against the
 * remaining bytes. Non-helper files are returned unchanged.
 */
export function stampSqlOutput(text: string): string {
  const lines = text.split("\n");
  const firstLine = lines[0] ?? "";
  if (HELPERS_HEAD.test(firstLine)) {
    return stampHelpers(text);
  }
  const markerIndex = lines.findIndex((line) => HELPERS_HEAD.test(line));
  if (markerIndex < 0) {
    return text;
  }
  const marker = (lines[markerIndex] ?? "").replace(
    / sha-256:[A-Za-z0-9_-]+$/u,
    "",
  );
  const rest = lines.slice(markerIndex + 1).join("\n");
  const stamped = `${marker} ${bundleDigest(rest)}`;
  return [
    ...lines.slice(0, markerIndex),
    stamped,
    ...lines.slice(markerIndex + 1),
  ].join("\n");
}

export type HelpersStamp = {
  /** The digest the first line states. */
  readonly stated: string;
  /** The digest of the text after that line. */
  readonly actual: string;
};

/**
 * The stamp of a helpers file, or `undefined` for text that carries none.
 * Checks line 1 first, then falls back to the first `-- permdock helpers (...)`
 * header line when preceded by a file banner.
 */
export function readStamp(text: string): HelpersStamp | undefined {
  const newline = text.indexOf("\n");
  if (newline < 0) {
    return undefined;
  }
  const first = DIGEST.exec(text.slice(0, newline));
  if (first?.[2] !== undefined) {
    return { stated: first[2], actual: bundleDigest(text.slice(newline + 1)) };
  }
  const lines = text.split("\n");
  for (let index = 1; index < Math.min(lines.length, 8); index += 1) {
    const match = DIGEST.exec(lines[index] ?? "");
    if (match?.[2] !== undefined) {
      const rest = lines.slice(index + 1).join("\n");
      return { stated: match[2], actual: bundleDigest(rest) };
    }
  }
  return undefined;
}
