/** `text`, or `fallback` when `text` is empty. */
export function nonEmptyOr<T>(text: string, fallback: T): string | T {
  return text === "" ? fallback : text;
}
