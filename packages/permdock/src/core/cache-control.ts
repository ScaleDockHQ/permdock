/** The `max-age` of a `Cache-Control` header, in whole seconds. */
export function cacheControlMaxAge(header: string | null): number | undefined {
  const match = /max-age=(\d+)/iu.exec(header ?? "");
  return match?.[1] === undefined ? undefined : Math.trunc(Number(match[1]));
}

export function clampTtl(
  seconds: number,
  minTtl: number,
  maxTtl: number,
): number {
  return Math.min(maxTtl, Math.max(minTtl, seconds));
}
