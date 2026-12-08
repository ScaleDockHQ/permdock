import { deflateRawSync } from "node:zlib";
import { describe, expect, test } from "vitest";

import { DEFAULT_PRESET, presetText } from "../../lib/playground/presets";
import {
  SHARE_PARAM_LIMIT,
  decodeDefinition,
  encodeDefinition,
} from "../../lib/playground/share";

function base64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

describe("share links", () => {
  test("round-trips a preset through the d parameter", async () => {
    const text = presetText(DEFAULT_PRESET);
    const encoded = await encodeDefinition(text);
    expect(encoded.ok).toBe(true);
    if (encoded.ok) {
      expect(encoded.value).toMatch(/^[\w-]+$/u);
      expect(await decodeDefinition(encoded.value)).toBe(text);
    }
  });

  test("refuses to encode a text whose link passes the limit", async () => {
    const random = base64Url(crypto.getRandomValues(new Uint8Array(12_000)));
    expect(await encodeDefinition(random)).toStrictEqual({
      ok: false,
      reason: "too-large",
    });
  });

  test("rejects values that are empty, too long or not base64url", async () => {
    expect(await decodeDefinition("")).toBeUndefined();
    expect(
      await decodeDefinition("a".repeat(SHARE_PARAM_LIMIT + 1)),
    ).toBeUndefined();
    expect(await decodeDefinition("abc+/=")).toBeUndefined();
    expect(await decodeDefinition("<script>")).toBeUndefined();
  });

  test("rejects a value that is not deflate-raw", async () => {
    expect(
      await decodeDefinition(base64Url(new Uint8Array([255, 255, 255]))),
    ).toBeUndefined();
  });

  test("stops inflating a compression bomb at the limit", async () => {
    const bomb = deflateRawSync(Buffer.alloc(1024 * 1024, 32), { level: 9 });
    const value = base64Url(bomb);
    expect(value.length).toBeLessThanOrEqual(SHARE_PARAM_LIMIT);
    expect(await decodeDefinition(value)).toBeUndefined();
  });

  test("rejects text that is not UTF-8", async () => {
    const value = base64Url(deflateRawSync(Buffer.from([0xff, 0xfe, 0x41])));
    expect(await decodeDefinition(value)).toBeUndefined();
  });
});
