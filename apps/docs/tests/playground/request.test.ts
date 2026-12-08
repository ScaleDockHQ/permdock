import { describe, expect, test } from "vitest";

import { DEFAULT_PRESET, presetText } from "../../lib/playground/presets";
import { handlePlaygroundRequest } from "../../lib/playground/request";
import { SQL_BODY_LIMIT } from "../../lib/playground/sql";

const PLAYGROUND_URL = "https://example.test/docs/api/playground";

function post(body: BodyInit, headers: Record<string, string>): Request {
  return new Request(PLAYGROUND_URL, { method: "POST", body, headers });
}

describe(handlePlaygroundRequest, () => {
  test("answers 415 for a body that is not text/plain", async () => {
    const response = await handlePlaygroundRequest(
      post("{}", { "content-type": "application/json" }),
    );
    expect(response.status).toBe(415);
    expect(response.headers.get("content-type")).toBe(
      "application/problem+json",
    );
  });

  test("answers 413 when the declared length passes the limit", async () => {
    const response = await handlePlaygroundRequest(
      post("x", {
        "content-type": "text/plain",
        "content-length": String(SQL_BODY_LIMIT + 1),
      }),
    );
    expect(response.status).toBe(413);
  });

  test("answers 413 when the streamed body passes the limit", async () => {
    const chunk = new TextEncoder().encode("x".repeat(16_384));
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent > SQL_BODY_LIMIT) {
          controller.close();
          return;
        }
        sent += chunk.byteLength;
        controller.enqueue(chunk);
      },
    });
    const request = new Request(PLAYGROUND_URL, {
      method: "POST",
      body,
      headers: { "content-type": "text/plain" },
      // @ts-expect-error -- Node needs duplex for a streamed request body.
      duplex: "half",
    });
    const response = await handlePlaygroundRequest(request);
    expect(response.status).toBe(413);
  });

  test("answers 400 for a body that is not UTF-8", async () => {
    const response = await handlePlaygroundRequest(
      post(new Uint8Array([0xff, 0xfe]), { "content-type": "text/plain" }),
    );
    expect(response.status).toBe(400);
  });

  test("answers the generated SQL as JSON", async () => {
    const response = await handlePlaygroundRequest(
      post(presetText(DEFAULT_PRESET), {
        "content-type": "text/plain;charset=utf-8",
      }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const body: unknown = await response.json();
    expect(body).toMatchObject({ ok: true });
  });
});
