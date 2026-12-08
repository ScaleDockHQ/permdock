import { SQL_BODY_LIMIT, playgroundSql } from "./sql";

function problem(status: number, title: string, detail: string): Response {
  return Response.json(
    { title, status, detail },
    { status, headers: { "Content-Type": "application/problem+json" } },
  );
}

async function boundedText(
  request: Request,
  limit: number,
): Promise<string | undefined> {
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > limit) {
    return undefined;
  }
  if (request.body === null) {
    return "";
  }
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      return text + decoder.decode();
    }
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return undefined;
    }
    text += decoder.decode(value, { stream: true });
  }
}

/**
 * `POST /docs/api/playground`: the body is the definition text, the answer the
 * generated SQL or the definition's diagnostics. Errors are RFC 9457 problem
 * documents.
 */
export async function handlePlaygroundRequest(
  request: Request,
): Promise<Response> {
  const type = request.headers.get("content-type") ?? "";
  if (!type.startsWith("text/plain")) {
    return problem(
      415,
      "Unsupported media type",
      "Send the definition as text/plain.",
    );
  }
  let text: string | undefined;
  try {
    text = await boundedText(request, SQL_BODY_LIMIT);
  } catch {
    return problem(400, "Invalid body", "The body is not UTF-8 text.");
  }
  if (text === undefined) {
    return problem(
      413,
      "Definition too large",
      `The playground reads at most ${String(SQL_BODY_LIMIT)} bytes.`,
    );
  }
  return Response.json(await playgroundSql(text), {
    headers: { "Cache-Control": "no-store" },
  });
}
