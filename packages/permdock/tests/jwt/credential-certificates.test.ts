import { X509Certificate } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";

import type {
  CredentialTrustOptions,
  PresentationResult,
} from "../../src/jwt/index.ts";
import type { Pair } from "./workload-kit.ts";

import { credentialTrust, verifyPresentation } from "../../src/jwt/index.ts";
import fixture from "../fixtures/x509/issuer.json" with { type: "json" };
import {
  AUDIENCE,
  NONCE,
  STATUS_URI,
  VCT,
  issue,
  present,
  statusToken,
} from "./credential-kit.ts";
import { keyPair } from "./workload-kit.ts";

type Certificates = NonNullable<CredentialTrustOptions["certificates"]>;

const NAME = "Example Registry";
const anchor = new X509Certificate(Buffer.from(fixture.anchor, "base64"));

/** The recipe of `standards/openid4vp.mdx`. */
const certificates: Certificates = (chain) => {
  const [der = "", ...rest] = chain;
  const certificate = new X509Certificate(Buffer.from(der, "base64"));
  const now = new Date();
  return rest.length === 0 &&
    !certificate.ca &&
    certificate.validFromDate <= now &&
    now <= certificate.validToDate &&
    certificate.checkIssued(anchor) &&
    certificate.verify(anchor.publicKey)
    ? (/^CN=(.+)$/mu.exec(certificate.subject)?.[1] ?? null)
    : null;
};

const signingKey = async (jwk: JsonWebKey): Promise<Pair> => ({
  ...(await keyPair()),
  privateKey: await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  ),
});

describe("credentialTrust with certificates", () => {
  let issuer: Pair;
  let impostor: Pair;
  let holder: Pair;

  beforeAll(async () => {
    [issuer, impostor, holder] = await Promise.all([
      signingKey(fixture.key),
      signingKey(fixture.selfSignedKey),
      keyPair(),
    ]);
  });

  const verify = async (
    pair: Pair,
    header: Readonly<Record<string, unknown>>,
    options: Partial<CredentialTrustOptions> = {},
    claims: Readonly<Record<string, unknown>> = {},
  ): Promise<PresentationResult> =>
    verifyPresentation(
      {
        licence: [
          await present(
            holder,
            await issue(pair, holder, {
              header,
              claims: { iss: undefined, ...claims },
            }),
          ),
        ],
      },
      {
        nonce: NONCE,
        audience: AUDIENCE,
        credentials: {
          licence: {
            // SAFETY: the test sets certificates and never issuers.
            trust: credentialTrust({
              certificates,
              ...options,
            } as CredentialTrustOptions),
            vct: VCT,
            trustFramework: "example",
          },
        },
      },
    );

  it.each<[string, unknown]>([
    ["no chain", undefined],
    ["an empty chain", []],
    ["a chain that is a string", fixture.certificate],
    ["a PEM chain", ["-----BEGIN CERTIFICATE-----"]],
    ["too long a chain", Array.from({ length: 11 }, () => fixture.certificate)],
    ["the trust anchor in the chain", [fixture.certificate, fixture.anchor]],
  ])("refuses a credential with %s", async (_name, x5c) => {
    expect(await verify(issuer, { x5c })).toMatchObject({
      ok: false,
      cause: "wrong-issuer",
    });
  });

  it("refuses a self-signed certificate with the same name", async () => {
    expect(await verify(impostor, { x5c: [fixture.selfSigned] })).toMatchObject(
      { cause: "wrong-issuer" },
    );
  });

  it("refuses a signature the certificate's key did not make", async () => {
    expect(
      await verify(impostor, { x5c: [fixture.certificate] }),
    ).toMatchObject({ cause: "invalid-signature" });
  });

  it("refuses when the validation throws", async () => {
    expect(
      await verify(
        issuer,
        { x5c: [fixture.certificate] },
        { certificates: () => Promise.reject(new Error("no anchors")) },
      ),
    ).toMatchObject({ ok: false, cause: "malformed" });
  });

  it("names the issuer the validation returns, with or without a kid", async () => {
    for (const kid of ["k", undefined]) {
      expect(
        await verify(issuer, { kid, x5c: [fixture.certificate] }),
      ).toMatchObject({
        ok: true,
        verified: [{ verification: { credential: { issuer: NAME } } }],
      });
    }
  });

  it("validates the certificate of a status list for that purpose", async () => {
    const validate = vi.fn<Certificates>(certificates);
    const token = await statusToken(issuer, [0], 1, {
      header: { x5c: [fixture.certificate] },
    });
    expect(
      await verify(
        issuer,
        { x5c: [fixture.certificate] },
        {
          certificates: validate,
          fetch: () => Promise.resolve(new Response(token)),
        },
        { status: { status_list: { idx: 0, uri: STATUS_URI } } },
      ),
    ).toMatchObject({ ok: true });
    expect(validate.mock.calls.map(([, purpose]) => purpose)).toStrictEqual([
      "credential",
      "status",
    ]);
  });
});
