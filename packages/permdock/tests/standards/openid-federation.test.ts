import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Decision } from "../../src/core/decision.ts";

import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { federationTrust, remotePdp } from "../../src/pdp/index.ts";
import {
  applyMetadataPolicy,
  resolveMetadataPolicy,
} from "../../src/pdp/metadata-policy.ts";
import { requestUrl } from "../fakes/fetch.ts";
import { reasonOf } from "../fixtures/decisions.ts";
import {
  ANCHOR,
  ENTITY_TYPE,
  PDP,
  PDP_METADATA,
  federation,
  jwksOf,
  serve,
} from "../pdp/federation-kit.ts";

const permissions = definePermissions({
  post: resource(z.object({ id: z.string() }), { id: "id", actions: ["read"] }),
});

describe("openid federation 1.1", () => {
  // Section 6.1.5, figures 8 to 12.
  it("resolves the example metadata policy of the specification", () => {
    const anchor = {
      metadata_policy: {
        openid_relying_party: {
          grant_types: {
            default: ["authorization_code"],
            subset_of: ["authorization_code", "refresh_token"],
            superset_of: ["authorization_code"],
          },
          token_endpoint_auth_method: {
            one_of: ["private_key_jwt", "self_signed_tls_client_auth"],
            essential: true,
          },
          token_endpoint_auth_signing_alg: { one_of: ["PS256", "ES256"] },
          subject_type: { value: "pairwise" },
          contacts: { add: ["helpdesk@federation.example.org"] },
        },
      },
    };
    const intermediate = {
      metadata_policy: {
        openid_relying_party: {
          grant_types: { subset_of: ["authorization_code"] },
          token_endpoint_auth_method: {
            one_of: ["self_signed_tls_client_auth"],
          },
          contacts: { add: ["helpdesk@org.example.org"] },
        },
      },
    };
    const policy = resolveMetadataPolicy([anchor, intermediate]);
    expect(
      Object.fromEntries(policy.get("openid_relying_party") ?? []),
    ).toStrictEqual({
      grant_types: {
        default: ["authorization_code"],
        superset_of: ["authorization_code"],
        subset_of: ["authorization_code"],
      },
      token_endpoint_auth_method: {
        one_of: ["self_signed_tls_client_auth"],
        essential: true,
      },
      token_endpoint_auth_signing_alg: { one_of: ["PS256", "ES256"] },
      subject_type: { value: "pairwise" },
      contacts: {
        add: ["helpdesk@federation.example.org", "helpdesk@org.example.org"],
      },
    });
    expect(
      applyMetadataPolicy(policy, "openid_relying_party", {
        redirect_uris: ["https://rp.example.org/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "self_signed_tls_client_auth",
        contacts: ["rp_admins@rp.example.org"],
        sector_identifier_uri: "https://org.example.org/sector-ids.json",
        policy_uri: "https://org.example.org/policy.html",
      }),
    ).toStrictEqual({
      redirect_uris: ["https://rp.example.org/callback"],
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "self_signed_tls_client_auth",
      subject_type: "pairwise",
      sector_identifier_uri: "https://org.example.org/sector-ids.json",
      policy_uri: "https://org.example.org/policy.html",
      contacts: [
        "rp_admins@rp.example.org",
        "helpdesk@federation.example.org",
        "helpdesk@org.example.org",
      ],
    });
  });

  describe("a remote PDP", () => {
    async function decide(
      metadata: Readonly<Record<string, unknown>>,
    ): Promise<{
      readonly decision: Decision;
      readonly urls: readonly string[];
    }> {
      const { anchor, operator, pdp } = await federation();
      const net = serve([
        anchor,
        operator,
        {
          ...pdp,
          claims: { ...pdp.claims, metadata: { [ENTITY_TYPE]: metadata } },
        },
      ]);
      const urls: string[] = [];
      const provider = remotePdp({
        url: PDP,
        trust: federationTrust({
          trustAnchors: { [ANCHOR]: jwksOf(anchor.pair) },
          entityType: ENTITY_TYPE,
          fetch: net.fetch,
        }),
        fetch: (input) => {
          urls.push(requestUrl(input));
          return Promise.resolve(Response.json({ decision: true }));
        },
      });
      return {
        decision: await provider.decide({
          permission: permissions.post.read,
          data: { id: "p1" },
          subject: { principal: { id: "u1" }, context: {} },
          local: { outcome: "denied", denials: [], alternatives: [] },
        }),
        urls,
      };
    }

    it.each([
      [
        "names another PDP",
        { ...PDP_METADATA, policy_decision_point: "https://other.example" },
      ],
      [
        "places its endpoint on another origin",
        {
          ...PDP_METADATA,
          access_evaluation_endpoint: "https://other.example/evaluate",
        },
      ],
      ["is empty", {}],
    ])("denies when its metadata %s", async (_name, metadata) => {
      const { decision, urls } = await decide(metadata);
      expect(reasonOf(decision)).toBe("pdp-unavailable");
      expect(urls).toStrictEqual([]);
    });

    it("is asked at the endpoint of its trust chain, without discovery", async () => {
      const { decision, urls } = await decide(PDP_METADATA);
      expect(decision.outcome).toBe("granted");
      expect(urls).toStrictEqual([PDP_METADATA.access_evaluation_endpoint]);
    });
  });
});
