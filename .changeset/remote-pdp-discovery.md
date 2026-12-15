---
"permdock": minor
---

`remotePdp` from `permdock/pdp` follows AuthZEN 1.0 discovery, so a path-scoped PDP is found and a mixed-up metadata document cannot redirect evaluations.

- The metadata URL of `https://pdp.example.com/tenant1` is `https://pdp.example.com/.well-known/authzen-configuration/tenant1`. The old place, after the path, is still read when that answers 404.
- **Breaking:** metadata must name the configured `url` as its `policy_decision_point`. A document without one, or one that names another PDP, denies every check with `pdp-unavailable`.
- **Breaking:** an advertised endpoint must be `https` and on the origin of `url`. List other origins in the new option `endpointOrigins`.
- **Breaking:** a plain `http` `url` throws a `TypeError`, except on a loopback host.

To upgrade, set `url` to the exact `policy_decision_point` of your PDP. For a PDP without metadata, or one reached over plain `http` inside a private network, name the endpoint: `endpoints: { evaluation: "http://pdp.internal/access/v1/evaluation" }`.
