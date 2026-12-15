/**
 * The examples of the WIMSE drafts: the identity server key and the WIT of
 * draft-ietf-wimse-workload-creds-03 section 5.1, the request of
 * draft-ietf-wimse-wpt-02 figure 5, and the two requests of
 * draft-ietf-wimse-http-signature-09 section 3.7. The line folding is removed.
 */
export const IDENTITY_SERVER_JWK = {
  kty: "EC",
  kid: "June 5",
  crv: "P-256",
  x: "kXqnA2Op7hgd4zRMbw0iFcc_hDxUxhojxOFVGjE2gks",
  y: "n__VndPMR021-59UAs0b9qDTFT-EZtT6xSNs_xFskLo",
};

export const CREDS_WIT = [
  "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmY",
  "iOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQI",
  "iwieCI6IjFDWFh2ZmxOX0xWVnNJc1lYc1V2QjAzSm1sR1dlQ0hxUVZ1b3VDRjkyYmcifX0",
  "sImV4cCI6MTc0NTUxMjUxMCwiaWF0IjoxNzQ1NTA4OTEwLCJqdGkiOiJ4LV8xQ1RMMmNjY",
  "TNDU0U0Y3diX2wiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3NwZWNpZmljLXdvcmt",
  "sb2FkIn0.4kNF4FP1dshxHrFub2kRusiV9qK_xrGi0pbLG5hpOS3fR0izYZu5lPHei94TT",
  "vOvORJPT9jSVT-C6IIBattDbg",
].join("");

/** Valid until 1745510016, the `exp` of the proof. */
export const WPT_REQUEST = {
  url: "https://workload.example.com/path",
  wit: [
    "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmY",
    "iOnsiandrIjp7ImFsZyI6IkVkRFNBIiwiY3J2IjoiRWQyNTUxOSIsImt0eSI6Ik9LUCIsI",
    "ngiOiIxQ1hYdmZsTl9MVlZzSXNZWHNVdkIwM0ptbEdXZUNIcVFWdW91Q0Y5MmJnIn19LCJ",
    "leHAiOjE3NDU1MTI1MTAsImlhdCI6MTc0NTUwODkxMCwianRpIjoieC1fMUNUTDJjY2EzQ",
    "1NFNGN3Yl9sIiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zcGVjaWZpYy13b3JrbG9",
    "hZCJ9.ohKJ50QaW8ydALJwaA0Sz4ys3hcN_1S-aTZBytMGc3u8QWUmn5uxUDSonoZFAfZk",
    "1Ro1kR4vE_xa7mvoE37R-Q",
  ].join(""),
  authorization: [
    "WPT eyJhbGciOiJFZERTQSIsInR5cCI6IndwdCtqd3QifQ.eyJhdWQiOiJodHRwczovL3d",
    "vcmtsb2FkLmV4YW1wbGUuY29tL3BhdGgiLCJleHAiOjE3NDU1MTAwMTYsImp0aSI6Il9fY",
    "ndjNEVTQzNhY2MyTFRDMS1feCIsInd0aCI6Ilg5d2lQZ3EzamxTR3pBZWdIQ0doTk8xbEp",
    "nVWJEb0kxTWprYXQ1UUhKQjAifQ.sa5ZYHTeCx4AsurafaBJ2rrMnE7TBHBB47ZUT7yoiy",
    "z2lcGY5XAnpGPjPnzeRroJJiR7Nr_C5J7mexxrsHM3CQ",
  ].join(""),
};

/** Signed at 1789405135. The draft does not publish the key of the issuer. */
export const SIGNED_GET = {
  url: "https://svcb.example.com/gimme-ice-cream?flavor=vanilla",
  wit: [
    "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ",
    ".eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia2lkI",
    "joic3ZjLWEta2V5Iiwia3R5IjoiT0tQIiwieCI6IlFEWUxXYzMyVDhobGpRb29sRGkwdWt",
    "xWHR2TkIxaC1xTmJwZnV3WmtaRGcifX0sImV4cCI6MTc4OTQwNTQzNSwiaWF0IjoxNzg5N",
    "DA1MTM1LCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC0",
    "xNzg5NDA1MTM1OTUxMjQ5OTY1Iiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zdmNBI",
    "n0.XDaCtnf42Z4bYKqQxTkMGJ-Gtcg5iG7Z0QdBxj4J_d8Q4PVcoFwxfaeKnJD_iuTF8Nt",
    "_0eyZOiGYgngCk2omAg",
  ].join(""),
  input: [
    'sig1=("@method" "@path" "@query" "workload-identity-token");created=17',
    '89405135;expires=1789405435;nonce="abcd1111";tag="wimse-workload-to-wo',
    'rkload";wimse-aud="https://svcb.example.com/gimme-ice-cream";wimse-sig',
    "n-response",
  ].join(""),
  signature: [
    "sig1=:wfnk8T0ysp3a6bvqZAoeBoa2dFgRHooSel8jIAbKnbIP13cpy/O1J6xAYkziiUnV",
    "Q+NlMoR+ANDBHRwoB7ZIAA==:",
  ].join(""),
};

/** Signed at 1789405135, with a body. */
export const SIGNED_POST = {
  url: "https://svcc.example.com/inventory/cones",
  wit: [
    "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ",
    ".eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia2lkI",
    "joic3ZjLWIta2V5Iiwia3R5IjoiT0tQIiwieCI6IldVWnphYnV3bHdTOXhsaG5kdkxSTVd",
    "RZGt5amRPcVZ5U2l3cXFkNmJyTE0ifX0sImV4cCI6MTc4OTQwNTQzNywiaWF0IjoxNzg5N",
    "DA1MTM3LCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC0",
    "xNzg5NDA1MTM1OTUxNTEzODY2Iiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zdmNCI",
    "n0.T9hsSJX6aaMAbF5lnB47vHXj4k_cgOVRQtENfrdj0_Ut9vv5eEnGXcR_vqyfcm8mi-t",
    "Qyg57sEvfFuoseRoCBA",
  ].join(""),
  input: [
    'sig1=("@method" "@path" "@query" "workload-identity-token" "content-ty',
    'pe" "content-digest");created=1789405135;expires=1789405437;nonce="abc',
    'd3333";tag="wimse-workload-to-workload";wimse-aud="https://svcc.exampl',
    'e.com/inventory/cones";wimse-sign-response',
  ].join(""),
  signature: [
    "sig1=:EzNtEBAW99awIJtUjPxMqtHXYh0Y6MpOwzeMePSMCx6oqU2gh680rk5+B1zFD8Xv",
    "7TRRffiM6nCOd58u4bvGDg==:",
  ].join(""),
  digest: "sha-256=:TzKXT0tUEfiTFkjRzwE8nCFnQljMuX5xwJaJgJCp+1g=:",
  body: '{"flavor":"vanilla","amount":1}',
};
