import { describe, expect, it } from "vitest";

import {
  parseSignatureInput,
  signatureBase,
} from "../../src/server/message-signature.ts";

const URL_WITH_QUERY =
  "https://Example.com:443/path?param=value&foo=bar&baz=batman&qux=&a%20b=c%20d!&twice=1&twice=2#frag";

/** The base line of one covered component, without its identifier. */
function lineOf(
  component: string,
  headers: Readonly<Record<string, string>> = {},
  url = URL_WITH_QUERY,
): string | undefined {
  const [signature] =
    parseSignatureInput(`sig1=(${component});created=1`) ?? [];
  const request = new Request(url, { headers });
  const base =
    signature === undefined ? undefined : signatureBase(request, signature);
  const text = base === undefined ? undefined : new TextDecoder().decode(base);
  return text?.split("\n")[0]?.slice(component.length + 2);
}

describe("RFC 9421 section 2.2 derived components", () => {
  it.each([
    ['"@authority"', "example.com"],
    [
      '"@target-uri"',
      URL_WITH_QUERY.replace("E", "e").replace(":443", "").replace("#frag", ""),
    ],
    ['"@path"', "/path"],
    ['"@query-param";name="baz"', "batman"],
    ['"@query-param";name="qux"', ""],
    ['"@query-param";name="a%20b"', "c%20d%21"],
  ])("%s is %s", (component, value) => {
    expect(lineOf(component)).toBe(value);
  });

  it("section 2.2.7: an absent query is a single question mark", () => {
    expect(lineOf('"@query"', {}, "https://example.com/path")).toBe("?");
  });

  it.each([
    ["a repeated query parameter", '"@query-param";name="twice"'],
    ["an absent query parameter", '"@query-param";name="nope"'],
    ["@query-param without a name", '"@query-param"'],
    ["a derived component with a parameter", '"@method";sf'],
    ["a response component", '"@status"'],
  ])("cannot cover %s", (_, component) => {
    expect(lineOf(component)).toBeUndefined();
  });
});

describe("RFC 9421 section 2.1 field components", () => {
  const headers = {
    "Example-Dict": "a=1,    b=2;x=1;y=2,   c=(a   b   c), d",
    Priority: "u=1,  i,   x=?1",
    "Signature-Agent": 'sig1="https://a.example";type=jwks_uri, other="x"',
    "X-Text": "  value, with: comma  ",
  };

  it.each([
    ['"example-dict";key="a"', "1"],
    ['"example-dict";key="d"', "?1"],
    ['"example-dict";key="b"', "2;x=1;y=2"],
    ['"example-dict";key="c"', "(a b c)"],
    ['"signature-agent";key="sig1"', '"https://a.example";type=jwks_uri'],
    ['"priority";sf', "u=1, i, x"],
    ['"priority";sf;key="u"', "1"],
    ['"x-text"', "value, with: comma"],
    ['"x-text";bs', `:${btoa("value, with: comma")}:`],
  ])("%s is %s", (component, value) => {
    expect(lineOf(component, headers)).toBe(value);
  });

  it.each([
    ["a missing dictionary member", '"example-dict";key="z"'],
    ["a key of a field that is not a dictionary", '"x-text";key="a"'],
    ["sf on a field of unknown type", '"example-dict";sf'],
    ["a request component of a response", '"x-text";req'],
    ["a trailer", '"x-text";tr'],
    ["bs together with key", '"example-dict";bs;key="a"'],
    ["an unknown parameter", '"x-text";other'],
    ["an upper-case field name", '"X-Text"'],
    ["an absent field", '"x-none"'],
  ])("cannot cover %s", (_, component) => {
    expect(lineOf(component, headers)).toBeUndefined();
  });

  it("section 2.5: a component covered twice has no base", () => {
    expect(lineOf('"@method" "@method"')).toBeUndefined();
    expect(
      lineOf('"example-dict";key="a" "example-dict";key="b"', headers),
    ).toBeDefined();
  });
});

describe("Signature-Input", () => {
  it.each([
    ["a trailing comma", 'sig1=("@method"),'],
    ["items that are not separated", 'sig1=("@method""@path")'],
    ["a token component", "sig1=(a)"],
    [
      "a number with too many digits",
      'sig1=("@method");created=1234567890123456',
    ],
    ["one member that is not a list", 'sig1=("@method"), sig2=1'],
    ["an empty field", ""],
  ])("does not parse with %s", (_, field) => {
    expect(parseSignatureInput(field)).toBeUndefined();
  });

  it("serializes the parameters in canonical form", () => {
    expect(
      parseSignatureInput(
        'a=( "@method"  );created=1;  keyid="q\\"z";w=1.50;f=?0;t=2.0, b=()',
      )?.map(({ label, signatureParams }) => [label, signatureParams]),
    ).toStrictEqual([
      ["a", '("@method");created=1;keyid="q\\"z";w=1.5;f=?0;t=2.0'],
      ["b", "()"],
    ]);
  });
});
