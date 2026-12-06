import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import {
  blockRemoteImagesUrlTransform,
  createImageUrlTransform,
  MessageResponse,
} from "@permdock/ui/components/ai-elements/message";

type Node = Parameters<typeof blockRemoteImagesUrlTransform>[2];

function element(tagName: string): Node {
  return { type: "element", tagName, properties: {}, children: [] };
}

describe(createImageUrlTransform, () => {
  it("drops remote image sources that are not on the allowlist", () => {
    const transform = createImageUrlTransform(["https://permdock.com"]);
    expect(
      transform(
        "https://attacker.example/pixel.png?q=secret",
        "src",
        element("img"),
      ),
    ).toBeNull();
    expect(
      transform("https://permdock.com/og.png", "src", element("img")),
    ).toBe("https://permdock.com/og.png");
  });

  it("keeps relative image sources and drops unparsable ones", () => {
    expect(
      blockRemoteImagesUrlTransform("/docs/diagram.png", "src", element("img")),
    ).toBe("/docs/diagram.png");
    expect(
      blockRemoteImagesUrlTransform(
        "//attacker.example/a.png",
        "src",
        element("img"),
      ),
    ).toBeNull();
    expect(
      blockRemoteImagesUrlTransform("not a url", "src", element("img")),
    ).toBeNull();
  });

  it("leaves links to Streamdown's default transform", () => {
    expect(
      blockRemoteImagesUrlTransform(
        "https://example.com/",
        "href",
        element("a"),
      ),
    ).toBe("https://example.com/");
  });
});

describe("Ask AI message rendering", () => {
  it("renders no remote image from model output by default", () => {
    const html = renderToStaticMarkup(
      createElement(
        MessageResponse,
        null,
        "See ![chart](https://attacker.example/pixel.png?q=secret)",
      ),
    );
    expect(html).not.toContain("attacker.example");
  });
});
