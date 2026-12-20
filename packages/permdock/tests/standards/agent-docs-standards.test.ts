import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  readlinkSync,
} from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const ROOT = path.resolve(import.meta.dirname, "../../../..");
const SKILLS = path.join(ROOT, "packages/permdock/skills");
const DOCS = path.join(ROOT, "apps/docs/content/docs");

function read(file: string): string {
  return readFileSync(path.join(ROOT, file), "utf8");
}

function frontmatter(text: string): Record<string, unknown> {
  const match = /^---\n([\s\S]*?)\n---\n/u.exec(text);
  if (match?.[1] === undefined) {
    return {};
  }
  const parsed: unknown = parse(match[1]);
  return parsed !== null && typeof parsed === "object"
    ? Object.fromEntries(Object.entries(parsed))
    : {};
}

function json(file: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(read(file));
  return parsed !== null && typeof parsed === "object"
    ? Object.fromEntries(Object.entries(parsed))
    : {};
}

function mdxFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      return mdxFiles(file);
    }
    return entry.name.endsWith(".mdx") ? [file] : [];
  });
}

const skillNames = readdirSync(SKILLS, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name);

describe("Agent Skills specification: SKILL.md", () => {
  it.each(skillNames)(
    "%s has a spec-conformant name matching its folder",
    (folder) => {
      const meta = frontmatter(
        readFileSync(path.join(SKILLS, folder, "SKILL.md"), "utf8"),
      );
      const name = meta["name"];
      expect(name).toBeTypeOf("string");
      expect(name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/u);
      expect(String(name).length).toBeLessThanOrEqual(64);
      expect(name).toBe(folder);
    },
  );

  it.each(skillNames)(
    "%s has a description of at most 1024 characters",
    (folder) => {
      const meta = frontmatter(
        readFileSync(path.join(SKILLS, folder, "SKILL.md"), "utf8"),
      );
      const description = meta["description"];
      expect(typeof description === "string" && description.trim() !== "").toBe(
        true,
      );
      expect(String(description).length).toBeLessThanOrEqual(1024);
    },
  );

  it.each(skillNames)(
    "%s keeps its body under the spec's 500 lines and 5,000 tokens",
    (folder) => {
      const text = readFileSync(path.join(SKILLS, folder, "SKILL.md"), "utf8");
      const body = text.replace(/^---\n[\s\S]*?\n---\n/u, "");
      // About 4 characters a token for English prose with code identifiers.
      expect({
        lines: body.split("\n").length <= 500,
        tokens: Math.ceil(body.length / 4) <= 5000,
      }).toStrictEqual({ lines: true, tokens: true });
    },
  );

  it.each(skillNames)(
    "%s carries license MIT and a string-to-string metadata map",
    (folder) => {
      const meta = frontmatter(
        readFileSync(path.join(SKILLS, folder, "SKILL.md"), "utf8"),
      );
      expect(meta["license"]).toBe("MIT");
      const metadata = meta["metadata"];
      expect(metadata !== null && typeof metadata === "object").toBe(true);
      for (const value of Object.values(Object.assign({}, metadata))) {
        expect(value).toBeTypeOf("string");
      }
      for (const key of Object.keys(meta)) {
        expect([
          "name",
          "description",
          "license",
          "compatibility",
          "metadata",
          "allowed-tools",
        ]).toContain(key);
      }
    },
  );
});

describe("Claude Code plugin marketplace", () => {
  it("every plugin skill path is a skill folder that exists", () => {
    const marketplace = json(".claude-plugin/marketplace.json");
    const plugins = marketplace["plugins"];
    expect(Array.isArray(plugins)).toBe(true);
    for (const plugin of Array.isArray(plugins) ? plugins : []) {
      const source = String(Reflect.get(Object.assign({}, plugin), "source"));
      const skills: unknown = Reflect.get(Object.assign({}, plugin), "skills");
      const listed = Array.isArray(skills) ? skills.map(String) : [];
      expect(
        listed.map((entryPath) => path.basename(entryPath)).toSorted(),
      ).toStrictEqual(skillNames.toSorted());
      for (const entryPath of listed) {
        expect(existsSync(path.join(ROOT, source, entryPath, "SKILL.md"))).toBe(
          true,
        );
      }
    }
  });
});

describe("AGENTS.md and CLAUDE.md", () => {
  it("CLAUDE.md is the single line @AGENTS.md", () => {
    expect(read("CLAUDE.md").trim()).toBe("@AGENTS.md");
  });

  it("AGENTS.md stays under 12 KB, not counting the managed turbo block", () => {
    const agents = read("AGENTS.md");
    const marker = agents.indexOf("<!-- BEGIN:turborepo-agent-rules -->");
    expect(marker).toBeGreaterThan(0);
    expect(Buffer.byteLength(agents.slice(0, marker))).toBeLessThan(12 * 1024);
  });

  it("the ReUI rule is scoped to the UI folders and AGENTS.md carries no copy of it", () => {
    const meta = frontmatter(read(".agents/rules/reui.mdc"));
    expect({
      alwaysApply: meta["alwaysApply"],
      paths: meta["paths"],
      block: read("AGENTS.md").includes("<!-- BEGIN:reui-agent-rules -->"),
    }).toStrictEqual({
      alwaysApply: false,
      paths: ["apps/docs/**", "apps/marketing/**", "packages/ui/**"],
      block: false,
    });
  });

  it("every rule has Cursor and Claude Code frontmatter, a row in the rules index and a symlink", () => {
    const agents = read("AGENTS.md");
    const rulesIndex = read("docs/agents/rules-index.md");
    expect(agents).toContain("docs/agents/rules-index.md");
    const rules = readdirSync(path.join(ROOT, ".agents/rules")).filter((file) =>
      file.endsWith(".mdc"),
    );
    for (const file of rules) {
      const meta = frontmatter(read(`.agents/rules/${file}`));
      const name = file.replace(/\.mdc$/u, "");
      const link = path.join(ROOT, ".claude/rules", `${name}.md`);
      expect({
        rule: name,
        description: typeof meta["description"],
        alwaysApply: typeof meta["alwaysApply"],
        row: rulesIndex.includes(`\`${file}\``),
        symlink: existsSync(link) && lstatSync(link).isSymbolicLink(),
        target: existsSync(link) ? readlinkSync(link) : undefined,
      }).toStrictEqual({
        rule: name,
        description: "string",
        alwaysApply: "boolean",
        row: true,
        symlink: true,
        target: `../../.agents/rules/${file}`,
      });
      if (meta["alwaysApply"] !== true) {
        expect({
          rule: name,
          paths: Array.isArray(meta["paths"]),
        }).toStrictEqual({ rule: name, paths: true });
      }
    }
  });
});

function rootScripts(): Record<string, string> {
  const scripts = json("package.json")["scripts"];
  return scripts !== null && typeof scripts === "object"
    ? Object.fromEntries(
        Object.entries(scripts).filter(
          (entry): entry is [string, string] => typeof entry[1] === "string",
        ),
      )
    : {};
}

describe("agent instructions stay true", () => {
  const instructionFiles = [
    "AGENTS.md",
    ...readdirSync(path.join(ROOT, ".agents/rules"))
      .filter((file) => file.endsWith(".mdc"))
      .map((file) => `.agents/rules/${file}`),
  ];

  it("every `pnpm <script>` they name is a root script", () => {
    const scripts = new Set(Object.keys(rootScripts()));
    const builtins = new Set(["install", "exec", "add", "why", "dlx", "view"]);
    const unknown = instructionFiles.flatMap((file) =>
      [...read(file).matchAll(/`pnpm (?:run )?([a-z][\w:-]*)/gu)]
        .map((match) => match[1] ?? "")
        .filter((name) => !scripts.has(name) && !builtins.has(name))
        .map((name) => `${file}: pnpm ${name}`),
    );
    expect(unknown).toStrictEqual([]);
  });

  it("the source map names every folder of packages/permdock/src", () => {
    const map = read(".agents/rules/source-map.mdc");
    const missing = readdirSync(path.join(ROOT, "packages/permdock/src"), {
      withFileTypes: true,
    })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .filter((name) => !map.includes(`\`${name}\``) && !map.includes(name));
    expect(missing).toStrictEqual([]);
  });

  it("hook and gate Turbo calls unset the sandbox TURBO_CACHE_DIR", () => {
    const calls = [
      ...read("lefthook.yml").split("\n"),
      ...Object.entries(rootScripts()).map(
        ([name, body]) => `${name}: ${body}`,
      ),
    ].filter((line) =>
      /(?:^|\s)(?:node_modules\/\.bin\/)?turbo run/u.test(line),
    );
    expect(
      calls.filter(
        (line) =>
          !line.startsWith("dev") && !line.includes("env -u TURBO_CACHE_DIR"),
      ),
    ).toStrictEqual([]);
  });

  it("the ReUI rule is scoped and AGENTS.md carries no copy of it", () => {
    const meta = frontmatter(read(".agents/rules/reui.mdc"));
    expect(meta["alwaysApply"]).toBe(false);
    expect(read("AGENTS.md")).not.toContain("BEGIN:reui-agent-rules");
  });
});

describe("MCP Registry server.json", () => {
  it("names the docs server in reverse-DNS form with a streamable-http remote", () => {
    const server = json("server.json");
    expect(server["$schema"]).toMatch(
      /^https:\/\/static\.modelcontextprotocol\.io\/schemas\/[\d-]+\/server\.schema\.json$/u,
    );
    expect(server["name"]).toMatch(/^io\.github\.[a-z0-9-]+\/[a-z0-9-]+$/u);
    expect(String(server["description"]).length).toBeLessThanOrEqual(100);
    expect(server["version"]).toMatch(/^\d+\.\d+\.\d+/u);
    expect(server["remotes"]).toStrictEqual([
      { type: "streamable-http", url: "https://permdock.com/docs/mcp" },
    ]);
  });
});

describe("docs pages are agent-readable", () => {
  it("every page has a title and a description in its frontmatter", () => {
    for (const file of mdxFiles(DOCS)) {
      const meta = frontmatter(readFileSync(file, "utf8"));
      expect({
        file: file.slice(DOCS.length),
        title: typeof meta["title"],
        description: typeof meta["description"],
      }).toStrictEqual({
        file: file.slice(DOCS.length),
        title: "string",
        description: "string",
      });
    }
  });
});
