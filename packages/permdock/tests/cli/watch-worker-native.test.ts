import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import { watchReply } from "../../src/cli/generate/watch-worker.ts";

const imported = vi.hoisted((): string[] => []);

vi.mock(import("../../src/cli/core/optional.ts"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    jiti: () => {
      const real = actual.jiti();
      return {
        ...real,
        createJiti: (...args: Parameters<typeof real.createJiti>) => {
          const loader = real.createJiti(...args);
          // SAFETY: an object whose prototype is the loader has every loader member.
          return Object.assign(Object.create(loader) as typeof loader, {
            import: (id: string, options?: object) => {
              imported.push(id);
              return loader.import(id, options);
            },
          });
        },
      };
    },
  };
});

const dirs: string[] = [];

/**
 * `generate --watch` runs each cycle in a new worker, whose module cache is
 * empty, so it loads the config the way a plain `generate` does: Node first,
 * jiti only when Node cannot. Forcing jiti made `--watch` fail in a project
 * without the optional `jiti` peer while `generate` worked.
 */
describe("the generate watch worker", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
    imported.length = 0;
  });

  it("imports a config Node can load natively without jiti", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-watch-native-"));
    dirs.push(cwd);
    const config = join(cwd, "permdock.config.ts");
    writeFileSync(config, `export default { plugins: [] };\n`);
    await watchReply({ cwd, only: [], configFile: "permdock.config.ts" });
    expect(imported).not.toContain(config);
  });
});
