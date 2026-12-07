import { describe, expect, it } from "vitest";

import type { DoctorFiles } from "../../src/cli/shared/doctor-types.ts";

import { loadProject } from "../../src/cli/project/project.ts";
import { NOW, quietIo } from "./doctor-kit.ts";

describe(loadProject, () => {
  it("reads each file once for the project", () => {
    const reads: string[] = [];
    const files: DoctorFiles = {
      exists: () => true,
      read: (path) => {
        reads.push(path);
        return `text of ${path}`;
      },
      list: () => [],
      isDirectory: () => false,
    };
    const project = loadProject({
      cwd: "/app",
      config: {},
      now: NOW,
      io: quietIo,
      files,
    });
    expect(project.files.read("/app/a.sql")).toBe("text of /app/a.sql");
    expect(project.files.read("/app/a.sql")).toBe("text of /app/a.sql");
    expect(project.files.read("/app/b.sql")).toBe("text of /app/b.sql");
    expect(reads).toStrictEqual(["/app/a.sql", "/app/b.sql"]);
  });
});
