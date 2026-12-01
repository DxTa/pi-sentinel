import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { buildSrtCommandSpecAsync } from "./srt-command-spec.js";

const temp: string[] = [];
afterEach(async () => {
  await Promise.all(temp.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

async function makeRepo(): Promise<string> {
  const repo = await mkdtemp(path.join(tmpdir(), "pi-command-scan-"));
  temp.push(repo);
  await mkdir(path.join(repo, "src"), { recursive: true });
  await mkdir(path.join(repo, "private"), { recursive: true });
  await writeFile(path.join(repo, "src", "a.txt"), "ok");
  await writeFile(path.join(repo, "src", ".env"), "SECRET=1");
  await writeFile(path.join(repo, "private", ".env"), "SECRET=2");
  return repo;
}

function specFor(repo: string, command: string) {
  return buildSrtCommandSpecAsync({
    command,
    cwd: repo,
    repoRoot: repo,
    sandboxConfig: { enabled: true, backend: "srt", profiles: {}, defaultProfile: "online-dev", roBinds: [], rwBinds: [] } as never,
    profile: { name: "online-dev", network: true, allowDocker: false, roBinds: [], rwBinds: [], env: { allow: [], deny: [] }, maskedPaths: [] } as never,
  } as never);
}

describe("command-scoped masked scan", () => {
  it("masks secret files under a directory the command names", async () => {
    const repo = await makeRepo();
    const spec = await specFor(repo, "grep -r key src");

    expect(spec.maskedShimPlan.maskedDenyPaths.some((p) => p.endsWith(path.join("src", ".env")))).toBe(true);
  });

  it("does not mask secret files in workspace directories the command does not name", async () => {
    const repo = await makeRepo();
    const spec = await specFor(repo, "cat src/a.txt");

    expect(spec.maskedShimPlan.maskedDenyPaths.some((p) => p.endsWith(path.join("private", ".env")))).toBe(false);
  });

  it("walks no workspace directory for a command that names no path", async () => {
    const repo = await makeRepo();
    const spec = await specFor(repo, "git status");

    expect(spec.maskedShimPlan.maskedDenyPaths.some((p) => p.endsWith(path.join("private", ".env")))).toBe(false);
    expect(spec.maskedShimPlan.unscannedRoots).toEqual([]);
  });

  it("masks a secret file the command names directly", async () => {
    const repo = await makeRepo();
    const spec = await specFor(repo, "cat src/.env");

    expect(spec.maskedShimPlan.maskedDenyPaths.some((p) => p.endsWith(path.join("src", ".env")))).toBe(true);
  });
});
