import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import type { SrtCommandSpec } from "./srt-command-spec.js";
import { buildSrtRuntimeConfig } from "./srt-runtime-config.js";

const temporaryPaths: string[] = [];

afterEach(async () => {
  vi.unstubAllEnvs();
  await Promise.all(temporaryPaths.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function specWithLibrary(command: string) {
  const home = await mkdtemp(join(tmpdir(), "pi-srt-keychain-home-"));
  temporaryPaths.push(home);
  await mkdir(join(home, "Library", "Keychains"), { recursive: true });
  await mkdir(join(home, "Library", "Mail"), { recursive: true });
  await mkdir(join(home, "Library", "Preferences"), { recursive: true });
  await writeFile(join(home, "Library", "Preferences", "com.apple.security.revocation.plist"), "");
  await writeFile(join(home, "Library", "Preferences", "com.other.app.plist"), "");
  vi.stubEnv("HOME", home);
  const spec = {
    command,
    cwd: "/repo/app",
    repoRoot: "/repo",
    profileName: "online-dev",
    networkEnabled: true,
    allowDocker: false,
    roBinds: [],
    rwBinds: [],
    maskedPaths: [],
    unmaskedPaths: [],
    secretEnvNames: [],
    envDenyPatterns: [],
    visibleReadPaths: [],
    runtimeReadAllowPaths: ["/repo"],
    homeReadOnly: { path: home, denyPaths: [join(home, "Librar[y]")], protectedPaths: [] },
    maskedShimPlan: { maskedFilePaths: [], maskedDenyPaths: [], shimCommands: [] },
    networkPlan: {
      mode: "runtime-filtered",
      requiresOuterPrompt: false,
      unmatchedHostAction: "deny",
      config: { allowedDomains: [], deniedDomains: [], strictAllowlist: false },
    },
  } as unknown as SrtCommandSpec;
  return { home, spec };
}

describe("gh keychain access", () => {
  it("opens the keychain folder for gh and keeps the rest of Library denied", async () => {
    const { home, spec } = await specWithLibrary("gh auth status");
    const { filesystem } = buildSrtRuntimeConfig(spec);

    expect(filesystem.allowRead).toContain(join(home, "Library", "Keychains"));
    expect(filesystem.denyRead).toContain(join(home, "Library", "Mail"));
    expect(filesystem.denyRead).not.toContain(join(home, "Library", "Keychains"));
    expect(filesystem.denyRead).not.toContain(join(home, "Librar[y]"));
  });

  it("keeps only the Security preference plists readable for gh", async () => {
    const { home, spec } = await specWithLibrary("gh auth status");
    const { filesystem } = buildSrtRuntimeConfig(spec);

    expect(filesystem.allowRead).toContain(join(home, "Library", "Preferences", "com.apple.security.revocation.plist"));
    expect(filesystem.denyRead).toContain(join(home, "Library", "Preferences", "com.other.app.plist"));
    expect(filesystem.denyRead).not.toContain(join(home, "Library", "Preferences", "com.apple.security.revocation.plist"));
  });

  it("keeps the whole Library denied for other commands", async () => {
    const { home, spec } = await specWithLibrary("git status");
    const { filesystem } = buildSrtRuntimeConfig(spec);

    expect(filesystem.denyRead).toContain(join(home, "Librar[y]"));
    expect(filesystem.allowRead).not.toContain(join(home, "Library", "Keychains"));
  });

  it("opens the keychain folder for gh outside yolo, where no home-read policy applies", async () => {
    const { home, spec } = await specWithLibrary("gh auth status");
    const { filesystem } = buildSrtRuntimeConfig({ ...spec, homeReadOnly: undefined });

    expect(filesystem.allowRead).toContain(join(await realpath(home), "Library", "Keychains"));
  });

  it("keeps the keychain folder closed for other commands outside yolo", async () => {
    const { home, spec } = await specWithLibrary("git status");
    const { filesystem } = buildSrtRuntimeConfig({ ...spec, homeReadOnly: undefined });

    expect(filesystem.allowRead).not.toContain(join(await realpath(home), "Library", "Keychains"));
  });
});
