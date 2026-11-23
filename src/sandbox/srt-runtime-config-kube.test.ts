import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { buildSrtRuntimeConfig } from "./srt-runtime-config.js";
import type { SrtCommandSpec } from "./srt-command-spec.js";

const temporaryPaths: string[] = [];

afterEach(async () => {
  vi.unstubAllEnvs();
  await Promise.all(temporaryPaths.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

describe("approved kubeconfig read under a home deny glob", () => {
  it("carves the approved file out of the .kube deny and keeps its siblings denied", async () => {
    const home = await mkdtemp(join(tmpdir(), "pi-srt-kube-home-"));
    temporaryPaths.push(home);
    const configPath = join(home, ".kube", "config");
    const cachePath = join(home, ".kube", "cache");
    await mkdir(join(home, ".kube"), { recursive: true });
    await writeFile(configPath, "{}\n");
    await mkdir(cachePath);
    vi.stubEnv("HOME", home);

    const spec = {
      command: "kubectl get pods",
      cwd: "/repo/app",
      repoRoot: "/repo",
      profileName: "online-dev",
      networkEnabled: true,
      allowDocker: false,
      roBinds: [],
      rwBinds: [],
      maskedPaths: [],
      secretEnvNames: [],
      envDenyPatterns: [],
      visibleReadPaths: [],
      runtimeReadAllowPaths: ["/repo"],
      homeReadOnly: { path: home, denyPaths: [join(home, ".kube", "**")], protectedPaths: [] },
      unmaskedPaths: [{ path: configPath, writable: false }],
      maskedShimPlan: { maskedFilePaths: [], maskedDenyPaths: [], shimCommands: [] },
      networkPlan: {
        mode: "runtime-filtered",
        requiresOuterPrompt: false,
        unmatchedHostAction: "deny",
        config: { allowedDomains: [], deniedDomains: [], strictAllowlist: false },
      },
    } as unknown as SrtCommandSpec;

    const { filesystem } = buildSrtRuntimeConfig(spec);

    expect(filesystem.allowRead).toContain(configPath);
    expect(filesystem.denyRead).not.toContain(join(home, ".kube", "**"));
    expect(filesystem.denyRead).not.toContain(configPath);
    expect(filesystem.denyRead).toContain(cachePath);
  });
});

describe("local kube API reachable from kube commands", () => {
  const specFor = (command: string) => ({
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
    maskedShimPlan: { maskedFilePaths: [], maskedDenyPaths: [], shimCommands: [] },
    networkPlan: {
      mode: "runtime-filtered",
      requiresOuterPrompt: false,
      unmatchedHostAction: "deny",
      config: { allowedDomains: [], deniedDomains: [], strictAllowlist: false },
    },
  }) as unknown as SrtCommandSpec;

  it.each([
    "kubectl --context rancher-desktop get pods -A",
    "cd /repo && helm list -A",
    "./bin/dev-env doctor",
    "tilt up",
  ])("allows local binding for %s", (command) => {
    expect(buildSrtRuntimeConfig(specFor(command)).network?.allowLocalBinding).toBe(true);
  });

  it("does not widen local binding for other commands", () => {
    expect(buildSrtRuntimeConfig(specFor("git status")).network).not.toHaveProperty("allowLocalBinding");
  });

  it.each([
    "kubectl get pods",
    "helm list",
    "argo list",
    "gh pr view 111",
    "gcloud auth list",
    "terraform plan",
    "./bin/dev-env doctor",
  ])("allows Go TLS trust for %s", (command) => {
    expect(buildSrtRuntimeConfig(specFor(command)).enableWeakerNetworkIsolation).toBe(true);
  });

  it("keeps Go TLS trust closed for other commands", () => {
    expect(buildSrtRuntimeConfig(specFor("git status"))).not.toHaveProperty("enableWeakerNetworkIsolation");
  });
});
