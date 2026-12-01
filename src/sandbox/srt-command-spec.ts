import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { buildHomeReadOnlyAccess, type HomeReadOnlyAccess } from "./home-read-policy.js";
import { DEFAULT_MASKED_PATTERNS } from "./masked-file-gate.js";
import type { DomainGateConfig } from "#src/network/config.js";

import { commandContainsUvExecutable, extractPathCandidateTokens } from "../handlers/gates/bash-path-extractor.js";
import { resolveSandboxBindPaths, resolveSandboxBindPathsWithinScanBudget } from "./settings.js";
import {
  buildSandboxRuntimeReadAllowPaths,
  buildSandboxVisiblePaths,
  buildSandboxVisiblePathsWithinScanBudget,
  canonicalPath,
  canonicalPathWithinScanBudget,
  homeSymlinkNodes,
  systemSymlinkNodes,
  uvHomeRoots,
  toolHomeRoots,
} from "./sandbox-visible-paths.js";
import {
  buildMaskedCommandShimPlan,
  buildMaskedCommandShimPlanAsync,
  type UnscannedRoot,
  type MaskedCommandShimPlan,
} from "./masked-command-shim.js";
import { DEFAULT_SCAN_DURATION_MS } from "./scan-budget.js";
import { buildSrtNetworkPlanFromConfig, type SrtNetworkPlan } from "./srt-network-plan.js";
import type { UnmaskedPath, ResolvedSandboxProfile, SandboxConfig, SandboxResourceLimits } from "./types.js";

export interface SrtCommandSpecInput {
  homeReadOnly?: boolean;
  homeDenyPaths?: string[];
  /** Roots the user approved after a failed masked-file scan; they are read-only and not scanned again. */
  scanApprovedRoots?: string[];
  command: string;
  cwd: string;
  repoRoot: string;
  sandboxConfig: SandboxConfig;
  profile: ResolvedSandboxProfile;
  unifiedConfig?: {
    network?: DomainGateConfig;
  };
  approvedDomains?: string[];
  unmaskedPaths?: UnmaskedPath[];
  secretEnv?: Record<string, string>;
}

export interface SrtCommandSpec {
  homeReadOnly?: HomeReadOnlyAccess;
  command: string;
  cwd: string;
  repoRoot: string;
  profileName: string;
  networkEnabled: boolean;
  allowDocker: boolean;
  roBinds: string[];
  rwBinds: string[];
  maskedPaths: string[];
  unmaskedPaths: UnmaskedPath[];
  secretEnvNames: string[];
  envAllowPatterns?: string[];
  envDenyPatterns: string[];
  resourceLimits?: SandboxResourceLimits;
  visibleReadPaths: string[];
  runtimeReadAllowPaths: string[];
  maskedShimPlan: MaskedCommandShimPlan;
  execShimPlan: Record<string, string>;
  networkPlan: SrtNetworkPlan;
}

const DARWIN_CLT_GIT = "/Library/Developer/CommandLineTools/usr/bin/git";

export function buildSrtExecShimPlan(
  platform: NodeJS.Platform = process.platform,
): Record<string, string> {
  if (platform !== "darwin") return {};
  return existsSync(DARWIN_CLT_GIT) ? { git: DARWIN_CLT_GIT } : {};
}

function filterMaskedScanRoots(scanRoots: string[], infrastructureRoots: string[]): string[] {
  const roots = infrastructureRoots.map(canonicalPath);
  const uvRoots = uvHomeRoots();
  const toolRoots = toolHomeRoots();
  // Tool directories on $PATH hold binaries, can be huge (SDKs), and need no masked-file scan.
  const toolDirs = (process.env.PATH ?? "").split(":").filter((entry) => entry.startsWith("/")).map(canonicalPath);
  return scanRoots.filter((scanRoot) =>
    !uvRoots.some((uvRoot) => scanRoot === uvRoot || scanRoot.startsWith(`${uvRoot}/`))
    && !toolDirs.some((toolDir) => scanRoot === toolDir || scanRoot.startsWith(`${toolDir}/`))
    && !toolRoots.some((toolRoot) => scanRoot === toolRoot || scanRoot.startsWith(`${toolRoot}/`))
    && !roots.some((root) =>
      scanRoot === root ||
      scanRoot.startsWith(`${root}/`) ||
      root.startsWith(`${scanRoot}/`),
    ),
  );
}

function filterMaskedShimPlan(
  plan: MaskedCommandShimPlan,
  unmaskedPaths: UnmaskedPath[],
): MaskedCommandShimPlan {
  const approved = new Set(unmaskedPaths.map((entry) => canonicalPath(entry.path)));
  const maskedFilePaths = plan.maskedFilePaths.filter((path) => !approved.has(canonicalPath(path)));
  const maskedDenyPaths = plan.maskedDenyPaths.filter((path) => !approved.has(canonicalPath(path)));
  const shimCommands = maskedFilePaths.length === 0 ? [] : plan.shimCommands;
  return { maskedFilePaths, maskedDenyPaths, shimCommands, unscannedRoots: plan.unscannedRoots };
}

/** A masked-file scan failed for these roots; the command runs only after the user approves them. */
export class MaskedScanUnavailableError extends Error {
  readonly roots: UnscannedRoot[];

  constructor(roots: UnscannedRoot[]) {
    super(roots.map((entry) => `Masked file scan failed for ${entry.root}: ${entry.reason}`).join("; "));
    this.name = "MaskedScanUnavailableError";
    this.roots = roots;
  }
}

function assertMaskedScanComplete(plan: MaskedCommandShimPlan): void {
  if (plan.unscannedRoots.length > 0) throw new MaskedScanUnavailableError(plan.unscannedRoots);
}

function withoutApprovedScanRoots(roots: string[], approved: string[]): string[] {
  const approvedRoots = approved.map(canonicalPath);
  return roots.filter((root) =>
    !approvedRoots.some((approvedRoot) => root === approvedRoot || root.startsWith(`${approvedRoot}/`)),
  );
}

async function filterMaskedShimPlanWithinScanBudget(
  plan: MaskedCommandShimPlan,
  unmaskedPaths: UnmaskedPath[],
  deadline: number,
  durationMs: number,
): Promise<MaskedCommandShimPlan> {
  const approved = new Set(await Promise.all(unmaskedPaths.map((entry) =>
    canonicalPathWithinScanBudget(entry.path, deadline, durationMs),
  )));
  const maskedFilePaths = (await Promise.all(plan.maskedFilePaths.map((filePath) =>
    canonicalPathWithinScanBudget(filePath, deadline, durationMs),
  ))).filter((filePath) => !approved.has(filePath));
  const maskedDenyPaths = (await Promise.all(plan.maskedDenyPaths.map((filePath) =>
    canonicalPathWithinScanBudget(filePath, deadline, durationMs),
  ))).filter((filePath) => !approved.has(filePath));
  const shimCommands = maskedFilePaths.length === 0 ? [] : plan.shimCommands;
  return { maskedFilePaths, maskedDenyPaths, shimCommands, unscannedRoots: plan.unscannedRoots };
}

/** Adds home symlink nodes of logical allowed paths; masked scans keep the pre-link roots. */
function withHomeSymlinkNodes(
  readPaths: string[],
  input: SrtCommandSpecInput,
  resolvedBinds: string[],
): string[] {
  const logicalPaths = [...resolvedBinds, ...(input.unmaskedPaths ?? []).map((entry) => entry.path)];
  return [...new Set([...readPaths, ...logicalPaths.flatMap(homeSymlinkNodes), ...systemSymlinkNodes()])];
}

export function buildSrtCommandSpec(input: SrtCommandSpecInput): SrtCommandSpec {
  const homeReadOnly = input.homeReadOnly ? buildHomeReadOnlyAccess(input.profile, input.homeDenyPaths) : undefined;
  const scanProfile = homeReadOnly ? { ...input.profile, maskedPaths: [...new Set([...DEFAULT_MASKED_PATTERNS, ...(input.profile.maskedPaths ?? [])])] } : input.profile;
  const cwd = canonicalPath(input.cwd);
  const repoRoot = canonicalPath(input.repoRoot);
  const roBinds = resolveSandboxBindPaths(
    [...(input.sandboxConfig.roBinds ?? []), ...(input.profile.roBinds ?? [])],
    repoRoot,
  ).map(canonicalPath);
  const rwBinds = resolveSandboxBindPaths(
    [...(input.sandboxConfig.rwBinds ?? []), ...(input.profile.rwBinds ?? [])],
    repoRoot,
  ).map(canonicalPath);
  const resolvedBinds = [...roBinds, ...rwBinds, ...(input.sandboxConfig.infrastructureReadPaths ?? [])];
  const visibleReadPaths = buildSandboxVisiblePaths({
    repoRoot,
    cwd,
    command: input.command,
    profile: input.profile,
    config: input.sandboxConfig,
    resolvedBinds,
  });
  const readAllowPaths = buildSandboxRuntimeReadAllowPaths({
    repoRoot,
    cwd,
    command: input.command,
    profile: input.profile,
    config: input.sandboxConfig,
    resolvedBinds,
  });
  const runtimeReadAllowPaths = withHomeSymlinkNodes(readAllowPaths, input, resolvedBinds);

  const unmaskedPaths = (input.unmaskedPaths ?? []).map((entry) => ({
    ...entry,
    path: canonicalPath(entry.path),
  }));
  const maskedShimPlan = filterMaskedShimPlan(
    buildMaskedCommandShimPlan(input.command, scanProfile, cwd, {
      scanRoots: withoutApprovedScanRoots(
        filterMaskedScanRoots(readAllowPaths, input.sandboxConfig.infrastructureReadPaths ?? []),
        input.scanApprovedRoots ?? [],
      ),
    }),
    unmaskedPaths,
  );
  assertMaskedScanComplete(maskedShimPlan);

  return {
    ...(homeReadOnly ? { homeReadOnly } : {}),
    command: input.command,
    cwd,
    repoRoot,
    profileName: input.profile.name,
    networkEnabled: input.profile.network,
    allowDocker: input.profile.allowDocker === true,
    roBinds,
    rwBinds,
    maskedPaths: [...(input.profile.maskedPaths ?? [])],
    unmaskedPaths,
    secretEnvNames: Object.keys(input.secretEnv ?? {}),
    envAllowPatterns: [...(input.profile.env?.allow ?? [])],
    envDenyPatterns: [...(input.profile.env?.deny ?? [])],
    resourceLimits: input.profile.resourceLimits,
    visibleReadPaths,
    runtimeReadAllowPaths,
    maskedShimPlan,
    execShimPlan: buildSrtExecShimPlan(),
    networkPlan: buildSrtNetworkPlanFromConfig({
      sandboxNetworkEnabled: input.profile.network,
      config: input.unifiedConfig,
      cwd,
      approvedDomains: input.approvedDomains,
    }),
  };
}

/*
 * Paths the command names are the masked scan roots. A glob scans its literal prefix (`src/*.ts` scans src).
 * Other workspace directories are not walked, so their secret files are not masked unless named.
 */
async function commandScanRoots(command: string, cwd: string): Promise<string[]> {
  const roots = (await extractPathCandidateTokens(command)).map((token) => commandPathRoot(token, cwd));
  return [...new Set(roots.filter((root): root is string => root !== null).map(canonicalPath))];
}

/** The existing path a token names, or null for words that are not paths (`git`, `status`, `-r`). */
function commandPathRoot(token: string, cwd: string): string | null {
  const glob = token.search(/[*?[]/);
  const literal = glob === -1 ? token : token.slice(0, glob);
  const expanded = literal.startsWith("~") ? join(homedir(), literal.slice(1)) : literal;
  const target = resolve(cwd, expanded || ".");
  if (existsSync(target)) return target;
  // A glob that ends mid-name (`src/a*`) scans the directory it sits in.
  if (glob === -1) return null;
  const parent = dirname(target);
  return existsSync(parent) ? parent : null;
}

export async function buildSrtCommandSpecAsync(
  input: SrtCommandSpecInput,
  maxScanDurationMs = DEFAULT_SCAN_DURATION_MS,
): Promise<SrtCommandSpec> {
  const homeReadOnly = input.homeReadOnly ? buildHomeReadOnlyAccess(input.profile, input.homeDenyPaths) : undefined;
  const scanProfile = homeReadOnly ? { ...input.profile, maskedPaths: [...new Set([...DEFAULT_MASKED_PATTERNS, ...(input.profile.maskedPaths ?? [])])] } : input.profile;
  const deadline = Date.now() + maxScanDurationMs;
  const cwd = await canonicalPathWithinScanBudget(input.cwd, deadline, maxScanDurationMs);
  const repoRoot = await canonicalPathWithinScanBudget(input.repoRoot, deadline, maxScanDurationMs);
  const roBinds = await resolveSandboxBindPathsWithinScanBudget(
    [...(input.sandboxConfig.roBinds ?? []), ...(input.profile.roBinds ?? [])],
    repoRoot,
    deadline,
    maxScanDurationMs,
  );
  const rwBinds = await resolveSandboxBindPathsWithinScanBudget(
    [...(input.sandboxConfig.rwBinds ?? []), ...(input.profile.rwBinds ?? [])],
    repoRoot,
    deadline,
    maxScanDurationMs,
  );
  const resolvedBinds = [...roBinds, ...rwBinds, ...(input.sandboxConfig.infrastructureReadPaths ?? [])];
  const visibilityContext = {
    repoRoot,
    cwd,
    command: input.command,
    commandUsesUv: await commandContainsUvExecutable(input.command),
    profile: input.profile,
    config: input.sandboxConfig,
    resolvedBinds,
  };
  const visibleReadPaths = await buildSandboxVisiblePathsWithinScanBudget(
    visibilityContext,
    deadline,
    maxScanDurationMs,
  );
  const runtimeReadAllowPaths = withHomeSymlinkNodes(visibleReadPaths, input, resolvedBinds);
  const unmaskedPaths = await Promise.all((input.unmaskedPaths ?? []).map(async (entry) => ({
    ...entry,
    path: await canonicalPathWithinScanBudget(entry.path, deadline, maxScanDurationMs),
  })));
  const infrastructureRoots = await Promise.all(
    (input.sandboxConfig.infrastructureReadPaths ?? []).map((root) =>
      canonicalPathWithinScanBudget(root, deadline, maxScanDurationMs),
    ),
  );
  // Unscannable roots reach the user before the post-scan path checks run.
  const scannedPlan = await buildMaskedCommandShimPlanAsync(input.command, scanProfile, cwd, {
    scanRoots: withoutApprovedScanRoots(filterMaskedScanRoots(await commandScanRoots(input.command, cwd), infrastructureRoots), input.scanApprovedRoots ?? []),
    commandRootsOnly: true,
    deadline,
    maxScanDurationMs,
  });
  assertMaskedScanComplete(scannedPlan);
  // Post-scan checks canonicalize a few known paths; they get a fresh budget, not the scan's spent one.
  const maskedShimPlan = await filterMaskedShimPlanWithinScanBudget(
    scannedPlan,
    unmaskedPaths,
    Date.now() + maxScanDurationMs,
    maxScanDurationMs,
  );
  assertMaskedScanComplete(maskedShimPlan);

  return {
    ...(homeReadOnly ? { homeReadOnly } : {}),
    command: input.command,
    cwd,
    repoRoot,
    profileName: input.profile.name,
    networkEnabled: input.profile.network,
    allowDocker: input.profile.allowDocker === true,
    roBinds,
    rwBinds,
    maskedPaths: [...(input.profile.maskedPaths ?? [])],
    unmaskedPaths,
    secretEnvNames: Object.keys(input.secretEnv ?? {}),
    envAllowPatterns: [...(input.profile.env?.allow ?? [])],
    envDenyPatterns: [...(input.profile.env?.deny ?? [])],
    resourceLimits: input.profile.resourceLimits,
    visibleReadPaths,
    runtimeReadAllowPaths,
    maskedShimPlan,
    execShimPlan: buildSrtExecShimPlan(),
    networkPlan: buildSrtNetworkPlanFromConfig({
      sandboxNetworkEnabled: input.profile.network,
      config: input.unifiedConfig,
      cwd,
      approvedDomains: input.approvedDomains,
    }),
  };
}
