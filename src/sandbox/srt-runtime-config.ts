import { readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import type { SrtCommandSpec } from "./srt-command-spec.js";
import { DEFAULT_MASKED_PATTERNS, isPathMasked } from "./masked-file-gate.js";
import { isSensitiveEnvPath } from "../path-utils.js";
import { canonicalPath } from "./sandbox-visible-paths.js";
import { isDockerDaemonCommand } from "./bypass-command.js";
import { resolveDockerSocketPaths } from "./docker-socket.js";
import { getSandboxTempPaths } from "./sandbox-visible-paths.js";

export interface SrtRuntimeConfig {
  network?: {
    allowedDomains: string[];
    deniedDomains: string[];
    strictAllowlist: boolean;
    allowUnixSockets?: string[];
    allowAllUnixSockets?: boolean;
    allowLocalBinding?: boolean;
  };
  dockerHost?: string;
  // Lets Go programs verify TLS through macOS trustd; widens network isolation, so only set for the clients that need it.
  enableWeakerNetworkIsolation?: boolean;
  filesystem: {
    allowRead: string[];
    allowWrite: string[];
    denyRead: string[];
    denyWrite: string[];
  };
}

function dedupe(values: string[]): string[] {
  return [...new Set(values.map((value) => value.trim()).filter(Boolean))];
}

function isCloudWorkspace(path: string, spec: SrtCommandSpec): boolean {
  const home = spec.homeReadOnly?.path;
  return !!home && (path === spec.cwd || path === spec.repoRoot)
    && ["Library/CloudStorage", "Library/Mobile Documents"].some((root) => path.startsWith(`${home}/${root}/`));
}

function isHomeProtectedPath(path: string, spec: SrtCommandSpec): boolean {
  const access = spec.homeReadOnly;
  if (!access) return false;
  const canonical = canonicalPath(path);
  return access.protectedPaths.some((root) =>
    (canonical === root || canonical.startsWith(`${root}/`)) && !(isCloudWorkspace(canonical, spec) && root === `${access.path}/Library`),
  ) || (!isSensitiveEnvPath(canonical) && isPathMasked(canonical, [...DEFAULT_MASKED_PATTERNS, ...spec.maskedPaths]));
}

/* Kube CLIs and the dev wrappers that run them connect to the local API directly, not through the proxy. */
const KUBE_CLIENT_NAMES = "kubectl|helm|argo|k9s|kustomize|stern|kubectx|kubens|flux|tilt|dev-env";
const LOCAL_KUBE_CLIENT = new RegExp(`(?:^|[\\s;&|(/])(?:${KUBE_CLIENT_NAMES})(?=\\s|$)`);
/* Go clients (kube CLIs, gh, gcloud, terraform) check TLS through trustd when their CA is not in the proxy bundle. */
const GO_TLS_CLIENT = new RegExp(`(?:^|[\\s;&|(/])(?:${KUBE_CLIENT_NAMES}|gh|gcloud|terraform)(?=\\s|$)`);

/** gh reads its token from the login keychain, so only gh commands get the keychain folder. */
const GH_CLIENT = /(?:^|[\s;&|(/])gh(?=\s|$)/;

/**
 * A deny glob `dir/**`, or a bracket-literal directory (`dir` written as `dir[y]`), also denies the kept paths
 * under it, and macOS deny beats an allow. Such a deny becomes its children, minus the kept paths. A deny with no
 * kept path under it stays as it is. Unreadable directories stay denied.
 */
function carveKeptReads(denyPaths: string[], keep: string[]): string[] {
  return denyPaths.flatMap((deny) => {
    const dir = deny.endsWith("/**") ? deny.slice(0, -3) : deny.replace(/\[(.)\]/g, "$1");
    if (!keep.some((path) => path.startsWith(`${dir}/`))) return [deny];
    let names: string[];
    try {
      names = readdirSync(dir);
    } catch {
      return [deny];
    }
    return names.flatMap((name) => {
      const child = join(dir, name);
      if (keep.includes(child)) return [];
      if (keep.some((path) => path.startsWith(`${child}/`))) return carveKeptReads([`${child}/**`], keep);
      return [child];
    });
  });
}

/** The keychain folder and the Security preference plists, which the Security framework reads with it. */
function keychainPaths(home: string): string[] {
  const preferences = join(home, "Library", "Preferences");
  let securityPlists: string[] = [];
  try {
    securityPlists = readdirSync(preferences)
      .filter((name) => name.startsWith("com.apple.security") && name.endsWith(".plist"))
      .map((name) => join(preferences, name));
  } catch {
    // No preferences folder: only the keychain folder is kept.
  }
  return [join(home, "Library", "Keychains"), ...securityPlists];
}

export function buildSrtRuntimeConfig(spec: SrtCommandSpec): SrtRuntimeConfig {
  const dockerRequested = spec.allowDocker && isDockerDaemonCommand(spec.command);
  // A missing socket is not a block: the command runs and the CLI reports the connection error itself. The mode policy already gated it.
  const dockerSocketPaths = dockerRequested ? resolveDockerSocketPaths() : [];

  if (spec.envDenyPatterns.length > 0) {
    throw new Error("SRT helper path does not yet support env deny pattern parity.");
  }

  // Unix sockets (docker, ssh-agent, gpg-agent, databases) are reachable from every sandboxed command.
  const allowAllUnixSockets = process.platform === "linux" || process.platform === "darwin";

  const access = spec.homeReadOnly;
  // gh keeps its token in the login keychain, so the keychain folder opens for gh commands in every mode.
  const keychainKeep = GH_CLIENT.test(spec.command) ? keychainPaths(access?.path ?? canonicalPath(homedir())) : [];
  const cloudWorkspace = isCloudWorkspace(spec.cwd, spec) || isCloudWorkspace(spec.repoRoot, spec);
  const isProtected = (path: string) => isHomeProtectedPath(path, spec);
  const approvedRead = dedupe(spec.unmaskedPaths.filter((entry) => !entry.writable || !isProtected(entry.path)).map((entry) => entry.path));
  const approvedWrite = dedupe(spec.unmaskedPaths.filter((entry) => entry.writable).map((entry) => entry.path).filter((path) => !isProtected(path)));
  const deniedMaskedPaths = dedupe([
    ...spec.maskedShimPlan.maskedDenyPaths,
    ...spec.unmaskedPaths.filter((entry) => entry.writable && isProtected(entry.path)).map((entry) => entry.path),
  ]);
  const deniedWritePaths = dedupe([
    ...deniedMaskedPaths,
    ...spec.unmaskedPaths.filter((entry) => !entry.writable).map((entry) => entry.path),
  ]);

  const tempPaths = new Set(getSandboxTempPaths());
  const allowRead = dedupe([
    ...spec.runtimeReadAllowPaths.filter((path) => !tempPaths.has(path) && !isProtected(path)),
    ...(access ? [access.path] : []),
    ...keychainKeep,
    ...dockerSocketPaths,
    ...approvedRead,
  ]);
  const deniedMaskedReads = deniedMaskedPaths
    .filter((path) => !approvedRead.includes(path) && !approvedWrite.includes(path));
  const allowWrite = dedupe([
    spec.repoRoot,
    spec.cwd,
    ...spec.rwBinds,
    ...approvedWrite,
  ].filter((path) => !isProtected(path)));

  return {
    ...(dockerSocketPaths.length > 0 ? { dockerHost: `unix://${dockerSocketPaths[0]}` } : {}),
    ...(GO_TLS_CLIENT.test(spec.command) ? { enableWeakerNetworkIsolation: true } : {}),
    network: {
      allowedDomains: spec.networkPlan.config.allowedDomains,
      deniedDomains: spec.networkPlan.config.deniedDomains,
      strictAllowlist: spec.networkPlan.unmatchedHostAction === "deny",
      ...(allowAllUnixSockets ? { allowAllUnixSockets: true } : {}),
      ...(LOCAL_KUBE_CLIENT.test(spec.command) ? { allowLocalBinding: true } : {}),
      ...(dockerSocketPaths.length > 0 ? { allowUnixSockets: dockerSocketPaths } : {}),
    },
    filesystem: {
      allowRead,
      allowWrite,
      denyRead: dedupe(["/", ...deniedMaskedReads, ...carveKeptReads(access?.denyPaths ?? [], [...approvedRead, ...keychainKeep])]),
      denyWrite: [
        ...(access?.denyPaths ?? []).filter((path) => !cloudWorkspace || path !== `${access?.path}/Librar[y]`),
        ...deniedWritePaths.filter((path) => !approvedWrite.includes(path)),
        // An approved target may not exist yet; deny its children so it cannot grow into a writable tree.
        ...approvedWrite.map((path) => `${path}/*`),
      ],
    },
  };
}
