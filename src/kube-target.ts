import { readFileSync } from "node:fs";
import { basename, delimiter, join } from "node:path";
import { parse } from "yaml";

import { bashLiteralWord } from "./bash-segments";

type Reader = (path: string) => string | null;
type KubeDoc = {
  "current-context"?: string;
  clusters?: { name: string; cluster?: { server?: string } }[];
  contexts?: { name: string; context?: { cluster?: string; user?: string } }[];
  users?: { name: string; user?: { exec?: { command?: string }; "auth-provider"?: { name?: string } } }[];
};

export interface KubeCommandTarget {
  local: boolean;
  usesGcloudAuth: boolean;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "host.docker.internal"]);
const SERVER_FLAGS = ["--server", "-s", "--kube-apiserver", "--argo-server"];
const GCLOUD_AUTH_PLUGIN = "gke-gcloud-auth-plugin";
const NO_TARGET: KubeCommandTarget = { local: false, usesGcloudAuth: false };
const REDIRECTION = /^\d*[<>&]/;

function readKubeconfig(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function isLoopbackServer(server: string): boolean {
  let host: string;
  try {
    host = new URL(server).hostname;
  } catch {
    return false;
  }
  return LOOPBACK_HOSTS.has(host) || host.endsWith(".localhost");
}

/** The kubeconfig files kubectl reads: KUBECONFIG (path list) or ~/.kube/config. */
export function kubeconfigPaths(env: NodeJS.ProcessEnv): string[] {
  return (env.KUBECONFIG || join(env.HOME ?? "", ".kube", "config")).split(delimiter);
}

/** The value of `--name value` or `--name=value`. The last occurrence wins, as in kubectl; a missing value is "". */
function flagValue(words: readonly string[], name: string): string | undefined {
  let value: string | undefined;
  for (let i = 0; i < words.length; i++) {
    if (words[i] === name) value = words[i + 1] ?? "";
    else if (words[i]!.startsWith(`${name}=`)) value = words[i]!.slice(name.length + 1);
  }
  return value;
}

/** Server override values: the `--server`-style flags and the attached `-s<url>` form. */
function serverOverrides(args: readonly string[]): string[] {
  const flagged = SERVER_FLAGS.map((name) => flagValue(args, name)).filter((value): value is string => value !== undefined);
  const attached = args.filter((word) => /^-s./.test(word)).map((word) => word.slice(2));
  return [...flagged, ...attached];
}

/** A bare host:port (argo) or a URL. */
function isLoopbackAddress(value: string): boolean {
  return isLoopbackServer(value.includes("://") ? value : `https://${value}`);
}

/**
 * Local when the target's API server is a loopback host, judged on the address the command reaches: a server
 * override, else the context's server. Remote when the command text sets a kubeconfig or --cluster, when a word is not a
 * literal, or when the target cannot be resolved.
 * shortcut: a loopback server counts as local even when a tunnel forwards it to a remote cluster; upgrade if tunnels are common.
 */
export function kubeCommandTarget(
  words: readonly string[],
  command: string,
  env: NodeJS.ProcessEnv = process.env,
  readFile: Reader = readKubeconfig,
): KubeCommandTarget {
  // Redirection words (2>&1, >, >>) never name a cluster, so they are dropped before the literal check.
  const literal = words.filter((word) => !REDIRECTION.test(word)).map((word) => bashLiteralWord(word));
  if (literal.some((word) => word === null)) return NO_TARGET;
  const args = literal as string[];
  // Inner commands drop a `KUBECONFIG=` prefix, so the whole command text decides whether the kubeconfig is overridden.
  // A --cluster name and a kubeconfig path cannot be checked here, so either one stays remote.
  const kubeconfigSet = /KUBECONFIG=|--kubeconfig\b/.test(command) || args.some((word) => word === "--cluster" || word.startsWith("--cluster="));
  const overrides = serverOverrides(args);
  try {
    const docs = kubeconfigPaths(env)
      .map((path) => readFile(path))
      .filter((text): text is string => text !== null)
      .map((text) => parse(text) as KubeDoc);
    const contextName = flagValue(args, "--context") ?? flagValue(args, "--kube-context") ?? docs[0]?.["current-context"];
    const contextEntry = docs.flatMap((doc) => doc.contexts ?? []).find((entry) => entry.name === contextName);
    const cluster = docs.flatMap((doc) => doc.clusters ?? []).find((entry) => entry.name === contextEntry?.context?.cluster);
    const userName = flagValue(args, "--user") ?? contextEntry?.context?.user;
    const user = docs.flatMap((doc) => doc.users ?? []).find((entry) => entry.name === userName)?.user;
    const server = cluster?.cluster?.server;
    const local = overrides.length > 0
      ? overrides.every(isLoopbackAddress)
      : server !== undefined && isLoopbackServer(server);
    return {
      local: !kubeconfigSet && local,
      usesGcloudAuth: basename(user?.exec?.command ?? "") === GCLOUD_AUTH_PLUGIN || user?.["auth-provider"]?.name === "gcp",
    };
  } catch {
    return NO_TARGET;
  }
}

const TILT_READ_VERBS = new Set(["get", "logs", "wait"]);
/* shortcut: action verbs are listed by hand; an unlisted tilt verb in the same command as a read verb skips the cluster check, add it here when tilt gains one. */
const TILT_ACTION_VERBS = new Set(["up", "down", "ci", "trigger"]);

/**
 * tilt get, logs and wait only query the Tilt server on loopback, so they never need the kubeconfig. An action verb,
 * or a non-loopback --host, keeps the cluster check.
 */
export function isTiltReadQuery(words: readonly string[]): boolean {
  const name = words[0]?.slice(words[0].lastIndexOf("/") + 1);
  if (name !== "tilt") return false;
  const args = words.slice(1);
  const host = flagValue(args, "--host");
  if (host !== undefined && !isLoopbackAddress(host)) return false;
  return args.some((word) => TILT_READ_VERBS.has(word)) && !args.some((word) => TILT_ACTION_VERBS.has(word));
}
