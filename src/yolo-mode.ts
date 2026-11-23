import { bashInnerCommands, bashLiteralWord, bashWords, splitBashSegments } from "./bash-segments";
import { isTiltReadQuery, kubeCommandTarget } from "./kube-target";
import type { PermissionSystemExtensionConfig } from "./extension-config";
import {
  isPathOutsideWorkingDirectory,
  isPathWithinCanonicalWorkingDirectory,
} from "./path-utils";
import type { RuleOrigin } from "./rule";
import { getSessionYoloAskPatterns } from "./session-lists";
import type { PermissionCheckResult, PermissionState } from "./types";
import { wildcardMatch } from "./wildcard-matcher";

/* kubectl verbs that change the cluster; reads such as get, describe and logs pass. */
const KUBECTL_WRITE_VERBS = new Set([
  "apply", "create", "delete", "edit", "patch", "replace", "set", "scale", "drain", "cordon", "uncordon",
  "taint", "label", "annotate", "autoscale", "run", "expose", "cp",
]);
const KUBECTL_READ_VERBS = new Set([
  "get", "describe", "logs", "top", "explain", "api-resources", "api-versions", "version", "config",
  "cluster-info", "auth", "diff", "wait", "port-forward", "events", "completion", "plugin", "kustomize", "options", "help",
]);
const KUBECTL_READ_ROLLOUTS = new Set(["status", "history"]);
/* Global options that take the next word as their value. */
const KUBECTL_VALUE_OPTIONS = new Set([
  "-n", "--namespace", "--context", "--cluster", "--kubeconfig", "-s", "--server", "--user", "--token", "--as",
  "--as-group", "--as-uid", "--request-timeout", "--cache-dir", "--certificate-authority", "--client-certificate",
  "--client-key", "--tls-server-name", "--username", "--password", "--profile", "--profile-output", "-v", "--v",
  "--vmodule", "--log-flush-frequency",
]);
const GIT_VALUE_OPTIONS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path", "--config-env"]);

/* Position of the subcommand: the first word that is not an option or an option value. */
function subcommandIndex(words: string[], valueOptions: ReadonlySet<string>): number {
  let i = 1;
  while (words[i]?.startsWith("-")) i += valueOptions.has(words[i]!) ? 2 : 1;
  return i;
}

function isKubectlWrite(words: string[]): boolean {
  const at = subcommandIndex(words, KUBECTL_VALUE_OPTIONS);
  const verb = words[at] ?? "";
  if (verb === "rollout") return !KUBECTL_READ_ROLLOUTS.has(words[at + 1] ?? "");
  if (KUBECTL_WRITE_VERBS.has(verb)) return true;
  // An unknown subcommand may be an option value we did not recognize, so look at every word.
  return !KUBECTL_READ_VERBS.has(verb) && words.some((word) => KUBECTL_WRITE_VERBS.has(word));
}

const HELM_VALUE_OPTIONS = new Set(["-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver", "--kube-token", "--kube-as-user", "--kube-as-group", "--kube-ca-file", "--kube-tls-server-name", "--registry-config", "--repository-cache", "--repository-config"]);
const HELM_READ_VERBS = new Set(["completion", "dependency", "env", "get", "help", "history", "lint", "list", "pull", "repo", "search", "show", "status", "template", "verify", "version"]);
const ARGO_VALUE_OPTIONS = new Set(["-n", "--namespace", "--context", "--kubeconfig", "-s", "--argo-server", "-H", "--header", "--token"]);
const ARGO_READ_VERBS = new Set(["auth", "completion", "get", "help", "lint", "list", "logs", "version", "watch"]);
const ARGO_GROUPS = new Set(["cron", "template"]);
/* A word anywhere in the command that changes a cluster, so a flag or group cannot hide the verb. */
const KUBE_WRITE_WORDS = new Set(["install", "upgrade", "uninstall", "delete", "rollback", "test", "submit", "retry", "resubmit", "terminate", "stop", "suspend", "resume", "create", "update"]);

/* Words after the command name, minus flags and the values of the known value options. */
function positionalWords(words: string[], valueOptions: ReadonlySet<string>): string[] {
  const positional: string[] = [];
  for (let i = 1; i < words.length; i++) {
    if (!words[i]!.startsWith("-")) positional.push(words[i]!);
    else if (valueOptions.has(words[i]!)) i++;
  }
  return positional;
}

/* Fails closed: a verb that is not a known read is a write, so an unrecognized flag cannot hide one. */
function isHelmWrite(words: string[]): boolean {
  const positional = positionalWords(words, HELM_VALUE_OPTIONS);
  if (positional.length === 0) return false;
  return !HELM_READ_VERBS.has(positional[0]!) || positional.some((word) => KUBE_WRITE_WORDS.has(word));
}

function isArgoWrite(words: string[]): boolean {
  const positional = positionalWords(words, ARGO_VALUE_OPTIONS);
  if (positional.length === 0) return false;
  const verb = ARGO_GROUPS.has(positional[0]!) ? (positional[1] ?? "") : positional[0]!;
  return !ARGO_READ_VERBS.has(verb) || positional.some((word) => KUBE_WRITE_WORDS.has(word));
}

/** git push by executable name, so `/usr/bin/git` and tab spacing count. */
export function isGitPushWords(words: readonly string[]): boolean {
  const normalized = words.map((word) => bashLiteralWord(word) ?? word);
  const subcommand = subcommandIndex(normalized, GIT_VALUE_OPTIONS);
  const executable = bashLiteralWord(words[0]);
  if (
    executable?.slice(executable.lastIndexOf("/") + 1) !== "git"
    || normalized[subcommand] !== "push"
  ) return false;

  for (let index = 1; index <= subcommand;) {
    const word = bashLiteralWord(words[index]);
    if (word === null) return false;
    index += GIT_VALUE_OPTIONS.has(word) ? 2 : 1;
  }
  return true;
}

export function isGitExecutable(word: string): boolean {
  return word.slice(word.lastIndexOf("/") + 1) === "git";
}

/** The `-C` directory and the words after the push verb of a git push that isGitPushWords accepted. */
export function gitPushParts(words: readonly string[]): { dir: string | null; args: string[] } {
  const normalized = words.map((word) => bashLiteralWord(word) ?? word);
  const verbAt = subcommandIndex(normalized, GIT_VALUE_OPTIONS);
  const dirAt = normalized.slice(1, verbAt).indexOf("-C");
  return { dir: dirAt === -1 ? null : (normalized[dirAt + 2] ?? null), args: normalized.slice(verbAt + 1) };
}

/** Only `git push` and `git -C <path> push` are plain; other forms that name push need a prompt. */
export function isPlainGitPushWords(words: readonly string[]): boolean {
  const normalized = words.map((word) => bashLiteralWord(word) ?? word);
  const verbAt = normalized[1] === "-C" ? 3 : 1;
  return isGitExecutable(normalized[0] ?? "") && normalized[verbAt] === "push";
}

/** A git push that is not plain, including one behind an env prefix or wrapper that the inner parse drops. */
function isNonPlainGitPush(words: readonly string[]): boolean {
  const gitAt = words.findIndex((word) => isGitExecutable(bashLiteralWord(word) ?? word));
  return gitAt !== -1 && isGitPushWords(words.slice(gitAt)) && !isPlainGitPushWords(words);
}

const PACKAGE_PUBLISHERS = new Set(["npm", "pnpm", "yarn"]);

/** Kube CLI commands that change a cluster. Reads, and kube tools other than kubectl, helm and argo, are not writes here. */
export function isKubeWriteWords(words: string[]): boolean {
  const name = words[0]?.slice(words[0].lastIndexOf("/") + 1);
  if (name === "helm") return isHelmWrite(words);
  if (name === "argo") return isArgoWrite(words);
  return name === "kubectl" && isKubectlWrite(words);
}

/* Commands that print a stored secret: keychain password output, and gh's token output. */
function isSecretPrintWords(words: string[]): boolean {
  const name = words[0]?.slice(words[0].lastIndexOf("/") + 1);
  if (name === "security") return words.some((word) => word === "-w" || word === "-g" || word === "dump-keychain");
  if (name === "gh") return words[1] === "auth" && (words[2] === "token" || words.includes("-t") || words.includes("--show-token"));
  return false;
}

function isBuiltInAskCommand(words: string[], command: string, yolo: boolean): boolean {
  const name = words[0]?.slice(words[0].lastIndexOf("/") + 1);
  if (name === "rm" || name === "ssh") return true;
  // shortcut: any `publish` word counts, so `npm run publish` also prompts; parse npm flags if that gets noisy.
  if (name && PACKAGE_PUBLISHERS.has(name) && words.includes("publish")) return true;
  if (isNonPlainGitPush(words)) return true;
  if (isSecretPrintWords(words)) return true;
  if (!yolo) return name === "kubectl" && isKubectlWrite(words);
  return isKubeWriteWords(words) && !kubeCommandTarget(words, command).local;
}

/**
 * True when rm is the only reason a yolo command is forced: no ssh, publish, kubectl write, non-plain push or
 * configured pattern. A removal is bounded by its path operands, which the caller checks against the workspace.
 */
/** Configured yolo ask patterns plus session patterns. */
export function yoloAskPatternsFor(config: { yoloAskBashPatterns?: readonly string[] }): string[] {
  return [...(config.yoloAskBashPatterns ?? []), ...getSessionYoloAskPatterns()];
}

export function isRemovalOnlyAsk(command: string, config: PermissionSystemExtensionConfig): boolean {
  if (matchesBashAskPattern(yoloAskPatternsFor(config), command)) return false;
  const parts = [...(bashInnerCommands(command)?.commands ?? [command]), ...(splitBashSegments(command) ?? [])];
  const asking = parts.map((part) => bashWords(part)).filter((words): words is string[] => words !== null && isBuiltInAskCommand(words, command, config.mode === "yolo"));
  return asking.length > 0 && asking.every((words) => words[0]?.slice(words[0].lastIndexOf("/") + 1) === "rm");
}

/**
 * The first yolo ask rule a bash command hits, with the fix the model can apply. Null when no rule matches.
 */
export function yoloAskReason(command: string, config: PermissionSystemExtensionConfig): string | null {
  const parts = [...(bashInnerCommands(command)?.commands ?? [command]), ...(splitBashSegments(command) ?? [])];
  for (const part of parts) {
    const words = bashWords(part);
    if (!words || !isBuiltInAskCommand(words, command, config.mode === "yolo")) continue;
    const name = words[0]!.slice(words[0]!.lastIndexOf("/") + 1);
    if (name === "rm") return "rm: yolo allows rm only when every path is inside the workspace. Delete only workspace files, or drop the rm and write output to /dev/null or stdout.";
    if (name === "ssh") return "ssh: yolo never runs ssh. Run it from your own terminal, or drop the ssh step.";
    if (name === "git") return "git push: yolo runs only plain pushes (git push, or git -C <dir> push). Use the plain form, or run it from your own terminal.";
    if (name && PACKAGE_PUBLISHERS.has(name)) return `${name} publish: yolo never publishes. Run it from your own terminal.`;
    if (isSecretPrintWords(words)) return "security -w / gh auth token: yolo never prints a stored secret. Let gh use the token without printing it, or run it from your own terminal.";
    if (name === "helm" || name === "argo") {
      const verb = positionalWords(words, name === "helm" ? HELM_VALUE_OPTIONS : ARGO_VALUE_OPTIONS)[0] ?? "write";
      return `${name} ${verb}: yolo never changes a remote cluster. Use a read command, target a local cluster with --context, or run it from your own terminal.`;
    }
    const verb = words.find((word) => KUBECTL_WRITE_VERBS.has(word)) ?? "write";
    return `kubectl ${verb}: yolo changes only a local cluster, and this command targets a remote one. Add --context rancher-desktop (or your local context), or run it from your own terminal.`;
  }
  const pattern = yoloAskPatternsFor(config).find((candidate) => matchesBashAskPattern([candidate], command));
  return pattern ? `command matches yoloAskBashPatterns "${pattern}". Remove the matching part, or run it from your own terminal.` : null;
}

/* Kube clients that act on a cluster. dev-env is not listed: its context comes from its env file, not the command. */
const LOCAL_KUBE_CLIENTS = new Set(["kubectl", "helm", "argo", "k9s", "kustomize", "stern", "kubectx", "kubens", "flux", "tilt"]);
/* Helpers that change no files, allowed beside a kube client. */
const KUBE_PIPELINE_HELPERS = new Set(["cd", "echo", "printf", "head", "tail", "grep", "wc", "sort", "uniq", "cut", "true", "false", "sleep", "test"]);
/* A file redirect such as > out or >> out. `2>&1` is not one. */
const FILE_REDIRECT = /(?<![0-9&])>>?(?!&)/;

/**
 * True when every command in the line is a kube client that targets a local cluster, or a helper from
 * KUBE_PIPELINE_HELPERS, and at least one kube client runs. Yolo lets such a line skip the classifier.
 */
export function isLocalKubeOnly(command: string): boolean {
  const inner = bashInnerCommands(command);
  if (!inner || inner.opaque || FILE_REDIRECT.test(command)) return false;
  const parts = [...inner.commands, ...(splitBashSegments(command) ?? [])];
  let sawKube = false;
  for (const part of parts) {
    const words = bashWords(part);
    if (!words || words.length === 0) return false;
    const name = words[0]!.slice(words[0]!.lastIndexOf("/") + 1);
    if (LOCAL_KUBE_CLIENTS.has(name)) {
      if (!kubeCommandTarget(words, command).local && !isTiltReadQuery(words)) return false;
      sawKube = true;
    } else if (!KUBE_PIPELINE_HELPERS.has(name)) {
      return false;
    }
  }
  return sawKube;
}

export function matchesGitPushCommand(command: string): boolean {
  return (bashInnerCommands(command)?.commands ?? [command]).some((part) => {
    const words = bashWords(part);
    return words !== null && isGitPushWords(words);
  });
}

function matchesBuiltInAsk(command: string, yolo: boolean): boolean {
  return [...(bashInnerCommands(command)?.commands ?? [command]), ...(splitBashSegments(command) ?? [])].some((part) => {
    const words = bashWords(part);
    return words !== null && isBuiltInAskCommand(words, command, yolo);
  });
}

const YOLO_RELAXED_WRITE_TOOL_NAMES = new Set(["write", "edit"]);
const YOLO_RELAXABLE_DENY_ORIGIN: RuleOrigin = "bundled";

export interface AskPermissionResolutionOptions extends YoloApprovalContext {
  config: PermissionSystemExtensionConfig;
  hasUI: boolean;
  isSubagent: boolean;
}

export interface YoloApprovalContext {
  toolName?: string | null;
  command?: string | null;
  forcePromptInYolo?: boolean;
}

type BundledToolDenyRelaxationOptions = {
  config: PermissionSystemExtensionConfig;
  toolName: string;
  path?: string | null;
  cwd?: string;
  toolPermission: Pick<PermissionCheckResult, "state" | "origin">;
  hasExternalDirectoryApproval?: boolean;
};

export function isYoloModeEnabled(
  config: PermissionSystemExtensionConfig,
): boolean {
  return config.mode === "yolo" || config.mode === "auto";
}

export function matchesYoloAskBashPattern(
  context: YoloApprovalContext,
  config: PermissionSystemExtensionConfig,
): boolean {
  const { command } = context;
  if (context.toolName !== "bash" || typeof command !== "string") {
    return false;
  }

  return matchesBuiltInAsk(command, config.mode === "yolo") || matchesBashAskPattern(yoloAskPatternsFor(config), command);
}

/**
 * Ask patterns match the whole command, each segment and each inner command, so
 * `cd x && rm y`, a loop body or `bash -c 'rm y'` cannot hide a pattern.
 */
export function matchesBashAskPattern(patterns: readonly string[], command: string): boolean {
  const candidates = [
    command,
    ...(splitBashSegments(command) ?? []),
    ...(bashInnerCommands(command)?.commands ?? []),
  ];
  return patterns.some((pattern) => candidates.some((candidate) => wildcardMatch(pattern, candidate)));
}

export function shouldAutoApprovePermissionState(
  state: PermissionState,
  config: PermissionSystemExtensionConfig,
  context: YoloApprovalContext = {},
): boolean {
  return (
    state === "ask"
    && isYoloModeEnabled(config)
    && context.forcePromptInYolo !== true
    && !matchesYoloAskBashPattern(context, config)
  );
}

export function shouldAutoApproveForwardedPermissionRequest(
  config: PermissionSystemExtensionConfig,
  context: YoloApprovalContext,
): boolean {
  return (
    config.mode === "yolo"
    && shouldAutoApprovePermissionState("ask", config, context)
  );
}

export function shouldRelaxBundledToolDenyInYolo(
  options: BundledToolDenyRelaxationOptions,
): boolean {
  if (!isYoloModeEnabled(options.config)) {
    return false;
  }

  if (!YOLO_RELAXED_WRITE_TOOL_NAMES.has(options.toolName)) {
    return false;
  }

  if (
    options.toolPermission.state !== "deny"
    || options.toolPermission.origin !== YOLO_RELAXABLE_DENY_ORIGIN
  ) {
    return false;
  }

  if (!options.path || !options.cwd) {
    return false;
  }

  // Classic yolo writes anywhere; forbidden system and credential paths are denied before this runs.
  if (options.config.mode === "yolo") {
    return true;
  }

  if (
    !isPathOutsideWorkingDirectory(options.path, options.cwd)
    && isPathWithinCanonicalWorkingDirectory(options.path, options.cwd)
  ) {
    return true;
  }

  return options.hasExternalDirectoryApproval === true;
}

const EXPLICIT_ALLOW_ORIGINS: readonly RuleOrigin[] = ["global", "project", "session"];

/** In auto, only an allow the user wrote or approved skips the model; defaults go to the classifier like an ask. */
export function gateNonExplicitAllowForAuto<T extends { state: PermissionState; origin: RuleOrigin }>(
  mode: PermissionSystemExtensionConfig["mode"],
  check: T,
): T {
  return mode === "auto" && check.state === "allow" && !EXPLICIT_ALLOW_ORIGINS.includes(check.origin)
    ? { ...check, state: "ask" }
    : check;
}

export function canResolveAskPermissionRequest(
  options: AskPermissionResolutionOptions,
): boolean {
  return (
    options.hasUI
    || options.isSubagent
    || shouldAutoApprovePermissionState("ask", options.config, options)
  );
}
