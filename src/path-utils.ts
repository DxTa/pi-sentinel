import { existsSync, realpathSync } from "node:fs";
import { readFile, realpath, stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { basename, dirname, join, normalize, resolve, sep } from "node:path";

import { toRecord } from "./common";
import { expandHomePath } from "./expand-home";
import { wildcardMatch } from "./wildcard-matcher";

const UNICODE_PATH_SPACES = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;
const INVALID_FILE_URL_PATH = "\u0000invalid-file-url/.env";

function normalizeWindowsShellPath(filePath: string): string {
  if (!filePath.startsWith("/") || filePath.startsWith("//") || filePath.includes("\\")) {
    return filePath;
  }
  const match = filePath.match(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?:\/(.*))?$/i);
  if (!match) return filePath;
  const suffix = match[2]?.replaceAll("/", "\\");
  return `${match[1]!.toUpperCase()}:\\${suffix ?? ""}`;
}

export function normalizePathForComparison(pathValue: string, cwd: string): string {
  let normalizedPath = pathValue.replace(UNICODE_PATH_SPACES, " ");
  if (normalizedPath.startsWith("@")) normalizedPath = normalizedPath.slice(1);

  if (process.platform === "win32") {
    normalizedPath = normalizeWindowsShellPath(normalizedPath);
  }

  if (normalizedPath === "~") {
    normalizedPath = homedir();
  } else if (normalizedPath.startsWith("~/") || normalizedPath.startsWith("~\\")) {
    normalizedPath = join(homedir(), normalizedPath.slice(2));
  }

  if (/^file:\/\//.test(normalizedPath)) {
    try {
      normalizedPath = fileURLToPath(normalizedPath);
    } catch {
      return INVALID_FILE_URL_PATH;
    }
  }

  const absolutePath = normalize(resolve(cwd, normalizedPath));
  return process.platform === "win32" ? absolutePath.toLowerCase() : absolutePath;
}

export function isPathWithinDirectory(
  pathValue: string,
  directory: string,
): boolean {
  if (!pathValue || !directory) {
    return false;
  }

  if (pathValue === directory) {
    return true;
  }

  const prefix = directory.endsWith(sep) ? directory : `${directory}${sep}`;
  return pathValue.startsWith(prefix);
}

/**
 * Paths that are universally safe and should never trigger external-directory checks.
 * These are OS device files: read returns EOF or process streams, write discards or goes to process streams.
 */
export const SAFE_SYSTEM_PATHS: ReadonlySet<string> = new Set([
  "/dev/null",
  "/dev/stdin",
  "/dev/stdout",
  "/dev/stderr",
]);

/**
 * Returns true if the given normalized path is a safe OS device file
 * that should never trigger external-directory checks.
 */
export function isSafeSystemPath(normalizedPath: string): boolean {
  return SAFE_SYSTEM_PATHS.has(normalizedPath);
}

/**
 * File tools that only read — never write — the filesystem.
 * Only these tools are eligible for the Pi infrastructure auto-allow.
 */
export const READ_ONLY_PATH_BEARING_TOOLS: ReadonlySet<string> = new Set([
  "read",
  "find",
  "grep",
  "ls",
]);

export const PATH_BEARING_TOOLS = new Set([
  "read",
  "write",
  "edit",
  "find",
  "grep",
  "ls",
]);

export function getPathBearingToolPath(
  toolName: string,
  input: unknown,
): string | null {
  if (!PATH_BEARING_TOOLS.has(toolName)) {
    return null;
  }

  const pathValue = toRecord(input).path;
  return typeof pathValue === "string" && pathValue.trim() !== "" ? pathValue : null;
}

/** Shell files that hold secret exports; they follow the same value-masking rules as `.env*`. */
const SECRET_SHELL_BASENAMES = new Set(["secrets.sh", "secrets.zsh", "secrets.bash", ".secrets"]);

/** Split a shell command into words. Quotes and backslashes vanish at expansion, so `secret"s.sh"` is one word. */
function commandWords(command: string): string[] {
  return command.replace(/["'\\]/g, "").split(/[\s`;&|()<>=]+/).filter((word) => word !== "");
}

/** Expand brace alternatives: `secrets.{sh,bash}` → `secrets.sh`, `secrets.bash`. */
const MAX_BRACE_DEPTH = 32;
const MAX_BRACE_EXPANSIONS = 256;

/** Null when the pattern is too deep or too large to enumerate; callers treat null as a possible match. */
function braceExpansions(name: string, depth = 0): string[] | null {
  const match = name.match(/\{([^{}]*)\}/);
  if (!match) return [name];
  if (depth >= MAX_BRACE_DEPTH) return null;
  const results: string[] = [];
  for (const alternative of match[1]!.split(",")) {
    const expanded = braceExpansions(name.slice(0, match.index) + alternative + name.slice(match.index! + match[0].length), depth + 1);
    if (expanded === null) return null;
    results.push(...expanded);
    if (results.length > MAX_BRACE_EXPANSIONS) return null;
  }
  return results;
}

/** True when a `*` or `?` glob could match a secret shell file name. */
function globMayMatchSecretShell(pattern: string): boolean {
  const source = pattern.replace(/[.+^$(){}|\\[\]]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  const regex = new RegExp(`^${source}$`);
  return [...SECRET_SHELL_BASENAMES].some((secret) => regex.test(secret));
}

/** True when a file name, as written or after brace expansion, may name a secret shell file. */
function nameMayBeSecretShell(name: string): boolean {
  const expansions = braceExpansions(name.toLowerCase());
  if (expansions === null) return true;
  return expansions.some((expanded) => {
    if (SECRET_SHELL_BASENAMES.has(expanded)) return true;
    // A bracket class counts as one character here; a glob that could match a secret name is flagged.
    const glob = expanded.replace(/\[[^\]]*\]/g, "?");
    return /[*?]/.test(glob) && globMayMatchSecretShell(glob);
  });
}

/** True when a shell command names a secret shell file as a word, e.g. `source ./secrets.sh`. */
export function commandMentionsSecretShell(command: string): boolean {
  return commandWords(command).some((word) => {
    if (nameMayBeSecretShell(basename(word))) return true;
    // A variable in a path (`$DIR/x`, `./dir/$NAME`) can expand to any file, so the path is flagged. A bare `$HOME` names no file.
    return word.includes("/") && word.includes("$");
  });
}

const SCRIPT_RUNNERS = new Set(["bash", "sh", "zsh", "source", ".", "python", "python3", "node", "perl", "ruby"]);
const COMMAND_PREFIXES = new Set(["env", "exec", "nohup", "time", "command"]);
const MAX_SCRIPT_DEPTH = 3;
const MAX_SCRIPT_BYTES = 1024 * 1024;

/** Split a command segment into shell words: quotes group a word and are removed; `\x` is an escaped `x`. */
function shellWords(segment: string): string[] {
  return (segment.match(/(?:[^\s"'\\]|\\.|"[^"]*"|'[^']*')+/g) ?? []).map((word) =>
    word.replace(/"([^"]*)"|'([^']*)'|\\(.)/g, (_match: string, double?: string, single?: string, escaped?: string) => double ?? single ?? escaped ?? ""));
}

/** Words of one command segment, without `VAR=value` assignments or command prefixes. */
function segmentWords(segment: string): string[] {
  const words = shellWords(segment);
  while (words.length > 0 && (/^[A-Za-z_]\w*=/.test(words[0]!) || COMMAND_PREFIXES.has(words[0]!))) words.shift();
  return words;
}

/**
 * Scripts a command runs or sources. A `./` path counts only as the command itself, never as an argument.
 * `failClosed` marks input this scanner cannot follow: `eval`, `xargs` feeding a script runner, or a script after `cd`.
 */
function scriptRuns(command: string): { targets: string[]; npmScripts: string[]; failClosed: boolean } {
  const targets: string[] = [];
  const npmScripts: string[] = [];
  let changesDirectory = false;
  let npmConfigured = false;
  for (const segment of commandSegments(command)) {
    if (/\bnpm_config_\w*=/i.test(segment)) npmConfigured = true;
    const [runner, ...operands] = segmentWords(segment);
    if (runner === undefined) continue;
    if (PACKAGE_RUNNERS.has(runner)) return { targets, npmScripts, failClosed: true };
    if (SCRIPT_RUNNERS.has(runner) && operands.some((operand) => INLINE_CODE_FLAG.test(operand))) {
      return { targets, npmScripts, failClosed: true };
    }
    if (runner === "eval") return { targets, npmScripts, failClosed: true };
    if (runner === "xargs" && operands.some((operand) => SCRIPT_RUNNERS.has(operand))) return { targets, npmScripts, failClosed: true };
    if (runner === "cd" || runner === "pushd") changesDirectory = true;
    if (runner === "npm") {
      const invocation = npmInvocation(operands);
      if (invocation.opaque || (npmConfigured && invocation.scripts.length > 0)) return { targets, npmScripts, failClosed: true };
      npmScripts.push(...invocation.scripts);
    } else if (runner!.startsWith("./")) targets.push(runner!);
    else if (SCRIPT_RUNNERS.has(runner!)) {
      const script = operands.find((operand) => !operand.startsWith("-"));
      if (script !== undefined) targets.push(script);
    }
  }
  return { targets, npmScripts, failClosed: changesDirectory && (targets.length > 0 || npmScripts.length > 0) };
}

/** Split a command at `;`, `&`, `|`, and newlines that are not quoted or escaped. */
function commandSegments(command: string): string[] {
  const segments: string[] = [];
  let current = "";
  let quote: string | undefined;
  for (let index = 0; index < command.length; index++) {
    const char = command[index]!;
    if (quote === undefined && char === "\\") {
      current += command.slice(index, index + 2);
      index++;
    } else if (quote === undefined && ";&|\n".includes(char)) {
      segments.push(current);
      current = "";
    } else {
      if (quote === undefined && (char === "\"" || char === "'")) quote = char;
      else if (char === quote) quote = undefined;
      current += char;
    }
  }
  segments.push(current);
  return segments;
}

/** Package runners that execute code this scanner cannot read; a command using one fails closed. */
const PACKAGE_RUNNERS = new Set(["npx", "yarn", "pnpm"]);
/** Interpreter flags that run inline code (`bash -c`, `python3 -c`, `node -e`), which this scanner cannot read. */
const INLINE_CODE_FLAG = /^-[a-zA-Z]*[cep]/;

const NPM_LIFECYCLE_HOOKS = new Map([
  ["test", ["pretest", "test", "posttest"]],
  ["t", ["pretest", "test", "posttest"]],
  ["tst", ["pretest", "test", "posttest"]],
  ["start", ["prestart", "start", "poststart"]],
  ["stop", ["prestop", "stop", "poststop"]],
  ["restart", ["prerestart", "restart", "prestop", "stop", "poststop", "prestart", "start", "poststart", "postrestart"]],
]);
/** npm subcommands that only read package metadata. Any subcommand not listed here or in NPM_LIFECYCLE_HOOKS fails closed. */
const NPM_READ_ONLY = new Set(["ls", "la", "ll", "list", "view", "v", "info", "show", "search", "s", "se", "outdated", "help", "whoami", "prefix", "root", "bin", "explain", "why", "fund", "doctor"]);
const NPM_SAFE_FLAGS = new Set(["-s", "--silent", "--if-present"]);
const NPM_GLOBAL_FLAG = /^(-g|--global|--location(=|$))/;

/**
 * package.json scripts an npm invocation runs, including npm's pre and post hooks. Default-deny: installs, exec, rebuild,
 * publish, and any unlisted subcommand are `opaque`, because they run dependency or package code this scanner cannot read.
 */
function npmInvocation(operands: string[]): { scripts: string[]; opaque: boolean } {
  const [subcommand, ...rest] = operands;
  if (subcommand === undefined) return { scripts: [], opaque: false };
  // A global option before the subcommand hides which subcommand runs.
  if (subcommand.startsWith("-")) return { scripts: [], opaque: true };
  // Words after `--` are arguments for the script, not npm options.
  const delimiter = rest.indexOf("--");
  const npmArgs = delimiter === -1 ? rest : rest.slice(0, delimiter);
  // Global options change which package or config is used, even for a read-only subcommand.
  if (npmArgs.some((operand) => NPM_GLOBAL_FLAG.test(operand))) return { scripts: [], opaque: true };
  if (NPM_READ_ONLY.has(subcommand)) return { scripts: [], opaque: false };
  const unknownFlag = npmArgs.some((operand) => operand.startsWith("-") && !NPM_SAFE_FLAGS.has(operand));
  if (subcommand === "run" || subcommand === "run-script") {
    if (unknownFlag) return { scripts: [], opaque: true };
    const name = rest.find((operand) => !operand.startsWith("-"));
    return { scripts: name === undefined ? [] : [`pre${name}`, name, `post${name}`], opaque: false };
  }
  const hooks = NPM_LIFECYCLE_HOOKS.get(subcommand);
  if (hooks === undefined || unknownFlag) return { scripts: [], opaque: true };
  return { scripts: hooks, opaque: false };
}

/** True when a command names a secret shell file, directly or through scripts it runs or sources. */
export async function commandReadsSecretShell(command: string, cwd: string, depth = 0): Promise<boolean> {
  if (commandMentionsSecretShell(command)) return true;
  for (const word of commandWords(command)) {
    if (await resolvesToSecretShell(resolve(cwd, word))) return true;
  }
  const { targets, npmScripts, failClosed } = scriptRuns(command);
  if (failClosed) return true;
  if (npmScripts.length > 0 && await npmRunsSecretShell(npmScripts, cwd, depth)) return true;
  for (const target of targets) {
    const scriptPath = resolve(cwd, target);
    const script = await readScript(scriptPath);
    if (script === "missing") continue;
    // An oversized script or one past the depth limit cannot be checked, so it fails closed.
    if (script === "unchecked" || depth + 1 >= MAX_SCRIPT_DEPTH) return true;
    if (await commandReadsSecretShell(script, dirname(scriptPath), depth + 1)) return true;
  }
  return false;
}

/** The nearest package.json at or above `cwd`, which is the manifest npm uses, and the directory its scripts run in. */
async function nearestManifest(cwd: string): Promise<{ directory: string; manifest: string | "unchecked" } | undefined> {
  for (let directory = cwd; ; directory = dirname(directory)) {
    const manifest = await readScript(join(directory, "package.json"));
    if (manifest !== "missing") return { directory, manifest };
    if (dirname(directory) === directory) return undefined;
  }
}

/** Follows the package.json scripts an npm command runs. An unreadable or oversized package.json cannot be followed, so it fails closed. */
async function npmRunsSecretShell(names: string[], cwd: string, depth: number): Promise<boolean> {
  // npm walks up from the real directory, so a symlinked working directory is resolved first.
  const start = await realpath(cwd).catch(() => undefined);
  if (start === undefined) return true;
  const found = await nearestManifest(start);
  if (found === undefined) return false;
  if (found.manifest === "unchecked" || depth + 1 >= MAX_SCRIPT_DEPTH) return true;
  let scripts: Record<string, unknown>;
  try {
    scripts = toRecord(toRecord(JSON.parse(found.manifest)).scripts);
  } catch {
    return false;
  }
  for (const name of names) {
    const body = scripts[name];
    // With no start script, npm runs `node server.js` instead, which this scanner does not read.
    if (name === "start" && typeof body !== "string") return true;
    if (typeof body === "string" && await commandReadsSecretShell(body, found.directory, depth + 1)) return true;
  }
  return false;
}

/** A symlink to a secret shell file reads the same secret, so the resolved name is checked too. */
async function resolvesToSecretShell(candidate: string): Promise<boolean> {
  try {
    return nameMayBeSecretShell(basename(await realpath(candidate)));
  } catch {
    return false;
  }
}

/**
 * Bounded script read. An absent or non-file target is `missing`. An oversized target, or one that exists but cannot be
 * read, might be a script, so it is `unchecked`; callers treat that as a match.
 */
async function readScript(scriptPath: string): Promise<string | "missing" | "unchecked"> {
  try {
    const info = await stat(scriptPath);
    if (!info.isFile()) return "missing";
    if (info.size > MAX_SCRIPT_BYTES) return "unchecked";
    return await readFile(scriptPath, "utf8");
  } catch (error) {
    const code = (error as { code?: string }).code;
    return code === "ENOENT" || code === "ENOTDIR" ? "missing" : "unchecked";
  }
}

/** Match `.env*` filenames, excluding `.env.example` templates, and known secret shell files. */
function isSensitiveEnvBasename(pathValue: string): boolean {
  const fileName = basename(pathValue).toLowerCase();
  if (SECRET_SHELL_BASENAMES.has(fileName)) return true;
  return fileName.startsWith(".env") && !fileName.endsWith(".env.example");
}

function lowercasePathBasename(pathValue: string): string {
  const trailingSeparators = pathValue.match(/[\\/]+$/)?.[0] ?? "";
  const pathWithoutTrailingSeparators = trailingSeparators
    ? pathValue.slice(0, -trailingSeparators.length)
    : pathValue;
  const separatorIndex = Math.max(
    pathWithoutTrailingSeparators.lastIndexOf("/"),
    pathWithoutTrailingSeparators.lastIndexOf("\\"),
  );
  return `${pathWithoutTrailingSeparators.slice(0, separatorIndex + 1)}${pathWithoutTrailingSeparators.slice(separatorIndex + 1).toLowerCase()}${trailingSeparators}`;
}

/** Resolve the exact read-path spelling Pi will use, including its file-name fallbacks. */
export function resolveReadPathForComparison(pathValue: string, cwd: string): string {
  const resolved = normalizePathForComparison(pathValue, cwd);
  if (resolved === INVALID_FILE_URL_PATH || existsSync(resolved)) return resolved;

  const nfdVariant = resolved.normalize("NFD");
  const variants = [
    resolved.replace(/ (AM|PM)\./gi, "\u202F$1."),
    nfdVariant,
    resolved.replace(/'/g, "\u2019"),
    nfdVariant.replace(/'/g, "\u2019"),
  ];
  return variants.find((candidate) => candidate !== resolved && existsSync(candidate)) ?? resolved;
}

/** Input, normalized, resolved-read, and real paths in both original and case-folded basename forms. */
export function getPathPolicyCandidates(pathValue: string, cwd: string): string[] {
  const normalizedPath = normalizePathForComparison(pathValue, cwd);
  const resolvedReadPath = resolveReadPathForComparison(pathValue, cwd);
  const candidates = [pathValue, normalizedPath, resolvedReadPath];
  for (const candidate of new Set([normalizedPath, resolvedReadPath])) {
    if (!candidate || candidate === INVALID_FILE_URL_PATH) continue;
    try {
      candidates.push(realpathSync.native(candidate));
    } catch {
      // Keep lexical candidates for missing paths and inaccessible targets.
    }
  }
  const uniqueCandidates = [...new Set(candidates.filter(Boolean))];
  const caseFoldedSensitivePaths = uniqueCandidates.some(isSensitiveEnvBasename)
    ? uniqueCandidates.map((candidate) => candidate.toLowerCase())
    : [];
  return [...new Set([
    ...uniqueCandidates,
    ...uniqueCandidates.map(lowercasePathBasename),
    ...caseFoldedSensitivePaths,
  ])];
}

/** Return a case-normalized path for matching the existing `.env*` path rules. */
export function sensitiveEnvPathForPolicy(
  pathValue: string,
  cwd = process.cwd(),
): string | null {
  const candidate = getPathPolicyCandidates(pathValue, cwd).find(isSensitiveEnvBasename);
  return candidate ? lowercasePathBasename(candidate) : null;
}

export function isSensitiveEnvPath(pathValue: string, cwd = process.cwd()): boolean {
  return getPathPolicyCandidates(pathValue, cwd).some(isSensitiveEnvBasename);
}

/**
 * Returns true when a file tool operates within the canonical session workspace.
 * Missing paths are checked through their nearest existing parent so new writes
 * remain eligible without weakening symlink containment.
 */
export interface WorkspaceLocalFileOperationOptions {
  allowWorkspaceEnvRead?: boolean;
  /** Treat a grep/find/ls with a dotenv selector as workspace-local; the caller redacts its output. */
  allowEnvSelector?: boolean;
}

export function hasProtectedEnvSelector(toolName: string, input: unknown): boolean {
  if (toolName !== "grep" && toolName !== "find" && toolName !== "ls") return false;

  const record = toRecord(input);
  return [record.path, record.glob, record.pattern].some((value) =>
    typeof value === "string" && value.toLowerCase().replaceAll("%2e", ".").includes(".env"),
  );
}

export function isWorkspaceLocalFileOperation(
  toolName: string,
  input: unknown,
  cwd: string,
  options: WorkspaceLocalFileOperationOptions = {},
): boolean {
  if (!PATH_BEARING_TOOLS.has(toolName) || !cwd) return false;

  if (hasProtectedEnvSelector(toolName, input) && options.allowEnvSelector !== true) return false;

  const inputPath = getPathBearingToolPath(toolName, input);
  const pathValue = inputPath ?? (
    toolName === "find" || toolName === "grep" || toolName === "ls" ? cwd : null
  );
  if (!pathValue) return false;

  const lexicalPath = normalizePathForComparison(pathValue, cwd);
  const normalizedPath = toolName === "read"
    ? resolveReadPathForComparison(pathValue, cwd)
    : lexicalPath;
  const normalizedCwd = normalizePathForComparison(cwd, cwd);
  if (!normalizedPath || !normalizedCwd || !existsSync(normalizedCwd)) return false;

  const isRequestedEnvPath = isSensitiveEnvBasename(lexicalPath) || isSensitiveEnvBasename(normalizedPath);
  if (toolName === "edit" && !existsSync(normalizedPath)) return false;

  try {
    const canonicalCwd = realpathSync.native(normalizedCwd);
    const canonicalTargetPath = existsSync(normalizedPath)
      ? realpathSync.native(normalizedPath)
      : normalizedPath;
    const isCanonicalEnvTarget = isSensitiveEnvBasename(canonicalTargetPath);
    let candidate = normalizedPath;
    while (!existsSync(candidate)) {
      const parent = dirname(candidate);
      if (parent === candidate) return false;
      candidate = parent;
    }
    const isCanonicalWorkspacePath = isPathWithinDirectory(
      realpathSync.native(candidate),
      canonicalCwd,
    );
    const isAllowedEnvRead = toolName === "read"
      && options.allowWorkspaceEnvRead === true
      && isCanonicalEnvTarget;
    return isCanonicalWorkspacePath
      && (!(isRequestedEnvPath || isCanonicalEnvTarget) || isAllowedEnvRead);
  } catch {
    return false;
  }
}

/**
 * Check workspace locality using canonical filesystem targets.
 * Missing targets are checked through their nearest existing parent so new
 * paths inherit canonical containment; unresolvable targets fail closed.
 */
export function isPathWithinCanonicalWorkingDirectory(
  pathValue: string,
  cwd: string,
): boolean {
  const normalizedPath = resolveReadPathForComparison(pathValue, cwd);
  const normalizedCwd = normalizePathForComparison(cwd, cwd);
  if (!normalizedPath || !normalizedCwd || !existsSync(normalizedCwd)) return false;
  try {
    const canonicalCwd = realpathSync.native(normalizedCwd);
    let candidate = normalizedPath;
    while (!existsSync(candidate)) {
      const parent = dirname(candidate);
      if (parent === candidate) return false;
      candidate = parent;
    }
    return isPathWithinDirectory(realpathSync.native(candidate), canonicalCwd);
  } catch {
    return false;
  }
}

export function isPathOutsideWorkingDirectory(
  pathValue: string,
  cwd: string,
): boolean {
  const normalizedCwd = normalizePathForComparison(cwd, cwd);
  const normalizedPath = resolveReadPathForComparison(pathValue, cwd);
  if (!normalizedCwd || !normalizedPath) {
    return false;
  }
  if (isSafeSystemPath(normalizedPath)) {
    return false;
  }
  return !isPathWithinDirectory(normalizedPath, normalizedCwd);
}

function containsGlobChars(value: string): boolean {
  return value.includes("*") || value.includes("?");
}

/**
 * Returns true if the given tool + normalized path combination qualifies for
 * automatic allow as a Pi infrastructure read.
 *
 * A path qualifies when:
 * 1. The tool is read-only (in READ_ONLY_PATH_BEARING_TOOLS).
 * 2. The normalized path is within one of the provided `infrastructureDirs`
 *    OR within the project-local Pi package directories
 *    (`<cwd>/.pi/npm/` or `<cwd>/.pi/git/`).
 *
 * `infrastructureDirs` entries may be absolute paths or patterns containing
 * `~`/`$HOME` (expanded at call time) or glob characters (`*`, `?`).
 * Project-local paths are computed fresh from `cwd` on each call so they
 * follow working-directory changes without a runtime rebuild.
 */
export function isPiInfrastructureRead(
  toolName: string,
  normalizedPath: string,
  infrastructureDirs: readonly string[],
  cwd: string,
): boolean {
  if (!READ_ONLY_PATH_BEARING_TOOLS.has(toolName)) {
    return false;
  }

  for (const dir of infrastructureDirs) {
    if (containsGlobChars(dir)) {
      if (wildcardMatch(dir, normalizedPath)) return true;
    } else {
      if (isPathWithinDirectory(normalizedPath, expandHomePath(dir)))
        return true;
    }
  }

  // Project-local Pi packages — checked fresh every call so CWD changes work.
  const projectNpmDir = join(cwd, ".pi", "npm");
  const projectGitDir = join(cwd, ".pi", "git");
  if (isPathWithinDirectory(normalizedPath, projectNpmDir)) {
    return true;
  }
  if (isPathWithinDirectory(normalizedPath, projectGitDir)) {
    return true;
  }

  return false;
}
