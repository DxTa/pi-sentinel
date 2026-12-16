import { createHash } from "node:crypto";
import { homedir } from "node:os";

import { toRecord } from "#src/common";
import { relative, resolve } from "node:path";

import {
  getPathBearingToolPath,
  isPathOutsideWorkingDirectory,
  getPathPolicyCandidates,
  hasProtectedEnvSelector,
  isWorkspaceLocalFileOperation,
  normalizePathForComparison,
  PATH_BEARING_TOOLS,
  READ_ONLY_PATH_BEARING_TOOLS,
} from "#src/path-utils";
import { isProtectedWriteTarget, isSensitivePath } from "../../auto-mode-sensitive-paths";
import { bashInnerCommands } from "#src/bash-segments";
import { matchesGitPushCommand } from "#src/yolo-mode";
import { suggestSessionPattern } from "#src/pattern-suggest";
import { formatAskPrompt } from "#src/permission-prompts";
import { getEditReplacementText, getPermissionLogContext } from "#src/tool-input-preview";
import { buildAutoModeText } from "../../auto-mode-client";
import { MCP_TOOL_PREFIX } from "../../auto-mode-policy";
import { mcpArgsHaveSqlWrite } from "../../mcp-sql-write";
import { writeNeedsPrompt } from "../../auto-mode-write-checks";

/** MCP arguments past this size would leave the model's token window, so those calls always prompt. */
const MAX_MCP_TEXT_CHARS = 800;
import type { PermissionCheckResult } from "#src/types";
import type { GateDescriptor } from "./descriptor";
import { deriveDecisionValue } from "./helpers";
import type { ToolCallContext } from "./types";

/**
 * Derive the value used for session-approval pattern suggestions.
 *
 * Bash → command string; MCP → qualified target;
 * path-bearing tools → file path; others → catch-all wildcard.
 */
function deriveSuggestionValue(
  tcc: ToolCallContext,
  check: PermissionCheckResult,
): string {
  if (tcc.toolName === "bash") {
    const command = check.command ?? "";
    const inner = bashInnerCommands(command, { readSubstitutions: true });
    return inner?.commands.length === 1 ? inner.commands[0]! : command;
  }
  if (tcc.toolName === "mcp") return check.target ?? "mcp";
  return getPathBearingToolPath(tcc.toolName, tcc.input) ?? "*";
}

/**
 * Bash rules match the inner commands, so a session approval stores one pattern
 * per distinct inner command. Code that cannot be read statically and elevated
 * commands store nothing, so approving them never covers a later command.
 */
function sessionApprovalFor(
  tcc: ToolCallContext,
  check: PermissionCheckResult,
  suggestion: { surface: string; pattern: string },
): { surface: string; pattern: string } | { surface: string; patterns: string[] } {
  if (tcc.toolName !== "bash") return { surface: suggestion.surface, pattern: suggestion.pattern };
  const inner = bashInnerCommands(check.command ?? "", { readSubstitutions: true });
  if (!inner || inner.opaque || inner.elevated) return { surface: "bash", patterns: [] };
  const patterns = [...new Set(inner.commands.map((command) => suggestSessionPattern("bash", command).pattern))];
  return patterns.length === 1 ? { surface: "bash", pattern: patterns[0]! } : { surface: "bash", patterns };
}

/**
 * Any-argument rule for the second dialog step: every call of one tool, MCP: its exact server:tool.
 * Bash never widens; a surface already stored as `*` has nothing to widen.
 */
function toolWideApprovalFor(
  tcc: ToolCallContext,
  check: PermissionCheckResult,
  suggestion: { surface: string; pattern: string },
): { surface: string; pattern: string } | undefined {
  if (tcc.toolName === "bash") return undefined;
  // Outside paths stay per directory: the external-directory gate has no tool-wide option.
  const toolPath = getPathBearingToolPath(tcc.toolName, tcc.input);
  if (toolPath && tcc.cwd && isPathOutsideWorkingDirectory(toolPath, tcc.cwd)) return undefined;
  if (tcc.toolName === "mcp") {
    return check.target && check.target !== suggestion.pattern
      ? { surface: suggestion.surface, pattern: check.target }
      : undefined;
  }
  return suggestion.pattern === "*" ? undefined : { surface: suggestion.surface, pattern: "*" };
}

/**
 * Build a pure descriptor for the normal tool permission gate.
 *
 * Takes a pre-computed PermissionCheckResult (from checkPermission) and
 * returns a GateDescriptor that the runner can execute. No side effects.
 */
export function describeToolGate(
  tcc: ToolCallContext,
  check: PermissionCheckResult,
): GateDescriptor {
  const permissionLogContext = getPermissionLogContext(
    check,
    tcc.input,
    PATH_BEARING_TOOLS,
  );

  // Compute session approval suggestion for the "for this session" option.
  const suggestion = suggestSessionPattern(
    tcc.toolName,
    deriveSuggestionValue(tcc, check),
  );

  const freshApproval =
    tcc.toolName === "bash" && matchesGitPushCommand(check.command ?? "");
  const sessionApproval = freshApproval
    ? undefined
    : sessionApprovalFor(tcc, check, suggestion);
  const sessionLabel = !sessionApproval
    ? undefined
    : "patterns" in sessionApproval
      ? sessionApproval.patterns.length === 0
        ? "Yes, allow this once (code that cannot be matched is not remembered)"
        : 'Yes, allow bash ' + sessionApproval.patterns.map((p) => JSON.stringify(p)).join(', ') + ' for this session'
      : suggestion.label;
  const storedPattern = sessionApproval && "pattern" in sessionApproval ? sessionApproval : undefined;
  const toolWideApproval = storedPattern ? toolWideApprovalFor(tcc, check, suggestion) : undefined;
  const toolWideName = tcc.toolName === "mcp" ? toolWideApproval?.pattern : toolWideApproval?.surface;
  const scopeLabel = (scope: string) =>
    `Yes, for this ${scope}: ${storedPattern?.surface} "${storedPattern?.pattern}"`;

  const askMessage = formatAskPrompt(
    check,
    tcc.agentName ?? undefined,
    tcc.input,
  );
  const toolPath = getPathBearingToolPath(tcc.toolName, tcc.input);
  const inputRecord = toRecord(tcc.input);
  const autoModeCommand = tcc.autoModeCommand;
  const autoModeOperation =
    tcc.toolName === "read"
      ? "read"
      : READ_ONLY_PATH_BEARING_TOOLS.has(tcc.toolName)
        ? "list"
        : tcc.toolName === "write" || tcc.toolName === "edit"
          ? tcc.toolName
          : tcc.toolName === "bash"
            ? "exec"
            : tcc.toolName.startsWith(MCP_TOOL_PREFIX) ? "tool" : undefined;
  // MCP calls touch no workspace path; the model and the policy judge them.
  const mcpText = autoModeOperation === "tool"
    ? buildAutoModeText({ toolName: tcc.toolName, operation: "tool", args: tcc.input })
    : undefined;
  // Oversized, destructive-hinted or SQL-writing MCP calls and commands without text always prompt.
  const requestReadable = autoModeOperation === "tool"
    ? mcpText!.length <= MAX_MCP_TEXT_CHARS && tcc.mcpDestructiveHint !== true && !mcpArgsHaveSqlWrite(tcc.input)
    : autoModeOperation !== "exec" || (Boolean(autoModeCommand?.trim()) && Boolean(tcc.cwd));
  const autoModeWorkspaceLocal = autoModeOperation === "tool"
    ? requestReadable
    : autoModeOperation === "exec"
    ? tcc.autoModeWorkspaceLocal === true && requestReadable
    : autoModeOperation !== undefined
      && tcc.cwd !== undefined
      && isWorkspaceLocalFileOperation(tcc.toolName, tcc.input, tcc.cwd, {
        allowWorkspaceEnvRead: true,
        allowEnvSelector: tcc.mode === "yolo",
      });
  const autoModeWorkspaceRelativePath =
    autoModeWorkspaceLocal && toolPath && tcc.cwd
      ? relative(tcc.cwd, resolve(tcc.cwd, toolPath)).replaceAll("\\", "/")
      : undefined;
  const autoModeContent = autoModeOperation === "write"
    ? typeof inputRecord.content === "string" ? inputRecord.content : undefined
    : autoModeOperation === "edit" ? getEditReplacementText(inputRecord) : undefined;
  const autoModeTextTruncated = autoModeOperation === "exec"
    ? false
    : (autoModeContent?.length ?? 0) > 800;
  const autoModeText = requestReadable && autoModeOperation !== undefined
    ? mcpText ?? (autoModeOperation === "exec" && autoModeCommand !== undefined
      ? buildAutoModeText({ toolName: tcc.toolName, operation: autoModeOperation, command: autoModeCommand! })
      : autoModeContent !== undefined
        ? buildAutoModeText({
            toolName: tcc.toolName,
            operation: autoModeOperation,
            ...(autoModeWorkspaceRelativePath
              ? { workspaceRelativePath: autoModeWorkspaceRelativePath }
              : {}),
            content: autoModeContent,
          })
        : undefined)
    : undefined;
  const autoModeInner = autoModeOperation === "exec" ? bashInnerCommands(autoModeCommand ?? "", { readSubstitutions: true }) : null;
  const forcePromptInYolo =
    (freshApproval && tcc.mode === "auto") || (tcc.mode !== "yolo" && hasProtectedEnvSelector(tcc.toolName, tcc.input));
  // A local path was already resolved canonically inside the workspace. Elsewhere check every spelling,
  // including symlink targets, so a link cannot hide a system path.
  const autoModeHardRuleTargets = !tcc.cwd
    ? []
    : toolPath
      ? autoModeWorkspaceLocal
        ? [normalizePathForComparison(toolPath, tcc.cwd)]
        : getPathPolicyCandidates(toolPath, tcc.cwd)
      : autoModeOperation === "list" ? [tcc.cwd] : [];
  const autoModeHardRuleHit = autoModeOperation === "tool"
    ? false
    : autoModeOperation === "exec"
    ? tcc.autoModeHardRuleHit ?? true
    : autoModeHardRuleTargets.length === 0
      || hasProtectedEnvSelector(tcc.toolName, tcc.input)
      || autoModeHardRuleTargets.some((target) => isSensitivePath(target, homedir())
        || ((autoModeOperation === "write" || autoModeOperation === "edit") && isProtectedWriteTarget(target, homedir())));

  // Sensitive paths outside the workspace never reach the model; local hard-rule hits still do, then the policy prompts.
  const sensitiveOutsideWorkspace = autoModeHardRuleHit && !autoModeWorkspaceLocal;

  return {
    surface: tcc.toolName,
    input: tcc.input,
    denialContext: {
      kind: "tool",
      check,
      agentName: tcc.agentName ?? undefined,
      input: tcc.input,
    },
    ...(sessionApproval ? { sessionApproval } : {}),
    ...(toolWideApproval ? { toolWideApproval } : {}),
    ...(freshApproval ? { freshApproval: true } : {}),
    promptDetails: {
      source: "tool_call",
      agentName: tcc.agentName,
      message: askMessage,
      toolCallId: tcc.toolCallId,
      toolName: tcc.toolName,
      requestDigest: createHash("sha256").update(JSON.stringify(tcc.input ?? null)).digest("hex"),
      ...(sessionLabel ? { sessionLabel } : {}),
      ...(storedPattern
        ? {
            workspaceLabel: scopeLabel("workspace"),
            globalLabel: `Yes, globally: ${storedPattern.surface} "${storedPattern.pattern}"`,
          }
        : {}),
      ...(toolWideName ? { anyArgsLabel: `Any ${toolWideName} call` } : {}),
      ...(freshApproval ? { allowSession: false } : {}),
      ...permissionLogContext,
      ...(autoModeOperation
        ? {
            autoModeEligible: check.state === "ask"
              && requestReadable
              && !sensitiveOutsideWorkspace
              // Agent instruction files, agent directives and secret references score benign; check the full content.
              && !((autoModeOperation === "write" || autoModeOperation === "edit")
                && writeNeedsPrompt(autoModeWorkspaceRelativePath ?? toolPath ?? undefined, autoModeContent))
              && (autoModeOperation !== "exec"
                // Elevated commands always prompt.
                || (autoModeInner?.elevated !== true
                  && (tcc.sandboxed === true
                    // Host Bash reaches the model only without command substitution.
                    || autoModeInner !== null))),
            autoModeWorkspaceLocal,
            autoModeTargetsWorkspace: autoModeOperation === "exec"
              ? tcc.autoModeTargetsWorkspace === true
              : autoModeWorkspaceLocal,
            autoModeHardRuleHit,
            ...(autoModeWorkspaceRelativePath
              ? { autoModeWorkspaceRelativePath }
              : {}),
            autoModeOperation,
            ...(autoModeOperation === "exec"
              ? {
                  autoModeSandboxed: tcc.sandboxed === true,
                  ...(tcc.autoModeUnits ? { autoModeUnits: [...tcc.autoModeUnits], autoModeOpaque: tcc.autoModeOpaque === true } : {}),
                }
              : {}),
            ...(autoModeText !== undefined && !sensitiveOutsideWorkspace ? { autoModeText, autoModeTextTruncated } : {}),
            ...(forcePromptInYolo ? { forcePromptInYolo: true } : {}),
          }
        : {}),
    },
    logContext: {
      source: "tool_call",
      toolCallId: tcc.toolCallId,
      toolName: tcc.toolName,
      message: askMessage,
      ...permissionLogContext,
    },
    decision: {
      surface: tcc.toolName,
      value: deriveDecisionValue(
        tcc.toolName,
        check,
        getPathBearingToolPath(tcc.toolName, tcc.input) ?? undefined,
      ),
    },
  };
}
