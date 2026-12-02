import type {
  BeforeAgentStartEventResult,
  ExtensionContext,
} from "@earendil-works/pi-coding-agent";

import { createBeforeAgentStartPromptStateKey } from "#src/before-agent-start-cache";
import type { PermissionSession } from "#src/permission-session";
import { resolveSkillPromptEntries } from "#src/skill-prompt-sanitizer";
import { sanitizeAvailableToolsSection } from "#src/system-prompt-sanitizer";
import { getToolNameFromValue, type ToolRegistry } from "#src/tool-registry";
import type { PermissionState } from "#src/types";

/** Minimal subset of BeforeAgentStartEvent used by this handler. */
interface BeforeAgentStartPayload {
  systemPrompt: string;
}

/**
 * Pure helper: returns true when the tool should be exposed to the agent.
 * Checks the tool-level permission (not command-level) so that a blanket
 * `bash: deny` hides the tool entirely before any invocation is attempted.
 */
export function shouldExposeTool(
  toolName: string,
  agentName: string | null,
  getToolPermission: (toolName: string, agentName?: string) => PermissionState,
): boolean {
  const toolPermission = getToolPermission(toolName, agentName ?? undefined);
  return toolPermission !== "deny";
}

/**
 * Handles the `before_agent_start` event: tool filtering + prompt sanitization.
 *
 * Constructor deps:
 * - `session` — encapsulates all mutable session state
 * - `toolRegistry` — Pi tool API subset (getAll + getActive + setActive)
 */
export class AgentPrepHandler {
  /**
   * Prompt returned for the current prompt-state key. Pi applies a returned
   * systemPrompt to one run only, so a cache hit must return it again;
   * returning {} would send the unsanitized prompt and break the provider cache.
   */
  private cachedPrompt: string | undefined;

  constructor(
    private readonly session: PermissionSession,
    private readonly toolRegistry: ToolRegistry,
  ) {}

  // eslint-disable-next-line @typescript-eslint/require-await
  async handle(
    event: BeforeAgentStartPayload,
    ctx: ExtensionContext,
  ): Promise<BeforeAgentStartEventResult> {
    const { session } = this;
    session.activate(ctx);
    session.refreshConfig(ctx);

    const agentName = session.resolveAgentName(ctx, event.systemPrompt);
    const allowedTools = this.syncActiveTools(agentName);

    const promptStateCacheKey = createBeforeAgentStartPromptStateKey({
      agentName,
      cwd: ctx.cwd,
      permissionStamp: session.getPolicyCacheStamp(agentName ?? undefined),
      systemPrompt: event.systemPrompt,
      allowedToolNames: allowedTools,
    });

    if (!session.shouldUpdatePromptState(promptStateCacheKey)) {
      return this.cachedPrompt === undefined
        ? {}
        : { systemPrompt: this.cachedPrompt };
    }

    session.commitPromptStateCacheKey(promptStateCacheKey);

    const toolPromptResult = sanitizeAvailableToolsSection(
      event.systemPrompt,
      allowedTools,
    );
    const skillPromptResult = resolveSkillPromptEntries(
      toolPromptResult.prompt,
      session,
      agentName,
      ctx.cwd,
    );
    session.setActiveSkillEntries(skillPromptResult.entries);

    this.cachedPrompt =
      skillPromptResult.prompt === event.systemPrompt
        ? undefined
        : skillPromptResult.prompt;
    return this.cachedPrompt === undefined
      ? {}
      : { systemPrompt: this.cachedPrompt };
  }

  /**
   * Diffs the active tools against policy: drops denied tools, restores tools
   * this handler hid once allowed again, and calls setActive only when the
   * result differs. Never activates a tool it did not hide.
   */
  private syncActiveTools(agentName: string | null): string[] {
    const { session, toolRegistry } = this;
    const registered = new Set(
      toolRegistry
        .getAll()
        .map(getToolNameFromValue)
        .filter((name): name is string => name !== null),
    );
    const isExposed = (toolName: string): boolean =>
      shouldExposeTool(toolName, agentName, (t, a) =>
        session.getToolPermission(t, a),
      );

    const current = toolRegistry.getActive();
    const hidden = new Set(session.getHiddenToolNames());
    const next: string[] = [];

    for (const toolName of current) {
      if (isExposed(toolName)) {
        next.push(toolName);
      } else {
        hidden.add(toolName);
      }
    }

    for (const toolName of hidden) {
      if (!registered.has(toolName)) {
        hidden.delete(toolName);
      } else if (isExposed(toolName)) {
        hidden.delete(toolName);
        if (!next.includes(toolName)) {
          next.push(toolName);
        }
      }
    }

    session.setHiddenToolNames(hidden);
    if (!isSameToolSet(current, next)) {
      toolRegistry.setActive(next);
    }
    return next;
  }
}

function isSameToolSet(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((name) => b.includes(name));
}
