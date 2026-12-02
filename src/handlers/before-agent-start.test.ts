import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { describe, expect, it, vi } from "vitest";

import { AgentPrepHandler } from "#src/handlers/before-agent-start";
import type { PermissionSession } from "#src/permission-session";
import type { ToolRegistry } from "#src/tool-registry";
import type { PermissionState } from "#src/types";

interface HarnessOptions {
  registered: string[];
  active: string[];
  permissions?: Record<string, PermissionState>;
}

/** Fake Pi tool API with real active-list state, so repeated calls observe earlier writes. */
function createHarness({ registered, active, permissions = {} }: HarnessOptions) {
  let activeTools = [...active];
  const setActive = vi.fn((names: string[]) => {
    activeTools = [...names];
  });
  const registry: ToolRegistry = {
    getAll: () => registered.map((name) => ({ name })),
    getActive: () => [...activeTools],
    setActive,
  };

  let hidden = new Set<string>();
  let promptKey: string | null = null;
  const session = {
    activate: vi.fn(),
    refreshConfig: vi.fn(),
    resolveAgentName: () => null,
    getToolPermission: (toolName: string) => permissions[toolName] ?? "allow",
    getPolicyCacheStamp: () => "stamp",
    shouldUpdatePromptState: (key: string) => key !== promptKey,
    commitPromptStateCacheKey: (key: string) => {
      promptKey = key;
    },
    setActiveSkillEntries: vi.fn(),
    getHiddenToolNames: () => new Set(hidden),
    setHiddenToolNames: (names: ReadonlySet<string>) => {
      hidden = new Set(names);
    },
  } as unknown as PermissionSession;

  const handler = new AgentPrepHandler(session, registry);
  const ctx = { cwd: "/tmp/project" } as unknown as ExtensionContext;

  return {
    setActive,
    activeTools: () => [...activeTools],
    setPermission: (toolName: string, state: PermissionState) => {
      permissions[toolName] = state;
    },
    run: (systemPrompt = "You are a coding agent.") =>
      handler.handle({ systemPrompt }, ctx),
  };
}

describe("AgentPrepHandler tool activation", () => {
  it("leaves inactive tools inactive when nothing is denied", async () => {
    const harness = createHarness({
      registered: ["bash", "web_search", "set_plan"],
      active: ["bash"],
    });

    await harness.run();

    expect(harness.setActive).not.toHaveBeenCalled();
    expect(harness.activeTools()).toEqual(["bash"]);
  });

  it("removes an active tool that becomes denied", async () => {
    const harness = createHarness({
      registered: ["bash", "read"],
      active: ["bash", "read"],
      permissions: { read: "deny" },
    });

    await harness.run();

    expect(harness.setActive).toHaveBeenCalledTimes(1);
    expect(harness.activeTools()).toEqual(["bash"]);
  });

  it("restores a tool it hid once permission allows it again", async () => {
    const harness = createHarness({
      registered: ["bash", "read"],
      active: ["bash", "read"],
      permissions: { read: "deny" },
    });
    await harness.run();

    harness.setPermission("read", "allow");
    await harness.run();

    expect(harness.activeTools()).toEqual(["bash", "read"]);
  });

  it("never activates a tool it did not hide", async () => {
    const harness = createHarness({
      registered: ["bash", "web_search"],
      active: ["bash"],
    });

    await harness.run();
    await harness.run();

    expect(harness.activeTools()).toEqual(["bash"]);
    expect(harness.setActive).not.toHaveBeenCalled();
  });

  it("calls setActive only when the resulting list differs", async () => {
    const harness = createHarness({
      registered: ["bash", "read"],
      active: ["bash", "read"],
      permissions: { read: "deny" },
    });

    await harness.run();
    await harness.run();

    expect(harness.setActive).toHaveBeenCalledTimes(1);
  });

  it("does not reactivate a hidden tool that is no longer registered", async () => {
    const registered = ["bash", "read"];
    const harness = createHarness({
      registered,
      active: ["bash", "read"],
      permissions: { read: "deny" },
    });
    await harness.run();

    registered.splice(registered.indexOf("read"), 1);
    harness.setPermission("read", "allow");
    await harness.run();

    expect(harness.activeTools()).toEqual(["bash"]);
  });

  it("passes the resulting active list to the prompt sanitizer", async () => {
    const harness = createHarness({
      registered: ["bash", "read"],
      active: ["bash", "read"],
      permissions: { bash: "deny" },
    });
    const prompt = [
      "Guidelines:",
      "- use bash for file operations like ls, rg, find",
      "- be brief",
    ].join("\n");

    const result = await harness.run(prompt);

    expect(result.systemPrompt).not.toContain("use bash for file operations");
    expect(result.systemPrompt).toContain("- be brief");
  });

  // Pi applies a returned systemPrompt to one run only. Returning {} on a
  // cache hit sends the unsanitized prompt and breaks the provider cache.
  it("returns the same sanitized prompt when the prompt-state key is unchanged", async () => {
    const harness = createHarness({
      registered: ["bash", "read"],
      active: ["bash", "read"],
      permissions: { bash: "deny" },
    });
    const prompt = [
      "Guidelines:",
      "- use bash for file operations like ls, rg, find",
      "- be brief",
    ].join("\n");

    const first = await harness.run(prompt);
    const second = await harness.run(prompt);

    expect(first.systemPrompt).toBeDefined();
    expect(second.systemPrompt).toBe(first.systemPrompt);
  });
});
