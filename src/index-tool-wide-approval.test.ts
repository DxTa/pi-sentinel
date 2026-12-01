import { realpath, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import piPermissionSystemExtension from "./index.ts";

const ORIGINAL_HOME = process.env.HOME;
const tempPaths: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  // macOS tmpdir() is a symlink into /private; canonical paths keep cwd and targets comparable to the gate's.
  const dir = await realpath(await mkdtemp(path.join(tmpdir(), prefix)));
  tempPaths.push(dir);
  return dir;
}

afterEach(async () => {
  delete process.env.PI_CODING_AGENT_DIR;
  if (ORIGINAL_HOME === undefined) delete process.env.HOME;
  else process.env.HOME = ORIGINAL_HOME;
  await Promise.all(tempPaths.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

function createFakePi() {
  const handlers = new Map<string, (event: unknown, ctx: unknown) => unknown>();
  return {
    handlers,
    on: (name: string, handler: (event: unknown, ctx: unknown) => unknown) => {
      handlers.set(name, handler);
    },
    registerCommand: vi.fn(),
    getAllTools: () => ["bash", "read", "write", "edit"],
    setActiveTools: vi.fn(),
    events: { on: () => () => undefined, emit: () => undefined },
  };
}

/** Picks the workspace scope, then the second-step answer. */
function scriptedDialog(secondStep: string) {
  return vi.fn(async (_title: string, options: string[]) => {
    if (options.includes("Only this pattern")) return secondStep;
    return options.find((option) => option.startsWith("Yes, for this workspace"));
  });
}

async function setup(mode: "manual" | "auto", secondStep: string) {
  const home = await makeTempDir("pi-tool-wide-home-");
  process.env.HOME = home;
  const agentDir = await makeTempDir("pi-tool-wide-agent-");
  const projectDir = await makeTempDir("pi-tool-wide-project-");
  process.env.PI_CODING_AGENT_DIR = agentDir;
  // The global config is agentDir/sentinel.json (src/config-paths.ts).
  await writeFile(
    path.join(agentDir, "sentinel.json"),
    JSON.stringify({
      mode,
      permission: { "*": "ask", write: "ask", edit: "ask" },
      network: { enabled: false, unknownDomains: "allow", allowedDomains: [], deniedDomains: [] },
      sandbox: { enabled: true, backend: "srt", defaultProfile: "online-dev", bypassCommands: [] },
    }),
    "utf8",
  );
  const pi = createFakePi();
  piPermissionSystemExtension(pi as never);
  const ui = { notify: vi.fn(), setStatus: vi.fn(), select: scriptedDialog(secondStep) };
  const context = {
    cwd: projectDir,
    hasUI: true,
    ui,
    sessionManager: { getEntries: () => [], getSessionDir: () => null },
  };
  const runTool = (toolName: string, input: unknown) =>
    pi.handlers.get("tool_call")?.(
      { toolName, toolCallId: `t-${Math.random()}`, input },
      context as never,
    ) as Promise<{ block?: true; reason?: string } | undefined>;
  return { runTool, ui, projectDir };
}

describe("tool-wide write approval", () => {
  it("allows any later write without a prompt in auto mode", async () => {
    const { runTool, ui, projectDir } = await setup("auto", "Any write call");

    expect((await runTool("write", { path: path.join(projectDir, "src", "a.txt"), content: "a" }))?.block)
      .toBeUndefined();
    const prompts = ui.select.mock.calls.length;
    expect(prompts).toBeGreaterThan(0);
    expect((await runTool("write", { path: path.join(projectDir, "lib", "b.txt"), content: "b" }))?.block)
      .toBeUndefined();
    expect(ui.select.mock.calls.length).toBe(prompts);
  });

  it("prompts again for other arguments after a pattern-only approval", async () => {
    const { runTool, ui, projectDir } = await setup("auto", "Only this pattern");

    await runTool("write", { path: path.join(projectDir, "src", "a.txt"), content: "a" });
    const prompts = ui.select.mock.calls.length;
    expect(prompts).toBeGreaterThan(0);
    await runTool("write", { path: path.join(projectDir, "lib", "b.txt"), content: "b" });
    expect(ui.select.mock.calls.length).toBeGreaterThan(prompts);
  });

  it("does not let a tool-wide write approval skip a dotenv write", async () => {
    const { runTool, ui, projectDir } = await setup("auto", "Any write call");

    await runTool("write", { path: path.join(projectDir, "src", "a.txt"), content: "a" });
    const prompts = ui.select.mock.calls.length;
    const result = await runTool("write", { path: path.join(projectDir, ".env"), content: "TOKEN=x" });
    expect(result?.block === true || ui.select.mock.calls.length > prompts).toBe(true);
  });
});
