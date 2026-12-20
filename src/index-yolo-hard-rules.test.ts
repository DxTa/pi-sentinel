import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import { AUTO_MODE_BUILD_ID } from "./auto-mode-build";
import { AutoModeWorkerServer } from "./auto-mode-worker";
import piPermissionSystemExtension from "./index.ts";

const tempPaths: string[] = [];
const workers: AutoModeWorkerServer[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  tempPaths.push(dir);
  return dir;
}

afterEach(async () => {
  delete process.env.PI_CODING_AGENT_DIR;
  delete process.env.PI_SENTINEL_AUTO_SOCKET;
  delete process.env.KUBECONFIG;
  await Promise.all(workers.splice(0).map((worker) => worker.close()));
  await Promise.all(tempPaths.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

interface FakePi {
  handlers: Map<string, (event: unknown, ctx: unknown) => unknown>;
  commands: Map<string, unknown>;
  on: (name: string, handler: (event: unknown, ctx: unknown) => unknown) => void;
  registerCommand: (name: string, command: unknown) => void;
  getAllTools: () => string[];
  setActiveTools: (names: string[]) => void;
  events: {
    on: (name: string, handler: (event: unknown) => unknown) => () => void;
    emit: (name: string, payload: unknown) => void;
  };
}

function createFakePi(toolNames: string[] = ["bash"]): FakePi {
  const handlers = new Map<string, (event: unknown, ctx: unknown) => unknown>();
  const commands = new Map<string, unknown>();
  const eventHandlers = new Map<string, Array<(event: unknown) => unknown>>();
  return {
    handlers,
    commands,
    on: (name, handler) => {
      handlers.set(name, handler);
    },
    registerCommand: (name, command) => {
      commands.set(name, command);
    },
    getAllTools: () => toolNames,
    setActiveTools: vi.fn(),
    events: {
      on: (name, handler) => {
        const list = eventHandlers.get(name) ?? [];
        list.push(handler);
        eventHandlers.set(name, list);
        return () => {
          const current = eventHandlers.get(name) ?? [];
          eventHandlers.set(name, current.filter((item) => item !== handler));
        };
      },
      emit: (name, payload) => {
        for (const handler of eventHandlers.get(name) ?? []) handler(payload);
      },
    },
  };
}

function createContext(cwd: string, options: { hasUI?: boolean; choices?: string[] } = {}) {
  const choices = [...(options.choices ?? [])];
  return {
    cwd,
    hasUI: options.hasUI ?? false,
    ui: {
      notify: vi.fn(),
      setStatus: vi.fn(),
      select: vi.fn(async () => choices.shift()),
    },
    sessionManager: {
      getEntries: () => [],
      getSessionDir: () => null,
    },
  };
}


async function setup(
  mode: string,
  network: Record<string, unknown> = { enabled: false, unknownDomains: "allow", allowedDomains: [], deniedDomains: [] },
  permission: Record<string, unknown> = { "*": "ask", bash: { "*": "ask" } },
) {
  const agentDir = await makeTempDir("pi-yolo-agent-");
  const projectDir = await makeTempDir("pi-yolo-project-");
  process.env.PI_CODING_AGENT_DIR = agentDir;
  // An empty kubeconfig: the host's current context must not decide whether kubectl targets a local cluster.
  const kubeconfig = path.join(agentDir, "kubeconfig");
  await writeFile(kubeconfig, "");
  process.env.KUBECONFIG = kubeconfig;
  if (mode === "yolo" || mode === "auto") {
    // A classifier that never finishes loading: requests that reach it fail closed and prompt, with no real model.
    const socketPath = path.join(agentDir, "auto.sock");
    process.env.PI_SENTINEL_AUTO_SOCKET = socketPath;
    const worker = new AutoModeWorkerServer({
      socketPath,
      buildId: AUTO_MODE_BUILD_ID,
      provider: { ready: async () => undefined, classify: async () => { throw new Error("model_loading"); } },
    });
    await worker.start();
    workers.push(worker);
  }
  await writeFile(
    path.join(agentDir, "sentinel.json"),
    JSON.stringify({
      mode,
      yoloAskBashPatterns: [],
      permission,
      network,
      sandbox: { enabled: false, backend: "srt", defaultProfile: "online-dev" },
    }),
    "utf8",
  );
  const pi = createFakePi(["bash", "write", "edit", "read", "grep"]);
  piPermissionSystemExtension(pi as never);
  const context = createContext(projectDir, { hasUI: true, choices: Array(10).fill("Yes") });
  const run = (toolName: string, input: Record<string, unknown>) =>
    pi.handlers.get("tool_call")?.({ toolName, toolCallId: "t-" + Math.random(), input }, context as never) as Promise<{ block?: true; reason?: string } | undefined>;
  return { pi, projectDir, context, run };
}

async function writeSshRemote(repoDir: string): Promise<void> {
  await mkdir(path.join(repoDir, ".git"));
  await writeFile(
    path.join(repoDir, ".git", "config"),
    '[remote "origin"]\n\turl = git@github.com:example/repo.git\n',
    "utf8",
  );
}

const SSH_REMOTE = "git@example.test:org/repo.git";

describe("yolo mode hard rules", () => {
  it.each([
    ["write", { path: "/etc/yolo-test", content: "x" }],
    ["edit", { path: "/usr/bin/yolo-test", oldText: "a", newText: "b" }],
    ["bash", { command: "echo x > /etc/yolo-test" }],
    ["bash", { command: "for f in a; do cp $f /usr/bin/yolo-test; done" }],
  ])("blocks writing %s into a forbidden path without a dialog", async (toolName, input) => {
    const { run, context } = await setup("yolo");
    const result = await run(toolName, input);

    expect(result).toMatchObject({ block: true });
    expect(result?.reason).toContain("yolo");
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("keeps blocking a forbidden write on every attempt", async () => {
    const { run, context } = await setup("yolo");
    const input = { path: "/etc/yolo-test", content: "x" };

    expect(await run("write", input)).toMatchObject({ block: true });
    expect(await run("write", input)).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("does not apply the forbidden-path deny in manual mode", async () => {
    const { run } = await setup("manual");
    const result = await run("write", { path: "/etc/yolo-test", content: "x" });

    expect(result?.reason ?? "").not.toContain("yolo mode");
  });

  it.each([
    ["write", (dir: string) => ({ path: path.join(dir, "..", "yolo-outside.txt"), content: "x" })],
    ["bash", () => ({ command: "cat /etc/hosts" })],
    ["bash", () => ({ command: "echo x > /tmp/yolo-test" })],
  ])("lets external %s run without a dialog when the classifier is unavailable", async (toolName, makeInput) => {
    const { run, context, projectDir } = await setup("yolo");
    const result = await run(toolName, makeInput(projectDir));

    expect(result?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it.each([
    ["bash", () => ({ command: "docker ps" })],
    ["bash", () => ({ command: "git pull" })],
    ["bash", () => ({ command: "kubectl get pods" })],
  ])("lets %s run without a prompt", async (toolName, makeInput) => {
    const { run, context, projectDir } = await setup("yolo");
    const result = await run(toolName, makeInput(projectDir));

    expect(result?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it.each(["rm notes.txt", "cd src && rm -rf build", "/bin/rm notes.txt"])("lets %s run inside the workspace without a dialog", async (command) => {
    const { run, context } = await setup("yolo");

    expect(again?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it.each([
    "rm /opt/notes.txt",
    "kubectl apply -f x.yaml",
    "kubectl set image deploy/a a=b",
    "kubectl delete pod a",
  ])("blocks %s without a dialog", async (command) => {
    const { run, context } = await setup("yolo");

    expect(await run("bash", { command })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("blocks host SSH when the SRT credential boundary is disabled", async () => {
    const { run, context } = await setup("yolo");
    const result = await run("bash", { command: "ssh host ls" });

    expect(result).toMatchObject({
      block: true,
      reason: expect.stringContaining("implicit credential access requires the SRT read-only boundary"),
    });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("offers a project-scoped grant for one exact SSH command when SRT is disabled in auto mode", async () => {
    const { run, context } = await setup("auto");
    const command = "ssh auroraho@192.168.0.243 'df -h'";
    context.ui.select.mockResolvedValueOnce("Yes");
    context.ui.select.mockResolvedValueOnce("Allow for this project");

    const first = await run("bash", { command });
    expect(first?.block).toBeUndefined();
    expect(context.ui.select).toHaveBeenCalledTimes(2);
    expect(context.ui.select.mock.calls[1]?.[1]).toContain("Allow for this project");

    // A later identical command in this project skips the sandbox prompt; the ordinary Bash permission ask still applies.
    context.ui.select.mockResolvedValueOnce("Yes");
    const again = await run("bash", { command });
    expect(again?.block).toBeUndefined();
    expect(context.ui.select).toHaveBeenCalledTimes(3);
    expect(context.ui.select.mock.calls[2]?.[1]).not.toContain("Allow for this project");

    // A different remote command still prompts.
    context.ui.select.mockResolvedValueOnce("Yes");
    context.ui.select.mockResolvedValueOnce("Deny");
    expect(await run("bash", { command: "ssh auroraho@192.168.0.243 'rm -rf /'" })).toMatchObject({ block: true });
    expect(context.ui.select).toHaveBeenCalledTimes(5);
    expect(context.ui.select.mock.calls[4]?.[1]).toContain("Allow for this project");
  });
  it("prompts once for a git push to an SSH remote instead of blocking it when SRT is disabled", async () => {
    const { run, context, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);

    const result = await run("bash", { command: "git push origin feature" });

    expect(result?.block).toBeUndefined();
    expect(context.ui.select).toHaveBeenCalledOnce();
    expect(context.ui.select.mock.calls[0]?.[1]).toEqual(["Yes", "No", "No, provide reason"]);
  });

  it("blocks a git push to the default branch in manual mode without a dialog", async () => {
    const { run, context, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);

    expect(await run("bash", { command: "git push origin main" })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("blocks a git push to the default branch in auto mode without a dialog", async () => {
    const { run, context, projectDir } = await setup("auto");
    await writeSshRemote(projectDir);

    expect(await run("bash", { command: "git push origin main" })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("blocks a git push to an SSH remote when the one-time prompt is denied", async () => {
    const { run, context, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);
    context.ui.select.mockResolvedValueOnce("No");

    expect(await run("bash", { command: "git push origin feature" })).toMatchObject({ block: true });
    expect(context.ui.select).toHaveBeenCalledOnce();
  });

  it("auto-approves a git push to an SSH remote in yolo mode when SRT is disabled", async () => {
    const { run, context, projectDir } = await setup("yolo");
    await writeSshRemote(projectDir);

    expect((await run("bash", { command: "git push origin feature" }))?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("blocks a git push to main in yolo mode without a dialog", async () => {
    const { run, context, projectDir } = await setup("yolo");
    await writeSshRemote(projectDir);

    expect(await run("bash", { command: "git push origin main" })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("still blocks an SSH segment chained before a git push in a tool call", async () => {
    const { run, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);

    expect(await run("bash", { command: "ssh host ls; git push origin feature" })).toMatchObject({
      block: true,
      reason: expect.stringContaining("implicit credential access"),
    });
  });

  it("still blocks an SSH segment chained before a git push in user bash", async () => {
    const { pi, context, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);

    const result = await pi.handlers.get("user_bash")?.(
      { command: "ssh host ls; git push origin feature", cwd: projectDir },
      context as never,
    );

    expect(result).not.toHaveProperty("operations");
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("still blocks a git fetch into another repo chained after a git push", async () => {
    const { run } = await setup("manual");
    const otherRepo = await makeTempDir("pi-yolo-other-");
    await writeSshRemote(otherRepo);

    expect(await run("bash", { command: `git push git@example.test:org/repo.git feature; git -C ${otherRepo} fetch origin` })).toMatchObject({
      block: true,
    });
  });

  it.each([
    "git remote update && git push URL feature",
    "git -C OTHER fe't'ch origin && git push URL feature",
    "git push URL feature $(SSHWORD host ls)",
  ])("still blocks a chain that hides a remote or credential segment: %s", async (template) => {
    const { run } = await setup("manual");
    const otherRepo = await makeTempDir("pi-yolo-other-");
    await writeSshRemote(otherRepo);
    const command = template.replace("URL", SSH_REMOTE).replace("OTHER", otherRepo).replace("SSHWORD", "ssh");

    expect(await run("bash", { command })).toMatchObject({ block: true });
  });

  it("keeps local git commands in a push chain on the one-time prompt", async () => {
    const { run, context } = await setup("manual");

    expect((await run("bash", { command: "git add -A && git commit -m x && git push " + SSH_REMOTE + " feature" }))?.block).toBeUndefined();
    expect(context.ui.select).toHaveBeenCalledOnce();
  });

  it.each([
    "git -c core.sshCommand=x push @REMOTE@ feature",
    "git commit -S -m x; git push @REMOTE@ feature",
    "git -C . tag -s v1; git push @REMOTE@ feature",
  ])("still blocks a push chain with a non-plain git form or signing flag: %s", async (template) => {
    const { run, projectDir } = await setup("manual");
    await writeSshRemote(projectDir);

    expect(await run("bash", { command: template.replace("@REMOTE@", SSH_REMOTE) })).toMatchObject({ block: true });
  });

  it("runs external network exec without a dialog and blocks a denied domain", async () => {
    const { run, context } = await setup("yolo", { enabled: true, unknownDomains: "ask", allowedDomains: [], deniedDomains: ["blocked.test"] });

    expect((await run("bash", { command: "curl https://example.test" }))?.block).toBeUndefined();
    expect(await run("bash", { command: "curl -o /etc/yolo-test https://example.test" })).toMatchObject({ block: true });
    expect(await run("bash", { command: "curl https://blocked.test" })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it.each(["manual", "auto"])("keeps prompting for a write outside the workspace in %s mode", async (mode) => {
    const { run, context, projectDir } = await setup(mode);
    await run("write", { path: path.join(projectDir, "..", "yolo-outside.txt"), content: "x" });

    expect(context.ui.select).toHaveBeenCalled();
  });

  it("does not hard-deny an external Bash write in yolo and opens no dialog", async () => {
    const { run, context } = await setup("yolo");
    const result = await run("bash", { command: "touch /opt/yolo-shared/notes.txt" });

    expect(result?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it.each(["rm /opt/notes.txt", "kubectl uncordon node-a"])("blocks %s without a dialog", async (command) => {
    const { run, context } = await setup("yolo");

    expect(await run("bash", { command })).toMatchObject({ block: true });
    expect(context.ui.select).not.toHaveBeenCalled();
  });

  it("asks before an explicitly denied Git push and blocks on refusal", async () => {
    const { run, context } = await setup(
      "manual",
      { enabled: true, unknownDomains: "ask", allowedDomains: [], deniedDomains: [] },
      { "*": "ask", bash: { "git *": "deny" } },
    );
    context.ui.select.mockImplementation(async () => "No");

    await expect(run("bash", { command: "git push https://example.com/repo.git feature" }))
      .resolves.toMatchObject({ block: true });
    expect(context.ui.select).toHaveBeenCalledOnce();
  });

  it("uses one-time approval for Git pushes through earlier Bash gates", async () => {
    const { run, context } = await setup("manual");
    const outsideDir = await makeTempDir("pi-yolo-outside-");
    const command = `git -C ${outsideDir} push origin feature`;

    await run("bash", { command });
    const firstPromptCount = context.ui.select.mock.calls.length;
    await run("bash", { command });

    expect(firstPromptCount).toBeGreaterThan(0);
    expect(context.ui.select.mock.calls.length).toBeGreaterThan(firstPromptCount);
    for (const [, choices] of context.ui.select.mock.calls) {
      expect(choices).toEqual(["Yes", "No", "No, provide reason"]);
    }
  });
});

describe("yolo dotenv selector", () => {
  const input = { pattern: "KEY", glob: ".env*" };
  const result = { toolName: "grep", toolCallId: "t-env", input, isError: false, content: [{ type: "text", text: ".env:API_KEY=abc123" }], details: undefined };

  it("runs without a dialog and redacts the result", async () => {
    const { pi, run, context } = await setup("yolo");

    expect((await run("grep", input))?.block).toBeUndefined();
    expect(context.ui.select).not.toHaveBeenCalled();
    const redacted = await pi.handlers.get("tool_result")?.(result, context as never) as { content: { text: string }[] };
    expect(JSON.stringify(redacted)).not.toContain("abc123");
  });

  it("leaves the result alone outside yolo, where the user approved the prompt", async () => {
    const { pi, context } = await setup("manual");

    expect(await pi.handlers.get("tool_result")?.(result, context as never)).toBeUndefined();
  });
});

describe("pi clipboard temp files", () => {
  it("reads a pasted clipboard image without a prompt, even under a default ask rule", async () => {
    const { run, context } = await setup("manual");
    const clipboardFile = path.join(tmpdir(), `pi-clipboard-${randomUUID()}.png`);
    await writeFile(clipboardFile, "png", "utf8");
    try {
      expect((await run("read", { path: clipboardFile }))?.block).toBeUndefined();
      expect(context.ui.select).not.toHaveBeenCalled();
    } finally {
      await rm(clipboardFile, { force: true });
    }
  });

  it("still prompts for other files in the temp directory", async () => {
    const { run, context } = await setup("manual");
    const otherFile = path.join(tmpdir(), `pi-other-${randomUUID()}.txt`);
    await writeFile(otherFile, "text", "utf8");
    try {
      await run("read", { path: otherFile });
      expect(context.ui.select).toHaveBeenCalled();
    } finally {
      await rm(otherFile, { force: true });
    }
  });
});

describe("pi clipboard files outside os.tmpdir()", () => {
  it("reads a clipboard file whose temp root differs from the current TMPDIR without a prompt", async () => {
    const { run, context } = await setup("manual");
    const clipboardDir = await makeTempDir("pi-clipboard-");
    const clipboardFile = path.join(clipboardDir, `pi-clipboard-${randomUUID()}.png`);
    await writeFile(clipboardFile, "png", "utf8");
    vi.stubEnv("TMPDIR", await makeTempDir("pi-other-tmp-"));
    try {
      expect((await run("read", { path: clipboardFile }))?.block).toBeUndefined();
      expect(context.ui.select).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe("pi clipboard files through bash", () => {
  it("reads a clipboard file with cat without a prompt", async () => {
    const { run, context } = await setup("manual");
    const clipboardFile = path.join(tmpdir(), `pi-clipboard-${randomUUID()}.png`);
    await writeFile(clipboardFile, "png", "utf8");
    try {
      expect((await run("bash", { command: `cat ${clipboardFile}` }))?.block).toBeUndefined();
      expect(context.ui.select).not.toHaveBeenCalled();
    } finally {
      await rm(clipboardFile, { force: true });
    }
  });
});
