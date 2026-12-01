import { mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import piPermissionSystemExtension from "./index.ts";
import { getPermissionsService, unpublishPermissionsService } from "./service.ts";

const ORIGINAL_AGENT_DIR = process.env.PI_CODING_AGENT_DIR;
const ORIGINAL_SENTINEL_MODE = process.env.PI_SENTINEL_MODE;
const tempPaths: string[] = [];

afterEach(async () => {
  unpublishPermissionsService();
  if (ORIGINAL_AGENT_DIR === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = ORIGINAL_AGENT_DIR;
  if (ORIGINAL_SENTINEL_MODE === undefined) delete process.env.PI_SENTINEL_MODE;
  else process.env.PI_SENTINEL_MODE = ORIGINAL_SENTINEL_MODE;
  await Promise.all(tempPaths.splice(0).map((dir) => rm(dir, { recursive: true, force: true, maxRetries: 5 })));
});

function createFakePi() {
  const eventHandlers = new Map<string, (data: unknown) => unknown>();
  return {
    eventHandlers,
    on: vi.fn(),
    registerCommand: vi.fn(),
    getAllTools: () => ["bash", "read", "write", "edit"],
    setActiveTools: vi.fn(),
    events: {
      on: (name: string, handler: (data: unknown) => unknown) => {
        eventHandlers.set(name, handler);
        return () => undefined;
      },
      emit: () => undefined,
    },
  };
}

describe("PermissionsService.getMode", () => {
  it("reports the configured mode, then the session mode after set-session-mode", async () => {
    const agentDir = await realpath(await mkdtemp(path.join(tmpdir(), "pi-service-mode-agent-")));
    tempPaths.push(agentDir);
    await writeFile(path.join(agentDir, "sentinel.json"), JSON.stringify({ mode: "manual" }), "utf8");
    process.env.PI_CODING_AGENT_DIR = agentDir;
    delete process.env.PI_SENTINEL_MODE;

    const pi = createFakePi();
    piPermissionSystemExtension(pi as never);

    const service = getPermissionsService() as unknown as { getMode: () => string };
    expect(service.getMode()).toBe("manual");

    pi.eventHandlers.get("pi-sentinel:set-session-mode")?.({ mode: "yolo" });
    expect(service.getMode()).toBe("yolo");
  });
});
