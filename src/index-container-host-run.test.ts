import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { resolveBashSandboxAccess } from "./index.ts";
import type { SandboxConfig } from "./sandbox/types";

const config: SandboxConfig = {
  enabled: true,
  backend: "srt",
  profiles: {},
  defaultProfile: "default",
  bypassCommands: [],
};

let home: string;
const previousHome = process.env.HOME;

beforeEach(async () => {
  home = await mkdtemp(path.join(tmpdir(), "sentinel-container-host-"));
  await mkdir(path.join(home, ".docker"));
  await writeFile(path.join(home, ".docker", "config.json"), "{}");
  process.env.HOME = home;
});

afterEach(async () => {
  process.env.HOME = previousHome;
  await rm(home, { recursive: true, force: true });
});

function resolve(command: string, containerHostRun: boolean, bypassed = false) {
  return resolveBashSandboxAccess(command, home, home, config, bypassed, false, containerHostRun);
}

describe("container CLI routing", () => {
  it.each(["docker version", "docker ps && podman images", "podman ps", "docker-compose up -d"])(
    "runs %s on the host when container host-run is on",
    async (command) => {
      const access = await resolve(command, true);
      expect(access).toMatchObject({ sandboxed: false, forceSrt: false, dockerRequiresSrt: false });
      expect(access.blockReason).toBeUndefined();
    },
  );

  it("keeps docker in SRT when container host-run is off", async () => {
    expect(await resolve("docker ps", false)).toMatchObject({ sandboxed: true, forceSrt: true, dockerRequiresSrt: true });
  });

  it("keeps a command with a non-container part in SRT unless bypassed", async () => {
    expect(await resolve("docker ps | head", true)).toMatchObject({ sandboxed: true });
    expect(await resolve("docker ps | head", true, true)).toMatchObject({ sandboxed: false, forceSrt: false });
    expect(await resolve("sh -c 'docker ps; rm -rf build'", true)).toMatchObject({ sandboxed: true });
  });

  it.each(["docker ps > ~/.ssh/id_ed25519", "docker ps > out.txt", "docker ps 2>&1", "podman ps $(cat x)"])(
    "keeps %s in SRT unless bypassed: redirects and substitutions are not plain container commands",
    async (command) => {
      expect(await resolve(command, true)).toMatchObject({ sandboxed: true });
    },
  );

  it.each(["docker -H tcp://example.invalid ps", "CONTAINER_HOST=tcp://example.invalid podman ps"])(
    "still blocks endpoint override %s",
    async (command) => {
      expect((await resolve(command, true)).blockReason).toMatch(/endpoint overrides/);
    },
  );

  it("still forces SRT for a protected credential read in a bypassed command", async () => {
    await mkdir(path.join(home, ".ssh"));
    await writeFile(path.join(home, ".ssh", "id_ed25519"), "key");
    const access = await resolve(`docker ps; cat ${home}/.ssh/id_ed25519`, true, true);
    expect(access).toMatchObject({ sandboxed: true, forceSrt: true });
  });
});
