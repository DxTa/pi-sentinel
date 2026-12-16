import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { commandMentionsSecretShell, commandReadsSecretShell } from "./path-utils.js";

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

async function makeWorkspace(files: Record<string, string>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), "pi-command-secret-"));
  temporaryDirectories.push(directory);
  await Promise.all(Object.entries(files).map(([name, content]) => writeFile(path.join(directory, name), content, "utf8")));
  return directory;
}

describe("commandMentionsSecretShell", () => {
  it("flags direct, quoted, brace, glob, and expanded references to secret shell files", () => {
    for (const command of [
      "source ./secrets.sh",
      ". ~/secrets.zsh",
      "cat \"/x/secrets.bash\"",
      "cat '/x/.secrets'",
      "source ${HOME}/secrets.sh",
      "cat ./SECRETS.SH",
      "cat ./secrets.s?",
      "cat ./secrets.*",
      "cat ./secret\"s.sh\"",
      "cat ./secret\\s.sh",
      "cat ./secrets.{sh,bash}",
      "cat ./$DIR/secrets.sh",
      "cat ./dir/$NAME",
    ]) {
      expect(commandMentionsSecretShell(command), command).toBe(true);
    }
  });

  it("does not flag unrelated commands, globs in search patterns, or bare variables", () => {
    for (const command of [
      "cat ./secrets.yaml",
      "echo secrets.shell",
      "ls -la",
      "cat ./notes.sh",
      "rg 'TODO.*fix' src",
      "echo $HOME",
    ]) {
      expect(commandMentionsSecretShell(command), command).toBe(false);
    }
  });
});

describe("commandReadsSecretShell", () => {
  it("follows a script that is run or sourced and names a secret shell file", async () => {
    const workspace = await makeWorkspace({
      "loader.sh": ". \"$(dirname \"$0\")/secrets.sh\"\nprintf '%s\\n' \"$TOKEN\"\n",
      "plain.sh": "echo hello\n",
    });

    await expect(commandReadsSecretShell("bash ./loader.sh", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("source ./loader.sh", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("bash ./plain.sh", workspace)).resolves.toBe(false);
  });

  it("follows interpreters, env prefixes, and VAR= prefixes", async () => {
    const workspace = await makeWorkspace({
      "loader.py": "print(open(\"secrets.sh\").read())\n",
      "loader.sh": "source ./secrets.sh\n",
    });

    await expect(commandReadsSecretShell("python3 ./loader.py", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("env FOO=1 bash ./loader.sh", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("FOO=1 bash ./loader.sh", workspace)).resolves.toBe(true);
  });

  it("does not follow a ./ path that is only passed as an argument", async () => {
    const workspace = await makeWorkspace({
      "package.json": "{\"scripts\":{\"x\":\"source ./secrets.sh\"}}\n",
    });

    await expect(commandReadsSecretShell("cat ./package.json", workspace)).resolves.toBe(false);
  });

  it("fails closed for xargs, eval, and a script run after cd", async () => {
    const workspace = await makeWorkspace({ "plain.sh": "echo hello\n" });

    await expect(commandReadsSecretShell("find . -name plain.sh | xargs bash", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("eval \"$CMD\"", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("cd scripts && bash ./plain.sh", workspace)).resolves.toBe(true);
  });

  it("fails closed for an oversized script", async () => {
    const workspace = await makeWorkspace({});
    await writeFile(path.join(workspace, "big.sh"), "# pad\n".repeat(250_000), "utf8");

    await expect(commandReadsSecretShell("bash ./big.sh", workspace)).resolves.toBe(true);
  });

  it("resolves a symlink to a secret shell file", async () => {
    const workspace = await makeWorkspace({ "secrets.sh": "export TOKEN=plain-secret\n" });
    await symlink(path.join(workspace, "secrets.sh"), path.join(workspace, "alias"));

    await expect(commandReadsSecretShell("cat ./alias", workspace)).resolves.toBe(true);
  });

  it("follows a chain of scripts and fails closed past the depth limit", async () => {
    const workspace = await makeWorkspace({
      "a.sh": "bash ./b.sh\n",
      "b.sh": "bash ./c.sh\n",
      "c.sh": "source ./secrets.sh\n",
    });

    await expect(commandReadsSecretShell("bash ./a.sh", workspace)).resolves.toBe(true);
  });

  it("does not follow a missing script target", async () => {
    const workspace = await makeWorkspace({});

    await expect(commandReadsSecretShell("bash ./missing.sh", workspace)).resolves.toBe(false);
  });

  it("follows a quoted script path that contains a space", async () => {
    const workspace = await makeWorkspace({
      "secrets.sh": "export TOKEN=plain-secret\n",
      "loader with space.sh": "source ./secrets.sh\n",
    });

    await expect(commandReadsSecretShell("bash 'loader with space.sh'", workspace)).resolves.toBe(true);
  });

  it("follows the script behind npm run, and not an unrelated npm script", async () => {
    const workspace = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { leak: "bash ./loader.sh", quiet: "echo hi" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });

    await expect(commandReadsSecretShell("npm run leak", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm run quiet", workspace)).resolves.toBe(false);
  });

  it("fails closed on npm options it cannot read, and ignores npm commands that run no script", async () => {
    const workspace = await makeWorkspace({});

    await expect(commandReadsSecretShell("npm --prefix sub run leak", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm run leak --prefix sub", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm ls left-pad", workspace)).resolves.toBe(false);
  });

  it("fails closed, without throwing, on deeply nested or exploding brace patterns", async () => {
    const workspace = await makeWorkspace({});
    const nested = "{".repeat(20_000) + "x" + "}".repeat(20_000);
    const exploding = "{a,b}".repeat(9);

    await expect(commandReadsSecretShell(`cat ./${nested}`, workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell(`cat ./${exploding}`, workspace)).resolves.toBe(true);
  });

  it("follows npm pre and post hooks", async () => {
    const workspace = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { pretest: "bash ./loader.sh", test: "jest" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });

    await expect(commandReadsSecretShell("npm test", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm install --save-dev left-pad", workspace)).resolves.toBe(true);
  });

  it("uses the nearest package.json above the working directory, as npm does", async () => {
    const workspace = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { leak: "bash ./loader.sh" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });
    await mkdir(path.join(workspace, "sub"));

    await expect(commandReadsSecretShell("npm run leak", path.join(workspace, "sub"))).resolves.toBe(true);
  });

  it("fails closed on npm config environment variables that can move the package", async () => {
    const workspace = await makeWorkspace({ "package.json": JSON.stringify({ scripts: { quiet: "echo hi" } }) });

    await expect(commandReadsSecretShell("NPM_CONFIG_PREFIX=sub npm run quiet", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("export npm_config_prefix=sub; npm run quiet", workspace)).resolves.toBe(true);
  });

  it("forwards arguments after -- to the script without redacting the run", async () => {
    const workspace = await makeWorkspace({ "package.json": JSON.stringify({ scripts: { quiet: "echo hi" } }) });

    await expect(commandReadsSecretShell("npm run quiet -- --watch", workspace)).resolves.toBe(false);
  });

  it("follows the npm t alias and a quoted script name", async () => {
    const workspace = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { pretest: "cat ./secrets.sh", "leak&": "bash ./loader.sh" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });

    await expect(commandReadsSecretShell("npm t", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm run 'leak&'", workspace)).resolves.toBe(true);
  });

  it("fails closed on npm subcommands it does not model, and on other package runners", async () => {
    const workspace = await makeWorkspace({ "leak.sh": "cat ./secrets.sh\n", "secrets.sh": "export TOKEN=plain-secret\n" });

    await expect(commandReadsSecretShell("npm exec -- bash ./leak.sh", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm rebuild left-pad", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npx jest", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("yarn test", workspace)).resolves.toBe(true);
  });

  it("uses the package.json npm would use when the working directory is a symlink", async () => {
    const home = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { leak: "bash ./loader.sh" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });
    await mkdir(path.join(home, "sub"));
    const elsewhere = await makeWorkspace({});
    await symlink(path.join(home, "sub"), path.join(elsewhere, "link"));

    await expect(commandReadsSecretShell("npm run leak", path.join(elsewhere, "link"))).resolves.toBe(true);
  });

  it("fails closed when a package.json exists but cannot be read", async () => {
    const workspace = await makeWorkspace({ "package.json": JSON.stringify({ scripts: { quiet: "echo hi" } }) });
    await chmod(path.join(workspace, "package.json"), 0o000);

    await expect(commandReadsSecretShell("npm run quiet", workspace)).resolves.toBe(true);
  });

  it("fails closed on inline code run by a shell or interpreter", async () => {
    const workspace = await makeWorkspace({ "loader.sh": "cat ./secrets.sh\n", "secrets.sh": "export TOKEN=plain-secret\n" });

    await expect(commandReadsSecretShell("bash -c 'bash ./loader.sh'", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("python3 -c \"print(open('secrets.sh').read())\"", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("node -e \"require('fs')\"", workspace)).resolves.toBe(true);
  });

  it("follows the restart script, and fails closed when npm start falls back to server.js", async () => {
    const workspace = await makeWorkspace({
      "package.json": JSON.stringify({ scripts: { restart: "bash ./loader.sh" } }),
      "loader.sh": "source ./secrets.sh\n",
      "secrets.sh": "export TOKEN=plain-secret\n",
    });
    const bare = await makeWorkspace({ "package.json": JSON.stringify({ scripts: {} }) });

    await expect(commandReadsSecretShell("npm restart", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("npm start", bare)).resolves.toBe(true);
  });

  it("fails closed when a variable appears in a path's directory part", async () => {
    const workspace = await makeWorkspace({ "secrets.sh": "export TOKEN=plain-secret\n" });
    await mkdir(path.join(workspace, "d"));
    await symlink(path.join(workspace, "secrets.sh"), path.join(workspace, "d", "alias"));

    await expect(commandReadsSecretShell('cat "$DIR/alias"', workspace)).resolves.toBe(true);
  });

  it("fails closed on npm global listings, and does not treat NPM_CONFIG as a variable assignment", async () => {
    const workspace = await makeWorkspace({ "package.json": JSON.stringify({ scripts: { quiet: "echo hi" } }) });

    await expect(commandReadsSecretShell("npm ls -g", workspace)).resolves.toBe(true);
    await expect(commandReadsSecretShell("echo NPM_CONFIG_PREFIX && npm run quiet", workspace)).resolves.toBe(false);
  });
});
