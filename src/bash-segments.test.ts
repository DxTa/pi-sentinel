import { describe, expect, it } from "vitest";

import { bashInnerCommands, bashLiteralWords, bashWordsWithoutRedirections, scanQuotes, splitBashSegments } from "./bash-segments";

const PIPELINE = 'cd src && grep -rn -E "gpt-6-sol|sonnet-5" . | grep -v "sonnet-5\\.5" | head -50; echo; grep -rln -E "gpt-6-sol|sonnet-5([^.]|$)" . | wc -l';

describe("splitBashSegments", () => {
  it("splits only on unquoted control operators", () => {
    expect(splitBashSegments(PIPELINE)).toEqual(['cd src', 'grep -rn -E "gpt-6-sol|sonnet-5" .', 'grep -v "sonnet-5\\.5"', 'head -50', 'echo', 'grep -rln -E "gpt-6-sol|sonnet-5([^.]|$)" .', 'wc -l']);
  });

  it("keeps file-descriptor redirections distinct from background execution", () => {
    expect(splitBashSegments("docker ps 2>&1")).toEqual(["docker ps 2>&1"]);
    expect(splitBashSegments("docker ps &> /tmp/out")).toEqual(["docker ps &> /tmp/out"]);
    expect(splitBashSegments("docker ps 2>&1 && echo done")).toEqual(["docker ps 2>&1", "echo done"]);
    expect(splitBashSegments("0<&0 docker ps")).toEqual(["0<&0 docker ps"]);
    expect(splitBashSegments(">| out docker ps")).toEqual([">| out docker ps"]);
    expect(splitBashSegments("echo x |& cat")).toEqual(["echo x", "cat"]);
    expect(splitBashSegments("sleep 1 &")).toBeNull();
  });

  it("rejects substitutions outside single quotes and unbalanced quotes", () => {
    expect(splitBashSegments('echo "$(id)"')).toBeNull();
    expect(splitBashSegments('echo `id`')).toBeNull();
    expect(splitBashSegments('cat <(ls)')).toBeNull();
    expect(splitBashSegments('echo \'x')).toBeNull();
    expect(splitBashSegments('echo \'$(id) | x\'')).toEqual(['echo \'$(id) | x\'']);
  });
});

describe("bashWordsWithoutRedirections", () => {
  it.each([
    [">& /tmp/out docker ps", ["docker", "ps"]],
    [">/dev/null< /dev/null docker ps", ["docker", "ps"]],
    ["0<&0 docker ps", ["docker", "ps"]],
    ["docker>/tmp/out ps", ["docker", "ps"]],
    ["{fd}>out docker ps", ["docker", "ps"]],
    ["2>&1 ssh blocked-host", ["ssh", "blocked-host"]],
    ["ssh blocked-host 2>&1", ["ssh", "blocked-host"]],
    ["docker ps &> /tmp/out", ["docker", "ps"]],
    ['echo ">& /tmp/out"', ["echo", '">& /tmp/out"']],
  ])("removes redirections from %s", (command, words) => {
    expect(bashWordsWithoutRedirections(command)).toEqual(words);
  });
});

describe("bashLiteralWords", () => {
  it.each([
    ["ssh 'blocked-host'", ["ssh", "blocked-host"]],
    ["ssh 'block'ed-host", ["ssh", "blocked-host"]],
    ['ssh "blocked-host"', ["ssh", "blocked-host"]],
    ['ssh -- "blocked host"', ["ssh", "--", "blocked host"]],
  ])("normalizes literal shell quoting in %s", (command, words) => {
    expect(bashLiteralWords(command)).toEqual(words);
  });

  it("rejects words that require shell expansion", () => {
    expect(bashLiteralWords('ssh "$HOST"')).toBeNull();
  });
});

describe("scanQuotes", () => {
  it("masks quoted text without changing length and flags double-quoted expansions", () => {
    const scan = scanQuotes('grep "a|b" \'c;d\' x');
    expect(scan?.masked).toHaveLength(18);
    expect(scan?.masked.includes("|") || scan?.masked.includes(";")).toBe(false);
    expect(scan?.expands).toBe(false);
    expect(scanQuotes('cat "$CONF/x"')?.expands).toBe(true);
    expect(scanQuotes('grep "a([^.]|$)" f')?.expands).toBe(false);
  });
});

const plain = (commands: string[]) => expect.objectContaining({ commands, opaque: false, elevated: false });

describe("bashInnerCommands: shell syntax and transparent wrappers", () => {
  it.each([
    ["for f in a b; do rm $f; done", ["rm $f"]],
    ["if test -f x; then rm x; else echo no; fi", ["test -f x", "rm x", "echo no"]],
    ["while read l; do echo $l; done", ["read l", "echo $l"]],
    ["for d in a; do { cd ..; }; done", ["cd .."]],
    ["(cd .. && rm x)", ["cd ..", "rm x"]],
    ["! grep x f", ["grep x f"]],
    ["FOO=1 BAR=2 npm test", ["npm test"]],
    ["env FOO=1 rm x", ["rm x"]],
    ["timeout 5 rm x", ["rm x"]],
    ["nice -n 5 rm x", ["rm x"]],
    ["time nohup exec rm x", ["rm x"]],
    ["command rm x", ["rm x"]],
    ["/usr/bin/env FOO=1 rm x", ["rm x"]],
    ["command -v git", ["command -v git"]],
    ["ls -la src", ["ls -la src"]],
  ])("unwraps %s", (command, commands) => {
    expect(bashInnerCommands(command)).toEqual(plain(commands));
  });

  it("returns null where the command cannot be split", () => {
    expect(bashInnerCommands('echo "$(id)"')).toBeNull();
    expect(bashInnerCommands("echo 'x")).toBeNull();
    expect(bashInnerCommands("sleep 1 &")).toBeNull();
  });
});

describe("bashInnerCommands: readable wrappers", () => {
  it.each([
    ["ls | xargs rm -rf", ["ls", "rm -rf"]],
    ["xargs -n 1 -P4 rm", ["rm"]],
    ["xargs -0 -I {} rm {}", ["rm {}"]],
    ["xargs sh -c 'rm \"$1\"' _", ['rm "$1"']],
    ["find . -name x -exec rm {} +", ["find . -name x -exec rm {} +", "rm {}"]],
    ["find . -exec rm {} ';' -exec chmod 600 {} ';'", ["find . -exec rm {} ';' -exec chmod 600 {} ';'", "rm {}", "chmod 600 {}"]],
    ["bash -c 'cd src && rm -rf build'", ["cd src", "rm -rf build"]],
    ["bash <<< 'docker ps'", ["docker ps"]],
    ["bash <<< 'ssh blocked-host'", ["ssh blocked-host"]],
    ['sh -c "echo hi"', ["echo hi"]],
    ["bash -lc 'ls'", ["ls"]],
    ["bash -c \"sh -c 'rm x'\"", ["rm x"]],
    ["bash -o pipefail -c 'rm x'", ["rm x"]],
    ["bash script.sh", ["bash script.sh"]],
    ["bash -x script.sh -c", ["bash -x script.sh -c"]],
  ])("extracts %s", (command, commands) => {
    expect(bashInnerCommands(command)).toEqual(plain(commands));
  });

  it("marks sudo commands as elevated and returns the command it runs", () => {
    expect(bashInnerCommands("sudo rm -rf /tmp/x")).toMatchObject({ commands: ["rm -rf /tmp/x"], opaque: false, elevated: true });
    expect(bashInnerCommands("sudo -u root env FOO=1 rm x")).toMatchObject({ commands: ["rm x"], opaque: false, elevated: true });
  });
});

describe("bashInnerCommands: code that cannot be read", () => {
  it.each([
    ['eval "$cmd"'],
    ["eval rm x"],
    ["source env.sh"],
    [". env.sh"],
    ["trap 'rm x' EXIT"],
    ["python3 -c 'import os'"],
    ['node -e "1"'],
    ["perl -pi -e 's/a/b/' f"],
    ["bash"],
    ["bash -s arg"],
    ["bash < script.sh"],
    ['bash <<< "$SCRIPT"'],
    ["bash <<EOF\nrm x\nEOF"],
    ['bash -c "$x"'],
    ["bash -c"],
    ["$cmd arg"],
    ["${CMD} x"],
    ["case $x in a) rm x;; esac"],
    ["f() { rm x; }"],
    ["find . -exec rm {}"],
    ["bash -c 'eval $x'"],
    ["bash -c \"bash -c 'sh -c ls'\""],
    ["xargs --arg-file=x rm"],
    ["env -S 'rm x'"],
    ["timeout --signal=KILL 5 rm x"],
    ["PATH=/tmp/evil ls"],
    ["LD_PRELOAD=x.so ls"],
    ["exec > out.log"],
    ["'eval' x"],
    ['"sudo" rm x'],
    ['e"v"al x'],
    ["'bash' -c 'rm x'"],
    ["'rm' x"],
    ["builtin eval x"],
    ["bash '-c' 'rm x'"],
    ["bash -c '\"eval\" rm x'"],
    ["bash -c '\"sudo\" rm x'"],
  ])("marks %s opaque and keeps it visible to deny rules", (command) => {
    const inner = bashInnerCommands(command);
    expect(inner?.opaque).toBe(true);
    expect(inner?.commands.length).toBeGreaterThan(0);
  });

  it("keeps the other commands of an opaque chain", () => {
    expect(bashInnerCommands('ls && eval "$x"')).toMatchObject({ commands: ["ls", 'eval "$x"'], opaque: true, elevated: false });
    expect(bashInnerCommands("cat a | sh")).toMatchObject({ commands: ["cat a", "sh"], opaque: true, elevated: false });
  });

  it("returns null for escaped terminators that the splitter rejects", () => {
    expect(bashInnerCommands("find . -exec rm {} \\;")).toBeNull();
  });

  it("combines elevated and readable inner code", () => {
    expect(bashInnerCommands("sudo bash -c 'rm x'")).toMatchObject({ commands: ["rm x"], opaque: false, elevated: true });
  });
});

describe("bashInnerCommands: plain substitutions as readable units (auto review)", () => {
  const readable = { readSubstitutions: true };

  it("reads a substitution body as its own unit in argument position", () => {
    const result = bashInnerCommands("cat $(echo x)", readable);

    expect(result).toMatchObject({ opaque: false, elevated: false });
    expect(result?.commands).toEqual(expect.arrayContaining(["echo x"]));
    expect(result?.commands).toHaveLength(2);
  });

  it("reads the assignment-and-pipeline pattern one unit per command", () => {
    const result = bashInnerCommands(
      'cd /work/project; f=$(find . -name "*.jsonl" -size +200k | head -1); jq -r .type "$f" | sort | uniq -c',
      readable,
    );

    expect(result).toMatchObject({ opaque: false });
    expect(result?.commands).toEqual(expect.arrayContaining([
      "cd /work/project",
      'find . -name "*.jsonl" -size +200k',
      "head -1",
      'jq -r .type "$f"',
      "sort",
      "uniq -c",
    ]));
    expect(result?.commands).toHaveLength(6);
  });

  it("returns a destructive body as a unit so rules and the model see it", () => {
    expect(bashInnerCommands('echo "$(rm -rf build)"', readable)?.commands).toEqual(expect.arrayContaining(["rm -rf build"]));
  });

  it("reads nested substitutions up to depth two only", () => {
    expect(bashInnerCommands("echo $(echo $(echo x))", readable)?.commands).toEqual(expect.arrayContaining(["echo x"]));
    expect(bashInnerCommands("echo $(echo $(echo $(echo x)))", readable)).toBeNull();
  });

  it.each([
    ["comment inside a substitution hides a later command", 'echo "$(printf safe # )\nprintf BODY_EXECUTED)"'],
    ["backtick substitution", "echo `id`"],
    ["process substitution", "cat <(ls)"],
    ["substitution in command position", "$(echo rm) -rf x"],
    ["uppercase assignment before a command", "PATH=$(getpath) ls"],
    ["substitution as a redirect target", "echo hi > $(echo out)"],
    ["body with an unbalanced quote", "cat $(echo 'x)"],
  ])("stays unreadable for %s", (_label, command) => {
    expect(bashInnerCommands(command, readable)).toBeNull();
  });

  it("keeps returning null for callers that do not opt in", () => {
    expect(bashInnerCommands("cat $(echo x)")).toBeNull();
  });
});

describe("bashInnerCommands: scope", () => {
  it.each([
    ["(cd src && ls)", true],
    ["bash -c 'cd src'", true],
    ["ls | xargs sh -c 'cd x'", true],
    ["find . -exec cd x {} +", true],
    ["cd src && ls", false],
    ["for d in a; do cd src; done", false],
  ])("marks %s scoped=%s", (command, scoped) => {
    expect(bashInnerCommands(command)?.scoped).toBe(scoped);
  });
});
