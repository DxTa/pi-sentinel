import { describe, expect, it } from "vitest";
import { isReadOnlyBashChain, isReadOnlyBashCommand, isReadOnlyBashDiagnostic } from "./bash-command-safety";

describe("isReadOnlyBashCommand", () => {
  it.each(["ls -la src", "grep TODO src/index.ts", "find src -name '*.ts'", "docker ps", "sed 's/=/: /' .env"]) (
    "accepts read-only command %s", (command) => expect(isReadOnlyBashCommand(command)).toBe(true),
  );
  it.each(["find . -exec rm -rf {} \;", "sort -o out", "cat secret && touch x", "ls > out", "python script.py", "cat $HOME/.ssh/id_rsa", "grep TODO src/*.ts", "find -L src -name '*.ts'", "less +!touch x file", "more +!touch x file", "sort --compress-program=sh input", "sed -i s,a,b, .env", "rg --pre=sh x src", "rg --pre sh x src", "rg --hostname-bin=sh x src", "sed 's/=/: /w /tmp/output' .env", "sed 's/=/: /' -i .env"]) (
    "rejects unsafe or mutating command %s", (command) => expect(isReadOnlyBashCommand(command)).toBe(false),
  );

  it("rejects a find flag reconstructed by a quoted line continuation", () => {
    const command = 'find . "-ex\\\nec" touch output ";"';
    expect(isReadOnlyBashCommand(command)).toBe(false);
    expect(isReadOnlyBashChain(command, process.cwd())).toBe(false);
  });
});

describe("isReadOnlyBashDiagnostic", () => {
  it.each([
    "docker ps",
    "docker port api 8501",
    "docker inspect --format '{{.State.Status}}' api",
    "orb --help",
    "orbctl --help",
    "ipconfig getifaddr en0",
  ])("accepts safe diagnostic %s", (command) => expect(isReadOnlyBashDiagnostic(command)).toBe(true));
  it.each([
    "docker inspect api",
    "docker inspect --format '{{.Config.Env}}' api",
    "docker ps && rm -rf .",
    "curl https://example.com",
    "ipconfig set en0 DHCP",
  ])("rejects unsafe diagnostic %s", (command) => expect(isReadOnlyBashDiagnostic(command)).toBe(false));
});

describe("isReadOnlyBashChain", () => {
  const cwd = process.cwd();
  it.each([
    "cd src && ls handlers && head -40 index.ts",
    "cd src 2>/dev/null && ls && git log --oneline -5 && cat index.ts | head -60",
    "cd src; grep -n TODO index.ts | head; sed -n 1,12p index.ts",
    "git status && git diff --stat",
    "cat .env | sed 's/=/: /'",
    "wc -l src/index.ts 2>&1",
    "cd src && uniq -c index.ts",
    'cd src && grep -rn -E "gpt-6-sol|sonnet-5" . | grep -v "sonnet-5\\.5" | head -50; echo; grep -rln -E "gpt-6-sol|sonnet-5([^.]|$)" . | wc -l',
  ])("accepts read-only chain %s", (command) => expect(isReadOnlyBashChain(command, cwd)).toBe(true));
  it.each([
    "cd .. && cat secrets",
    "cd && cat x",
    "cd - && ls",
    "cd ~ && ls",
    "cd src && rm -rf x",
    "cd src && ls > out",
    "cd src && uniq index.ts out.txt",
    "cd src && find . -newer index.ts",
    "cd src && cat $(echo x)",
    "sed -i s,a,b, index.ts",
    "sed -n 1w out index.ts",
    "git push",
    "git diff --output=x",
    "cd src && python3 x.py",
    "ls & touch output",
    "find . \"-exec\" touch output \";\"",
  ])("rejects %s", (command) => expect(isReadOnlyBashChain(command, cwd)).toBe(false));
});
