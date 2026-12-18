import { describe, expect, it } from "vitest";

import { redactSecrets } from "./secret-redaction";

describe("redactSecrets", () => {
  it.each([
    ["GitHub Fine-grained/App Token", `github_pat_${"A1_b2".repeat(17)}`],
    ["GitHub Fine-grained/App Token", `ghu_${"a".repeat(40)}`],
    ["GitHub Fine-grained/App Token", `ghr_${"b".repeat(40)}`],
    ["OpenAI Project Key", `sk-proj-${"Ab1_-".repeat(10)}`],
    ["OpenAI Project Key", `sk-svcacct-${"a".repeat(45)}`],
    ["OpenAI Project Key", `sk-admin-${"a".repeat(45)}`],
    ["Slack App/Config Token", "xapp-1-A01B2C3D4-1234567890-abcdef0123"],
    ["Slack App/Config Token", `xoxe-1-${"A".repeat(150)}`],
    ["GitLab Token (other)", `glptt-${"a1".repeat(20)}`],
    ["GitLab Token (other)", `gldt-${"a".repeat(24)}`],
    ["GitLab Token (other)", `glcbt-1_${"a".repeat(24)}`],
    ["age Secret Key", `AGE-SECRET-KEY-1${"Q".repeat(58)}`],
    ["DigitalOcean Token", `dop_v1_${"a1".repeat(32)}`],
    ["DigitalOcean Token", `doo_v1_${"b2".repeat(32)}`],
    ["DigitalOcean Token", `dor_v1_${"c3".repeat(32)}`],
    ["SendGrid Key", `SG.${"aB1_-".repeat(14)}.`],
  ])("redacts %s whole and keeps surrounding quotes and spaces", (label, token) => {
    expect(redactSecrets(`x "${token}" y '${token}'`)).toBe(
      `x "[REDACTED: ${label}]" y '[REDACTED: ${label}]'`,
    );
  });

  it("redacts a Slack xoxe.xoxb config token under one label", () => {
    expect(redactSecrets(`xoxe.xoxb-1-${"A".repeat(150)}`)).toBe("[REDACTED: Slack App/Config Token]");
  });

  it("keeps existing labels for older GitHub tokens", () => {
    expect(redactSecrets(`ghs_${"a".repeat(36)}`)).toBe("[REDACTED: GitHub Token]");
  });

  it.each([
    "ls -la && git status",
    "the sk-project plan is ready",
    "github_pat_x",
    "xapp- and xoxe- are prefixes",
    "SG. is short",
  ])("leaves non-secret text unchanged: %s", (text) => {
    expect(redactSecrets(text)).toBe(text);
  });
});
