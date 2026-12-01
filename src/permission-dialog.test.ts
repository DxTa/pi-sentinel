import { describe, expect, it, vi } from "vitest";

import { requestPermissionDecisionFromUi } from "./permission-dialog";

describe("requestPermissionDecisionFromUi", () => {
  it("returns workspace approval when workspace option selected", async () => {
    const ui = {
      select: vi.fn(async () => "Yes, for this workspace"),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
        allowWorkspace: true,
      }),
    ).resolves.toEqual({ approved: true, state: "approved_for_workspace", humanDecided: true });
  });

  it("returns global approval when global option selected", async () => {
    const ui = {
      select: vi.fn(async () => "Yes, globally"),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
        allowWorkspace: true,
      }),
    ).resolves.toEqual({ approved: true, state: "approved_globally", humanDecided: true });
  });

  it("omits workspace option when disabled", async () => {
    const ui = {
      select: vi.fn(async (_title: string, options: string[]) => {
        expect(options).not.toContain("Yes, for this workspace");
        return "Yes, globally";
      }),
      input: vi.fn(),
    };

    await requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
      allowWorkspace: false,
    });
  });

  it("shows only one-time approval when remembered choices are disabled", async () => {
    const ui = {
      select: vi.fn(async (_title: string, options: string[]) => {
        expect(options).toEqual(["Yes", "No", "No, provide reason"]);
        return "Yes";
      }),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
        allowSession: false,
        allowWorkspace: false,
        allowGlobal: false,
      }),
    ).resolves.toEqual({ approved: true, state: "approved", humanDecided: true });
  });

  it("marks an explicit No as a human decision", async () => {
    const ui = { select: vi.fn(async () => "No"), input: vi.fn() };
    await expect(requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?"))
      .resolves.toEqual({ approved: false, state: "denied", humanDecided: true });
  });

  it("marks a denial with reason as a human decision", async () => {
    const ui = { select: vi.fn(async () => "No, provide reason"), input: vi.fn(async () => "too risky") };
    await expect(requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?"))
      .resolves.toEqual({ approved: false, state: "denied_with_reason", denialReason: "too risky", humanDecided: true });
  });

  it("does not mark a dismissed dialog as a human decision", async () => {
    const ui = { select: vi.fn(async () => undefined), input: vi.fn() };
    await expect(requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?"))
      .resolves.toEqual({ approved: false, state: "denied" });
  });
});

describe("requestPermissionDecisionFromUi tool-wide choice", () => {
  const TOOL_WIDE_LABEL = "Any read call";

  it("offers pattern-only vs tool-wide after a scope pick", async () => {
    const answers = ["Yes, for this session", TOOL_WIDE_LABEL];
    const ui = {
      select: vi.fn(async () => answers.shift()),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
        anyArgsLabel: TOOL_WIDE_LABEL,
      }),
    ).resolves.toEqual({ approved: true, state: "approved_for_session", anyArgs: true, humanDecided: true });
    expect(ui.select).toHaveBeenNthCalledWith(2, expect.any(String), ["Only this pattern", TOOL_WIDE_LABEL]);
  });

  it("keeps pattern-only scope approval when the pattern option is picked", async () => {
    const answers = ["Yes, for this workspace", "Only this pattern"];
    const ui = {
      select: vi.fn(async () => answers.shift()),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
        anyArgsLabel: TOOL_WIDE_LABEL,
      }),
    ).resolves.toEqual({ approved: true, state: "approved_for_workspace", humanDecided: true });
  });

  it("does not approve when the second step is dismissed", async () => {
    const answers: (string | undefined)[] = ["Yes, globally", undefined];
    const ui = {
      select: vi.fn(async () => answers.shift()),
      input: vi.fn(),
    };

    const decision = await requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {
      anyArgsLabel: TOOL_WIDE_LABEL,
    });

    expect(decision.approved).toBe(false);
    expect(decision.humanDecided).toBeUndefined();
  });

  it("skips the second step without a tool-wide label", async () => {
    const ui = {
      select: vi.fn(async () => "Yes, for this session"),
      input: vi.fn(),
    };

    await expect(
      requestPermissionDecisionFromUi(ui, "Permission Required", "Allow?", {}),
    ).resolves.toEqual({ approved: true, state: "approved_for_session", humanDecided: true });
    expect(ui.select).toHaveBeenCalledTimes(1);
  });
});
