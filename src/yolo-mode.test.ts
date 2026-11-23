import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as yoloModeModule from "./yolo-mode";
import {
  canResolveAskPermissionRequest,
  gateNonExplicitAllowForAuto,
  matchesGitPushCommand,
  matchesYoloAskBashPattern,
  shouldAutoApproveForwardedPermissionRequest,
  shouldAutoApprovePermissionState,
} from "./yolo-mode";

// An unresolvable kubeconfig counts as remote, so these tests do not read the developer's ~/.kube/config.
beforeEach(() => {
  process.env.KUBECONFIG = join(tmpdir(), "yolo-test-no-kubeconfig.yaml");
});

const yoloConfig = {
  debugLog: false,
  permissionReviewLog: true,
  mode: "yolo",
  yoloAskBashPatterns: [],
};

function getBundledDenyRelaxer(): (options: any) => boolean {
  const relaxer = (yoloModeModule as Record<string, unknown>)
    .shouldRelaxBundledToolDenyInYolo;
  expect(typeof relaxer).toBe("function");
  return relaxer as (options: any) => boolean;
}

function bundledDeny(toolName: "write" | "edit") {
  return {
    toolName,
    state: "deny",
    source: "tool",
    origin: "bundled",
  } as const;
}


describe("matchesGitPushCommand", () => {
  it.each([
    "git push origin main",
    "git -C repo push origin main",
    "/usr/bin/git push origin main",
    "git status && git push origin main",
    "bash -c 'git push origin main'",
    'git "push" origin main',
    "git pu'sh' origin main",
    '"git" "-C" repo "push" origin main',
    "git -C '$repo' push origin main",
  ])("recognizes %s", (command) => {
    expect(matchesGitPushCommand(command)).toBe(true);
  });

  it.each([
    "git pull",
    "git status",
    "echo git push origin main",
    "$bin/git push origin main",
    "git -${opt} push origin main",
  ])(
    "does not recognize %s",
    (command) => {
      expect(matchesGitPushCommand(command)).toBe(false);
    },
  );
});

describe("matchesYoloAskBashPattern", () => {
  it.each([
    "rm -rf /Volumes/NvmeExt1/openimages/OpenImages/.shards",
    "rm *",
    "rm",
    "rm file.txt",
    "rm -fr path",
  ])("requires prompt for %s in YOLO mode", (command: string) => {
    const context = { toolName: "bash", command };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(true);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(false);
  });

  it.each([
    "ssh prod.example.com",
    "kubectl apply -f deploy.yaml",
    "kubectl set image deploy/a a=b",
    "kubectl delete pod a",
    "kubectl -n prod delete pod a",
    "kubectl --context prod scale deploy/a --replicas=2",
    "kubectl rollout restart deploy/a",
    "kubectl uncordon node-a",
    "kubectl autoscale deploy a --max=3",
    "kubectl run x --image=y",
    "kubectl expose deploy a --port=80",
    "kubectl --as admin delete pod a",
    "/bin/rm ./notes.txt",
    "sudo git push origin main",
    "git -c user.name=x push origin main",
    "GIT_SSH_COMMAND=x git push origin main",
    "/usr/bin/ssh host",
    "rm\t./notes.txt",
    "npm publish",
    "npm --registry https://registry.example.com publish --access public",
    "pnpm publish",
    "yarn npm publish",
    "cd pkg && npm publish",
  ])("requires prompt for %s in YOLO mode", (command: string) => {
    const context = { toolName: "bash", command };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(true);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(false);
  });

  it.each([
    "cd src && rm -rf build",
    "git status; ssh prod.example.com",
    "for f in a b; do rm $f; done",
    "if true; then kubectl delete pod a; fi",
    "bash -c 'rm x'",
    "ls | xargs rm",
    "find . -name x -exec rm {} +",
    "sudo rm x",
  ])("requires prompt when %j hides a built-in ask pattern", (command: string) => {
    const context = { toolName: "bash", command };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(true);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(false);
  });

  it("applies user ask patterns to inner commands too", () => {
    const config = { ...yoloConfig, yoloAskBashPatterns: ["make deploy *"] };

    expect(matchesYoloAskBashPattern({ toolName: "bash", command: "cd app && make deploy prod" }, config)).toBe(true);
    expect(matchesYoloAskBashPattern({ toolName: "bash", command: "cd app && make test" }, config)).toBe(false);
  });

  it("keeps ordinary compound commands auto-approvable", () => {
    for (const command of ["cd src && npm test", "for f in a b; do echo $f; done", "ls | grep x"]) {
      expect(matchesYoloAskBashPattern({ toolName: "bash", command }, yoloConfig), command).toBe(false);
    }
  });

  it.each([
    "docker exec -it app sh",
    "aws s3 ls s3://example-bucket",
    "gh pr list",
    "scp a host:b",
    "rsync -a a b",
    "terraform plan",
    "git pull",
    "git clone https://example.test/r.git",
    "git fetch",
    "kubectl get pods",
    "kubectl -n prod describe pod a",
    "kubectl logs deploy/a",
    "kubectl get configmap apply",
    "kubectl rollout status deploy/a",
    "kubectl rollout history deploy/a",
    "git log --grep push",
    "npm test",
    "npm run build",
    "npm view lodash version",
    "yarn install",
  ])("lets %s through in YOLO mode", (command: string) => {
    const context = { toolName: "bash", command };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(false);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(true);
  });

  it("keeps non-rm bash commands auto-approvable", () => {
    const context = { toolName: "bash", command: "npm test" };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(false);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(true);
  });

  it("keeps classic yolo bypass enabled in auto mode", () => {
    expect(shouldAutoApprovePermissionState("ask", {
      ...yoloConfig,
      mode: "auto",
    }, { toolName: "read" })).toBe(true);
  });

  it("does not auto-approve forwarded requests in auto mode", () => {
    expect(shouldAutoApproveForwardedPermissionRequest(
      { ...yoloConfig, mode: "auto" },
      { toolName: "read" },
    )).toBe(false);
  });

  it("keeps classic yolo auto-approval for forwarded requests", () => {
    expect(shouldAutoApproveForwardedPermissionRequest(
      yoloConfig,
      { toolName: "read" },
    )).toBe(true);
  });

  it("does not apply bash-only protection to non-bash requests", () => {
    const context = { toolName: "read", command: "rm *" };

    expect(matchesYoloAskBashPattern(context, yoloConfig)).toBe(false);
    expect(shouldAutoApprovePermissionState("ask", yoloConfig, context)).toBe(true);
  });
});

describe("shouldAutoApprovePermissionState", () => {
  it("does not auto-approve when forcePromptInYolo is set", () => {
    expect(
      shouldAutoApprovePermissionState("ask", yoloConfig, {
        toolName: "write",
        forcePromptInYolo: true,
      } as any),
    ).toBe(false);
  });
});

describe("shouldRelaxBundledToolDenyInYolo", () => {
  it.each(["write", "edit"] as const)(
    "relaxes bundled local %s denies in yolo",
    (toolName) => {
      const relaxer = getBundledDenyRelaxer();

      expect(
        relaxer({
          config: yoloConfig,
          toolName,
          path: `${process.cwd()}/file.txt`,
          cwd: process.cwd(),
          toolPermission: bundledDeny(toolName),
        }),
      ).toBe(true);
    },
  );

  it.each(["write", "edit"] as const)(
    "relaxes bundled external %s denies after external path approval",
    (toolName) => {
      const relaxer = getBundledDenyRelaxer();

      expect(
        relaxer({
          config: yoloConfig,
          toolName,
          path: "/tmp/shared/file.txt",
          cwd: "/tmp/project",
          toolPermission: bundledDeny(toolName),
          hasExternalDirectoryApproval: true,
        }),
      ).toBe(true);
    },
  );

  it.each(["write", "edit"] as const)("relaxes a bundled external %s deny in yolo without a prior approval", (toolName) => {
    const relaxer = getBundledDenyRelaxer();

    expect(
      relaxer({
        config: yoloConfig,
        toolName,
        path: "/tmp/shared/file.txt",
        cwd: "/tmp/project",
        toolPermission: bundledDeny(toolName),
        hasExternalDirectoryApproval: false,
      }),
    ).toBe(true);
  });

  it("keeps the first external write denied in auto until external_directory is allowed", () => {
    const relaxer = getBundledDenyRelaxer();

    expect(
      relaxer({
        config: { ...yoloConfig, mode: "auto" },
        toolName: "write",
        path: "/tmp/shared/file.txt",
        cwd: "/tmp/project",
        toolPermission: bundledDeny("write"),
        hasExternalDirectoryApproval: false,
      }),
    ).toBe(false);
  });

  it("keeps non-bundled denies intact", () => {
    const relaxer = getBundledDenyRelaxer();

    expect(
      relaxer({
        config: yoloConfig,
        toolName: "write",
        path: "/tmp/project/.env",
        cwd: "/tmp/project",
        toolPermission: {
          ...bundledDeny("write"),
          origin: "security-profile",
        },
      }),
    ).toBe(false);
  });
});

describe("yoloAskReason", () => {
  const config = { yoloAskBashPatterns: ["npm run deploy*"] } as never;

  it.each([
    ["rm -f /tmp/api_health.json", /^rm: .*workspace/],
    ["ssh host ls", /^ssh: /],
    ["git -c core.sshCommand=x push origin feature", /^git push: /],
    ["npm publish", /^npm publish: /],
    ["kubectl apply -f x.yaml", /^kubectl apply: /],
    ["npm run deploy-prod", /yoloAskBashPatterns "npm run deploy\*"/],
  ])("explains the trigger for %s", (command, reason) => {
    expect(yoloModeModule.yoloAskReason(command, config)).toMatch(reason);
  });

  it("returns null when no rule matches", () => {
    expect(yoloModeModule.yoloAskReason("curl -s http://mldb.x.localhost/", config)).toBeNull();
  });
});

describe("secret printing", () => {
  const asks = (command: string) => matchesYoloAskBashPattern({ toolName: "bash", command } as never, yoloConfig as never);

  it.each([
    "security find-generic-password -s 'gh:nestai.ghe.com' -w",
    "security find-generic-password -g -s 'gh:nestai.ghe.com'",
    "security dump-keychain",
    "gh auth token --hostname nestai.ghe.com",
    "gh auth status -t",
    "gh auth status --show-token",
  ])("blocks %s because it prints a stored secret", (command) => {
    expect(asks(command)).toBe(true);
    expect(yoloModeModule.yoloAskReason(command, yoloConfig as never)).toMatch(/never prints a stored secret/);
  });

  it.each([
    "security find-generic-password -s 'gh:nestai.ghe.com'",
    "gh auth status",
    "gh pr view 111 --comments -R nestai-internal/ai.platform.ingestion-os",
  ])("does not block %s", (command) => {
    expect(asks(command)).toBe(false);
  });
});

describe("local kube only", () => {
  const local = (command: string) => yoloModeModule.isLocalKubeOnly(command);
  const kubeFile = join(mkdtempSync(join(tmpdir(), "yolo-local-kube-")), "config");
  writeFileSync(kubeFile, `current-context: gke-prod
clusters:
- name: rd-cluster
  cluster: {server: "https://127.0.0.1:6443"}
- name: gke-cluster
  cluster: {server: "https://gke.example.com"}
contexts:
- name: rancher-desktop
  context: {cluster: rd-cluster, user: u}
- name: gke-prod
  context: {cluster: gke-cluster, user: u}
`);

  beforeEach(() => {
    process.env.KUBECONFIG = kubeFile;
  });

  it.each([
    "kubectl --context rancher-desktop get pods",
    "kubectl --context rancher-desktop apply -f x.yaml",
    "kubectl --context rancher-desktop exec -it p -- sh",
    "cd /repo && kubectl --context rancher-desktop cp /home/u/data pod:/data",
    "kubectl --context rancher-desktop get pods 2>&1 | head -5",
    "echo '== kube'; kubectl --context rancher-desktop get pods",
    "tilt --port 10350 get uiresource -o name",
    "tilt logs -f api",
  ])("is local-only: %s", (command) => {
    expect(local(command)).toBe(true);
  });

  it.each([
    "kubectl get pods",
    "kubectl --context rancher-desktop apply -f x.yaml && rm -rf /tmp/y",
    "kubectl --context rancher-desktop get pods > ~/.ssh/config",
    "KUBECONFIG=/tmp/x.yaml kubectl --context rancher-desktop get pods",
    "kubectl --context rancher-desktop -s https://gke.example.com get pods",
    "kubectl --context \"$CTX\" get pods",
    "echo hi",
    "bash -c 'kubectl --context rancher-desktop get pods'",
    "tilt up",
    "tilt --port 10350 get uiresource -o name && tilt up",
  ])("is not local-only: %s", (command) => {
    expect(local(command)).toBe(false);
  });
});

describe("canResolveAskPermissionRequest", () => {
  it("returns false for matching bash yolo exceptions when no prompt path exists", () => {
    expect(
      canResolveAskPermissionRequest({
        config: {
          debugLog: false,
          permissionReviewLog: true,
          mode: "yolo",
          yoloAskBashPatterns: ["git push *"],
        },
        hasUI: false,
        isSubagent: false,
        toolName: "bash",
        command: "git push origin main",
      } as any),
    ).toBe(false);
  });

  it("returns false when yolo is forced to prompt and no prompt path exists", () => {
    expect(
      canResolveAskPermissionRequest({
        config: yoloConfig,
        hasUI: false,
        isSubagent: false,
        toolName: "write",
        forcePromptInYolo: true,
      } as any),
    ).toBe(false);
  });

  it("still returns true for nonmatching yolo bash commands", () => {
    expect(
      canResolveAskPermissionRequest({
        config: {
          debugLog: false,
          permissionReviewLog: true,
          mode: "yolo",
          yoloAskBashPatterns: ["git push *"],
        },
        hasUI: false,
        isSubagent: false,
        toolName: "bash",
        command: "npm test",
      } as any),
    ).toBe(true);
  });
});

describe("gateNonExplicitAllowForAuto", () => {
  const check = (state: "allow" | "ask" | "deny", origin: string) => ({ state, origin }) as never as { state: "allow" | "ask" | "deny"; origin: any };

  it("turns builtin, bundled and agent allows into asks in auto only", () => {
    for (const origin of ["builtin", "bundled", "baseline", "agent", "security-profile"]) {
      expect(gateNonExplicitAllowForAuto("auto", check("allow", origin)).state, origin).toBe("ask");
      expect(gateNonExplicitAllowForAuto("yolo", check("allow", origin)).state, origin).toBe("allow");
      expect(gateNonExplicitAllowForAuto("manual", check("allow", origin)).state, origin).toBe("allow");
    }
  });

  it("keeps global, project and session allows and every ask or deny", () => {
    for (const origin of ["global", "project", "session"]) {
      expect(gateNonExplicitAllowForAuto("auto", check("allow", origin)).state, origin).toBe("allow");
    }
    expect(gateNonExplicitAllowForAuto("auto", check("ask", "builtin")).state).toBe("ask");
    expect(gateNonExplicitAllowForAuto("auto", check("deny", "builtin")).state).toBe("deny");
  });
});

describe("kube writes follow the target cluster", () => {
  const kubeDir = mkdtempSync(join(tmpdir(), "yolo-kube-"));
  const mixed = join(kubeDir, "mixed.yaml");
  writeFileSync(mixed, `current-context: gke-prod
clusters:
- name: rd-cluster
  cluster: {server: "https://127.0.0.1:6443"}
- name: gke-cluster
  cluster: {server: "https://gke.example.com"}
contexts:
- name: rd
  context: {cluster: rd-cluster, user: u}
- name: gke-prod
  context: {cluster: gke-cluster, user: u}
`);
  const missing = join(kubeDir, "missing.yaml");
  const savedKubeconfig = process.env.KUBECONFIG;

  beforeEach(() => {
    process.env.KUBECONFIG = mixed;
  });

  afterEach(() => {
    if (savedKubeconfig === undefined) delete process.env.KUBECONFIG;
    else process.env.KUBECONFIG = savedKubeconfig;
  });

  const asks = (command: string) => matchesYoloAskBashPattern({ toolName: "bash", command }, yoloConfig as never);

  it.each([
    "kubectl --context rd apply -f x.yaml",
    "kubectl --context=rd delete pod a",
  ])("does not ask for %s on a local cluster", (command) => {
    expect(asks(command)).toBe(false);
  });

  it.each([
    "kubectl apply -f x.yaml",
    "kubectl --context gke-prod delete pod a",
  ])("asks for %s on a remote cluster", (command) => {
    expect(asks(command)).toBe(true);
  });

  it("asks when the target cannot be resolved", () => {
    process.env.KUBECONFIG = missing;
    expect(asks("kubectl --context rd apply -f x.yaml")).toBe(true);
  });

  it("asks when the command sets a kubeconfig, even one that resolves local", () => {
    expect(asks(`KUBECONFIG=${mixed} kubectl --context rd apply -f x.yaml`)).toBe(true);
  });

  it("still lets kubectl reads through on a remote cluster", () => {
    expect(asks("kubectl --context gke-prod get pods")).toBe(false);
  });

  it.each([
    "kubectl --context rd -s https://gke.example.com apply -f x.yaml",
    "kubectl --server=https://gke.example.com --context rd apply -f x.yaml",
    "kubectl --cluster gke-cluster --context rd delete pod a",
  ])("asks for %s because a server override is not the kubeconfig target", (command) => {
    expect(asks(command)).toBe(true);
  });

  it.each([
    ["helm install r chart", true],
    ["helm upgrade r chart", true],
    ["helm uninstall r", true],
    ["helm list", false],
    ["helm --kube-context rd install r chart", false],
  ])("helm write gate for %s on the current remote cluster", (command, expected) => {
    expect(asks(command)).toBe(expected);
  });

  it.each([
    ["argo --context rd submit wf.yaml", false],
    ["argo submit wf.yaml", true],
    ["argo delete wf1", true],
    ["argo list", false],
    ["argo --argo-server argo.example.com submit wf.yaml", true],
  ])("argo write gate for %s", (command, expected) => {
    expect(asks(command)).toBe(expected);
  });

  it("explains a remote helm write", () => {
    expect(yoloModeModule.yoloAskReason("helm upgrade r chart", yoloConfig as never)).toMatch(/^helm upgrade: /);
  });

  it("explains a remote argo write", () => {
    expect(yoloModeModule.yoloAskReason("argo submit wf.yaml", yoloConfig as never)).toMatch(/^argo submit: /);
  });

  it("explains how to target the local cluster for a remote kubectl write", () => {
    expect(yoloModeModule.yoloAskReason("kubectl cp a.txt ns/pod:/tmp/a.txt", yoloConfig as never)).toMatch(/^kubectl cp: .*--context rancher-desktop/);
  });

  it.each([
    "helm --burst-limit 100 install r chart",
    "argo --cluster prod submit wf.yaml",
    "argo cluster-template create wf.yaml",
    "argo cron -n prod create wf.yaml",
  ])("asks for %s when unrecognized flags hide the verb", (command) => {
    expect(asks(command)).toBe(true);
  });

  it.each(["helm list -n prod", "argo cron -n prod list", "argo template get t1"])("does not ask for the read %s", (command) => {
    expect(asks(command)).toBe(false);
  });

  it("keeps the kubectl write ask outside yolo mode, even on a local cluster", () => {
    const auto = { ...yoloConfig, mode: "auto" } as never;
    expect(matchesYoloAskBashPattern({ toolName: "bash", command: "kubectl --context rd apply -f x.yaml" }, auto)).toBe(true);
  });

  it("adds no helm or argo ask outside yolo mode", () => {
    const auto = { ...yoloConfig, mode: "auto" } as never;
    expect(matchesYoloAskBashPattern({ toolName: "bash", command: "helm upgrade r chart" }, auto)).toBe(false);
  });
});
