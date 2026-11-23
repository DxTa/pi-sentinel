import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { detectImplicitAuthAccess } from "./auth-path-detection.js";

const temporaryPaths: string[] = [];

const kubeconfig = (current: string) => `current-context: ${current}
clusters:
- name: rd-cluster
  cluster: {server: "https://127.0.0.1:6443"}
- name: gke-cluster
  cluster: {server: "https://gke.example.com"}
contexts:
- name: rd
  context: {cluster: rd-cluster, user: rd-user}
- name: rancher-desktop
  context: {cluster: rd-cluster, user: rd-user}
- name: gke-prod
  context: {cluster: gke-cluster, user: gke-user}
users:
- name: rd-user
  user: {token: placeholder}
- name: gke-user
  user: {exec: {command: gke-gcloud-auth-plugin}}
`;

/** A synthetic home whose kube config has the given current context and, optionally, a gcloud directory. */
async function syntheticHome(current: string, withGcloud: boolean) {
  const home = await mkdtemp(join(tmpdir(), "pi-kube-yolo-home-"));
  temporaryPaths.push(home);
  const configPath = join(home, ".kube", "config");
  await mkdir(join(home, ".kube"), { recursive: true });
  await writeFile(configPath, kubeconfig(current));
  const gcloudPath = join(home, ".config", "gcloud");
  if (withGcloud) await mkdir(gcloudPath, { recursive: true });
  vi.stubEnv("HOME", home);
  vi.stubEnv("KUBECONFIG", "");
  return { configPath, gcloudPath };
}

afterEach(async () => {
  vi.unstubAllEnvs();
  await Promise.all(temporaryPaths.splice(0).map((tempPath) => rm(tempPath, { recursive: true, force: true })));
});

describe("kube and dev-wrapper config access in yolo mode", () => {
  it("auto-approves kubeconfig for kubectl on a local current context", async () => {
    const { configPath } = await syntheticHome("rd", false);

    await expect(detectImplicitAuthAccess("kubectl get pods", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("keeps the compound-command form auto-approved on a local context", async () => {
    const { configPath } = await syntheticHome("rd", false);

    await expect(detectImplicitAuthAccess("cd /x && kubectl get pods", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("auto-approves tilt on a local current context", async () => {
    const { configPath } = await syntheticHome("rd", false);

    await expect(detectImplicitAuthAccess("tilt up", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("unmasks gcloud credentials with a remote read and auto-approves", async () => {
    const { configPath, gcloudPath } = await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("kubectl get pods", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      candidatePaths: [configPath, gcloudPath],
      autoApprove: true,
    });
  });

  it("unmasks gcloud credentials but does not auto-approve a remote write", async () => {
    const { gcloudPath } = await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("kubectl apply -f x.yaml", null, { yolo: true })).resolves.toMatchObject({
      candidatePaths: expect.arrayContaining([gcloudPath]),
      autoApprove: false,
    });
  });

  it.each(["tilt --port 10350 get uiresource -o name", "tilt logs -f api", "tilt wait --for=condition=Ready uiresource/api"])(
    "reads the local Tilt API without kubeconfig on a remote context: %s",
    async (command) => {
      await syntheticHome("gke-prod", true);

      await expect(detectImplicitAuthAccess(command, null, { yolo: true })).resolves.toBeNull();
    },
  );

  it("still asks for tilt get against a remote --host", async () => {
    await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("tilt --host tilt.example.com get uiresource", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      autoApprove: false,
    });
  });

  it.each(["tilt up", "k9s"])("asks before %s touches a remote cluster", async (command) => {
    await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess(command, null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      autoApprove: false,
    });
  });

  it.each(["tilt up", "bin/dev-env up", "kubectl get pods"])("leaves %s unchanged outside yolo mode", async (command) => {
    const { configPath } = await syntheticHome("gke-prod", true);
    const result = await detectImplicitAuthAccess(command, null, { yolo: false });

    if (command.startsWith("kubectl")) {
      expect(result).toEqual({
        kind: "kube-auth",
        candidatePaths: [configPath],
        needsSocketFallback: false,
        authCommands: [command],
        autoApprove: true,
      });
    } else {
      expect(result).toBeNull();
    }
  });
});

describe("kube auth fail-closed cases in yolo mode", () => {
  it.each(["KUBECONFIG=/tmp/prod.yaml k9s", "KUBECONFIG=/tmp/prod.yaml tilt up"])(
    "asks for %s even on a local current context, because the command sets a kubeconfig",
    async (command) => {
      await syntheticHome("rd", false);

      await expect(detectImplicitAuthAccess(command, null, { yolo: true })).resolves.toMatchObject({
        kind: "kube-auth",
        autoApprove: false,
      });
    },
  );

  it("does not unmask gcloud for --user with a token user", async () => {
    const { configPath } = await syntheticHome("rd", true);

    await expect(detectImplicitAuthAccess("kubectl --context gke-prod --user rd-user get pods", null, { yolo: true })).resolves.toMatchObject({
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("does not auto-approve a merged remote read and write", async () => {
    await syntheticHome("gke-prod", true);

    const result = await detectImplicitAuthAccess("kubectl get pods && kubectl apply -f x.yaml", null, { yolo: true });
    expect(result?.autoApprove).not.toBe(true);
  });

  it("keeps a remote write auto-approved outside yolo mode, as before", async () => {
    const { configPath } = await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("kubectl apply -f x.yaml", null, { yolo: false })).resolves.toMatchObject({
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("unmasks the kubeconfig named by the KUBECONFIG environment variable", async () => {
    const home = await mkdtemp(join(tmpdir(), "pi-kube-env-home-"));
    temporaryPaths.push(home);
    const customPath = join(home, "custom.yaml");
    const gcloudPath = join(home, ".config", "gcloud");
    await writeFile(customPath, kubeconfig("gke-prod"));
    await mkdir(gcloudPath, { recursive: true });
    vi.stubEnv("HOME", home);
    vi.stubEnv("KUBECONFIG", customPath);

    await expect(detectImplicitAuthAccess("kubectl get pods", null, { yolo: true })).resolves.toMatchObject({
      candidatePaths: [customPath, gcloudPath],
      autoApprove: true,
    });
  });
});

describe("dev-env pins the rancher-desktop context", () => {
  it("auto-approves kubeconfig for dev-env when the current context is remote", async () => {
    const { configPath } = await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("bin/dev-env doctor", null, { yolo: true })).resolves.toMatchObject({
      kind: "kube-auth",
      candidatePaths: [configPath],
      autoApprove: true,
    });
  });

  it("still asks for dev-env when the command sets its own kubeconfig", async () => {
    await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("KUBECONFIG=/tmp/prod.yaml bin/dev-env doctor", null, { yolo: true })).resolves.toMatchObject({
      autoApprove: false,
    });
  });

  it("still asks for tilt when the current context is remote", async () => {
    await syntheticHome("gke-prod", true);

    await expect(detectImplicitAuthAccess("tilt up", null, { yolo: true })).resolves.toMatchObject({
      autoApprove: false,
    });
  });
});
