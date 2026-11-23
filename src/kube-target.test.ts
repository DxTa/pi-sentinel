import { describe, expect, it } from "vitest";

import { kubeCommandTarget, kubeconfigPaths } from "./kube-target";

const kubeconfig = `
current-context: gke-prod
clusters:
- name: rancher-desktop
  cluster: {server: "https://127.0.0.1:6443"}
- name: gke-prod-cluster
  cluster: {server: "https://gke.example.com"}
- name: dev-kind
  cluster: {server: "https://api.k8s.localhost:8443"}
- name: ipv6-local
  cluster: {server: "https://[::1]:6443"}
- name: docker-host
  cluster: {server: "https://host.docker.internal:6443"}
- name: lookalike
  cluster: {server: "https://localhost.evil.com:6443"}
contexts:
- name: rancher-desktop
  context: {cluster: rancher-desktop, user: rd-user}
- name: gke-prod
  context: {cluster: gke-prod-cluster, user: gke-user}
- name: kind
  context: {cluster: dev-kind, user: rd-user}
- name: ipv6
  context: {cluster: ipv6-local, user: rd-user}
- name: docker
  context: {cluster: docker-host, user: rd-user}
- name: lookalike
  context: {cluster: lookalike, user: rd-user}
users:
- name: rd-user
  user: {token: placeholder}
- name: gke-user
  user: {exec: {command: gke-gcloud-auth-plugin}}
`;

const localCurrent = kubeconfig.replace("current-context: gke-prod", "current-context: rancher-desktop");
const files: Record<string, string> = {
  "/home/u/.kube/config": kubeconfig,
  "/tmp/local.yaml": localCurrent,
};
const readFile = (path: string) => files[path] ?? null;
const env = { HOME: "/home/u" } as NodeJS.ProcessEnv;
const isLocal = (words: string[], target: NodeJS.ProcessEnv = env) =>
  kubeCommandTarget(words, words.join(" "), target, readFile).local;

describe("kubeCommandTarget", () => {
  it("resolves the current-context when no context flag is given", () => {
    expect(isLocal(["kubectl", "get", "pods"])).toBe(false);
  });

  it("uses --context over current-context", () => {
    expect(isLocal(["kubectl", "--context", "rancher-desktop", "apply", "-f", "x"])).toBe(true);
    expect(isLocal(["kubectl", "--context=rancher-desktop", "apply"])).toBe(true);
  });

  it("accepts --kube-context as the helm spelling", () => {
    expect(isLocal(["helm", "--kube-context", "rancher-desktop", "install", "x"])).toBe(true);
  });

  it.each([
    ["127.0.0.1", "rancher-desktop"],
    ["*.localhost", "kind"],
    ["[::1]", "ipv6"],
    ["host.docker.internal", "docker"],
  ])("classifies %s server as local", (_label, context) => {
    expect(isLocal(["kubectl", "--context", context, "get", "pods"])).toBe(true);
  });

  it("treats a public address as remote", () => {
    expect(isLocal(["kubectl", "--context", "gke-prod", "get", "pods"])).toBe(false);
  });

  it("treats a lookalike hostname as remote", () => {
    expect(isLocal(["kubectl", "--context", "lookalike", "get", "pods"])).toBe(false);
  });

  it("treats an unknown context as remote", () => {
    expect(isLocal(["kubectl", "--context", "nope", "get", "pods"])).toBe(false);
  });

  it("treats a missing kubeconfig as remote", () => {
    expect(kubeCommandTarget(["kubectl", "get"], "kubectl get", env, () => null).local).toBe(false);
  });

  it("treats unparseable kubeconfig as remote", () => {
    expect(kubeCommandTarget(["kubectl", "get"], "kubectl get", env, () => "clusters: [").local).toBe(false);
  });

  it("reads KUBECONFIG from the environment", () => {
    expect(isLocal(["kubectl", "get", "pods"], { KUBECONFIG: "/tmp/local.yaml", HOME: "/home/u" } as NodeJS.ProcessEnv)).toBe(true);
  });

  it("treats a kubeconfig set in the command text as remote, even one that resolves local", () => {
    expect(isLocal(["KUBECONFIG=/tmp/local.yaml", "kubectl", "--context", "rancher-desktop", "get"])).toBe(false);
    expect(isLocal(["kubectl", "--kubeconfig", "/tmp/local.yaml", "get"])).toBe(false);
  });

  it.each([
    ["kubectl", "--context", "rancher-desktop", "-s", "https://gke.example.com", "get"],
    ["kubectl", "--context", "rancher-desktop", "--server=https://gke.example.com", "get"],
    ["kubectl", "--context", "rancher-desktop", "--cluster", "gke-prod-cluster", "get"],
  ])("treats a server override as remote: %s", (...words) => {
    expect(isLocal([...words])).toBe(false);
  });

  it("reports gcloud auth only for the current cluster's exec plugin", () => {
    expect(kubeCommandTarget(["kubectl", "get"], "kubectl get", env, readFile).usesGcloudAuth).toBe(true);
    expect(kubeCommandTarget(["kubectl", "--context", "rancher-desktop", "get"], "kubectl get", env, readFile).usesGcloudAuth).toBe(false);
  });
});

describe("kubeCommandTarget fail-closed resolution", () => {
  it("uses the last --context, as kubectl does", () => {
    expect(isLocal(["kubectl", "--context", "rancher-desktop", "--context", "gke-prod", "apply"])).toBe(false);
  });

  it("reads an attached -s server override as remote", () => {
    expect(isLocal(["kubectl", "--context", "rancher-desktop", "-shttps://gke.example.com", "apply"])).toBe(false);
  });

  it("resolves a quoted literal flag, so a quoted remote context is remote", () => {
    const local = { KUBECONFIG: "/tmp/local.yaml" } as NodeJS.ProcessEnv;
    expect(isLocal(["kubectl", "'--context=gke-prod'", "apply"], local)).toBe(false);
    expect(isLocal(["kubectl", "'--context=rancher-desktop'", "apply"], env)).toBe(true);
  });

  it("treats an unresolvable (expanded) word as remote", () => {
    expect(isLocal(["kubectl", "--context", "$CTX", "apply"])).toBe(false);
  });

  it("uses the --user flag for the gcloud decision", () => {
    expect(kubeCommandTarget(["kubectl", "--context", "gke-prod", "--user", "rd-user", "get"], "x", env, readFile).usesGcloudAuth).toBe(false);
  });

  it("recognizes an absolute gke-gcloud-auth-plugin path", () => {
    files["/tmp/abs.yaml"] = kubeconfig.replace("gke-gcloud-auth-plugin", "/usr/local/bin/gke-gcloud-auth-plugin");
    expect(kubeCommandTarget(["kubectl", "get"], "kubectl get", { KUBECONFIG: "/tmp/abs.yaml" } as NodeJS.ProcessEnv, readFile).usesGcloudAuth).toBe(true);
  });
});

describe("loopback server override", () => {
  it.each([
    ["kubectl", "--context", "gke-prod", "-s", "https://127.0.0.1:6443", "get"],
    ["kubectl", "--context", "gke-prod", "-shttps://127.0.0.1:6443", "get"],
    ["kubectl", "--context", "gke-prod", "--server=https://localhost:6443", "get"],
    ["argo", "--context", "gke-prod", "--argo-server", "localhost:2746", "list"],
  ])("classifies a loopback server override as local: %s", (...words) => {
    expect(isLocal([...words])).toBe(true);
  });

  it.each([
    ["kubectl", "-s", "https://127.0.0.1:6443", "--server", "https://gke.example.com", "get"],
    ["kubectl", "--context", "rancher-desktop", "--server", "", "get"],
    ["kubectl", "--context", "rancher-desktop", "--cluster", "rancher-desktop", "get"],
  ])("keeps a remote or unresolvable override remote: %s", (...words) => {
    expect(isLocal([...words])).toBe(false);
  });
});

describe("redirections", () => {
  it.each([
    ["kubectl", "--context", "rancher-desktop", "get", "pods", "2>&1"],
    ["kubectl", "--context", "rancher-desktop", "get", "pods", ">", "out.txt"],
  ])("ignores redirection words: %s", (...words) => {
    expect(isLocal([...words])).toBe(true);
  });
});

describe("kubeconfigPaths", () => {
  it("splits KUBECONFIG on the path delimiter", () => {
    expect(kubeconfigPaths({ KUBECONFIG: "/a.yaml:/b.yaml" } as NodeJS.ProcessEnv)).toEqual(["/a.yaml", "/b.yaml"]);
  });

  it("falls back to HOME/.kube/config when KUBECONFIG is unset or empty", () => {
    expect(kubeconfigPaths({ HOME: "/home/u", KUBECONFIG: "" } as NodeJS.ProcessEnv)).toEqual(["/home/u/.kube/config"]);
  });
});
