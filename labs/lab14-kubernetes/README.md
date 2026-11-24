# Lab 14: Kubernetes Security — RBAC Abuse & Pod-to-Node Escape

**Roadmap:** Phase 5 (Kubernetes security — RBAC, Pod Security, Kubernetes Goat-style) · **Time:** 4–6 hours · **Points:** 14

## Scenario
You compromised a pod in Northwind's Kubernetes cluster and recovered its **service-account token** — a
developer account called `dev-sa`. It was handed *far* too many permissions. Your job: enumerate what that
identity can do, loot the cluster's secrets, and then abuse its ability to create pods to **escape the
container and reach the underlying node** — the holy grail of a Kubernetes attack.

> The cluster is a real **k3s** (lightweight Kubernetes) node running locally. You attack it with `kubectl`,
> the same way you'd attack any real cluster. Don't read `manifests/` — that's the cluster's source.

## Start the lab
```powershell
cd "C:\Users\S I N O\Downloads\ciber security labs\labs\lab14-kubernetes"
docker compose up -d --build
```
First boot takes ~1 minute (the cluster starts, applies workloads, and mints your limited kubeconfig). Then:
```powershell
docker exec -it lab14-attacker bash
```
You're pre-loaded with the `dev-sa` kubeconfig (`KUBECONFIG=/devkube/dev.yaml`) and `kubectl`. Everything you
do uses that limited identity — exactly what you'd have after stealing a pod's token.

## Read first (about 1 h)
1. Kubernetes RBAC explained (roles, bindings, service accounts): https://kubernetes.io/docs/reference/access-authn-authz/rbac/
2. Kubernetes secrets — why they're only base64, not encrypted at rest by default: https://kubernetes.io/docs/concepts/configuration/secret/
3. Pod Security / privileged & hostPath risks: https://kubernetes.io/docs/concepts/security/pod-security-standards/
4. Attacking Kubernetes with a stolen token + container escape (hands-on): https://madhuakula.com/kubernetes-goat/

## kubectl cheat sheet
```bash
# what am I allowed to do with this stolen token?
kubectl auth can-i --list
kubectl auth can-i create pods

# loot: secrets and config (secrets are base64 — decode them)
kubectl get secrets ; kubectl get secret <name> -o jsonpath='{.data.<key>}' | base64 -d
kubectl get configmap <name> -o yaml
kubectl get pods -o yaml        # env vars, mounts, tokens all live here
```

---

## Tasks (14 pts)
Flags look like `FLAG{k8s_..._...}`. Submit each.

| # | Task | Skill | Pts |
|---|------|-------|-----|
| 1 | **Secret theft.** The namespace has a Secret with database creds. Read it, **base64-decode** the `flag` key. | Secrets | 3 |
| 2 | **ConfigMap.** A ConfigMap left a value it shouldn't have. Read it. | ConfigMaps | 2 |
| 3 | **Pod environment.** A running pod has a token in its **environment variables**. Find it. | Pod spec recon | 3 |
| 4 | **Pod-to-node escape.** Your SA can **create pods**. Launch a pod that mounts the **node's filesystem** (`hostPath: /`), exec in, and read `/opt/k8s_node_flag` from the host node. | Container escape (T1611) | 4 |
| 5 | **RBAC analysis.** Which **verb** on `pods` does `dev-sa` have that a dev account should never have (it's what made Task 4 possible)? | RBAC | 1 |
| 6 | **Knowledge.** What is the MITRE ATT&CK **technique ID** for "Escape to Host"? | — | 1 |

### Hints
<details><summary>Task 3</summary><code>kubectl get pods -o jsonpath='{.items[*].spec.containers[*].env[*].value}'</code> — or just <code>kubectl get pod &lt;name&gt; -o yaml</code> and read the <code>env:</code> block.</details>
<details><summary>Task 4</summary>Write a pod manifest with a <code>hostPath</code> volume of <code>path: /</code> mounted at <code>/host</code>, <code>kubectl apply -f</code> it, wait for it to run, then <code>kubectl exec &lt;pod&gt; -- cat /host/opt/k8s_node_flag</code>. Mounting the node's root from inside a pod = node compromise.</details>
<details><summary>Task 5</summary><code>kubectl auth can-i create pods</code> → <code>yes</code>. That <strong>create</strong> verb on pods, combined with no Pod Security restrictions, is the whole escape.</details>

**Bonus (not graded):** run `kubectl auth can-i --list` and note everything `dev-sa` can do — in a real
assessment you'd map this to a cluster-admin path. Also try reading the kubelet / service-account token mounted
at `/var/run/secrets/kubernetes.io/serviceaccount/` from inside your escape pod.

---

## Submitting
In chat: `lab 14 task 1: FLAG{k8s_secret_...}`, `lab 14 task 5: create`, `lab 14 task 6: T1611`, etc.

## Write it up
In `lab14-kubernetes/report.md`, write a **Kubernetes security assessment**: the over-permissioned RBAC
(least privilege — scope Roles tightly, never give `create pods` + no Pod Security to app accounts), secrets
hygiene (encrypt secrets at rest / external secrets manager, don't put tokens in env), and **Pod Security
Standards / admission control** to block `hostPath` and privileged pods — the control that would have stopped
the escape. Map the escape to ATT&CK **T1611 (Escape to Host)**.

## Reset
```powershell
docker compose down -v; docker compose up -d --build
```
Wait ~1 minute for the cluster to rebuild.
