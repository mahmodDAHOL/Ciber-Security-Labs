# Kubernetes Security Assessment: Northwind Cluster

| | |
|---|---|
| **Engagement** | Lab 14 — Kubernetes cluster security assessment |
| **Target** | Northwind k3s cluster — `northwind` namespace |
| **Starting access** | A stolen `dev-sa` service-account token (from a compromised pod) |
| **Tester** | Mahmod Aldahol |
| **Date** | 2026-11-24 |
| **Overall risk** | **Critical** — a dev token leads to cluster secrets and full node compromise |

> Lab exercise. Flags shown as proof. The whole chain is driven by **over-permissioned RBAC** and **missing
> Pod Security** — standard Kubernetes misconfigurations.

## 1. Executive summary
Starting from a stolen developer service-account token (`dev-sa`), I read every secret in the namespace and
then **broke out of the cluster onto the node itself**. The token had way more rights than a dev account
should — it could read all secrets *and* create pods — and there was no Pod Security policy to stop a pod from
mounting the node's filesystem. So I created a pod that mounted the node's root directory and read a file off
the host. That's full node compromise from one leaked token. The fixes are least-privilege RBAC and Pod
Security admission control (§4).

## 2. Findings at a glance
| # | Finding | Class | Severity |
|---|---------|-------|----------|
| F-1 | Over-permissioned RBAC on `dev-sa` (read secrets + **create pods** + exec) | Broken access control | **Critical** |
| F-2 | Secrets exposed three ways (Secret, ConfigMap, env var) | Secrets management | **High** |
| F-3 | No Pod Security → `hostPath` pod → pod-to-node escape | Container escape (T1611) | **Critical** |

## 3. Detailed findings

### F-1 — Over-permissioned service account · Critical
**Description.** The `dev-sa` Role grants `get/list` on secrets, configmaps, and pods **and** `create` on pods
plus `create` on `pods/exec`. A developer account should never be able to spin up arbitrary pods.
**PoC:** `kubectl auth can-i --list` and `kubectl auth can-i create pods` → `yes`.
**Impact.** This single over-grant is what turns "read some config" into "compromise the node" (F-3).
**Remediation.** **Least privilege:** scope Roles to exactly what the workload needs; never give app/dev
accounts `create pods`; separate human and workload identities; review RBAC with tools like `kubectl-who-can`.

### F-2 — Secrets exposed three ways · High
**Description.** Sensitive values were readable in three places, all with the stolen token:
- **Secret** `db-credentials` — Kubernetes Secrets are only **base64-encoded, not encrypted**.
- **ConfigMap** `app-config` — plaintext, no protection at all.
- **Pod environment** — a `VAULT_TOKEN` sitting in the pod's `env`.
**PoC:**
```bash
kubectl get secret db-credentials -n northwind -o jsonpath='{.data.flag}' | base64 -d   # FLAG{k8s_secret_7c3e9a21}
kubectl get configmap app-config -n northwind -o jsonpath='{.data.recovery_flag}'        # FLAG{k8s_cm_4f8b1d60}
kubectl get pods -n northwind -o jsonpath='{.items[*].spec.containers[*].env[*].value}'  # FLAG{k8s_env_2a9d7e14}
```
**Impact.** Anyone with read access to the namespace gets all three. "Secret" is a false sense of security.
**Remediation.** Enable **encryption at rest** for Secrets (or use an external secrets manager / CSI driver);
never put secrets in ConfigMaps or env vars; lock down RBAC so only the owning workload can read a Secret.

### F-3 — Pod-to-node escape via hostPath · Critical · T1611
**Description.** With `create pods` and no Pod Security Standard enforced, I created a pod with a `hostPath`
volume of `path: /` mounted into the container. That mounts the **node's** filesystem inside the pod.
**PoC:**
```bash
kubectl apply -f escape.yaml          # pod with hostPath: {path: /} mounted at /host
kubectl exec -n northwind pwn -- cat /host/opt/k8s_node_flag   # FLAG{k8s_node_e51c8b37}  (a file on the NODE)
```
**Impact.** Full node compromise — read/write any file on the host node, reach other pods' data, and the
kubelet. From one namespace-scoped token to owning the node.
**Remediation.** Enforce **Pod Security Standards (restricted)** via admission control — this blocks
`hostPath`, privileged, and host-namespace pods. Combined with F-1 (no `create pods` for dev accounts), the
escape is impossible.

## 4. Remediation summary (priority order)
| Priority | Action | Finding |
|----------|--------|---------|
| 1 | Least-privilege RBAC — remove `create pods`/`exec` from `dev-sa`; scope reads | F-1 |
| 2 | Pod Security Standards (restricted) admission — block hostPath/privileged pods | F-3 |
| 3 | Encrypt Secrets at rest / external secrets manager; remove secrets from ConfigMaps + env | F-2 |
| — | **Ongoing:** audit RBAC regularly; scan manifests (kube-bench, Kubescape); network policies | all |

## 5. Lessons learned
- **RBAC is the control plane's firewall.** The whole escape was possible because one verb — `create pods` —
  was handed to an account that didn't need it. Least privilege on RBAC is the single biggest lever.
- **A "Secret" is just base64.** Reading secrets needed no exploit; the real protection is encryption at rest
  plus tight RBAC, not the Secret object itself.
- **Pod Security would have stopped the whole thing.** Admission control that blocks hostPath/privileged pods
  is the defense-in-depth that catches it even if RBAC is too loose.

> **YOUR NOTES:** which control would you roll out first across a real cluster fleet — least-privilege RBAC or
> Pod Security admission — and why? (Good interview answer.)
