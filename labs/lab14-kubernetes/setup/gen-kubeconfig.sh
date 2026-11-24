#!/bin/bash
# Runs once: applies the lab manifests, then writes a LIMITED kubeconfig for the dev-sa service
# account (the compromised foothold the student attacks from).
set -e

echo "[*] waiting for k3s admin kubeconfig..."
for i in $(seq 1 60); do
  [ -s /shared/admin.yaml ] && break
  sleep 3
done
# k3s writes the server as 127.0.0.1 (valid only inside its own container) -> point it at the service name
cp /shared/admin.yaml /tmp/admin.yaml
sed -i 's#https://127.0.0.1:6443#https://k3s:6443#; s#https://0.0.0.0:6443#https://k3s:6443#; s#https://localhost:6443#https://k3s:6443#' /tmp/admin.yaml
export KUBECONFIG=/tmp/admin.yaml

echo "[*] waiting for k3s API..."
for i in $(seq 1 60); do
  if kubectl get ns >/dev/null 2>&1; then break; fi
  sleep 3
done

echo "[*] applying lab manifests..."
kubectl apply -f /manifests/

echo "[*] waiting for dev-sa token to populate..."
for i in $(seq 1 60); do
  TOKEN=$(kubectl -n northwind get secret dev-sa-token -o jsonpath='{.data.token}' 2>/dev/null | base64 -d 2>/dev/null || true)
  if [ -n "$TOKEN" ]; then break; fi
  sleep 2
done

CA=$(kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
cat > /devkube/dev.yaml <<EOF
apiVersion: v1
kind: Config
clusters:
- name: northwind
  cluster:
    server: https://k3s:6443
    certificate-authority-data: ${CA}
contexts:
- name: dev
  context:
    cluster: northwind
    namespace: northwind
    user: dev-sa
current-context: dev
users:
- name: dev-sa
  user:
    token: ${TOKEN}
EOF
chmod 644 /devkube/dev.yaml
echo "[*] dev kubeconfig written to /devkube/dev.yaml — Lab 14 ready."
