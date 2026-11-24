FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates jq coreutils \
    && rm -rf /var/lib/apt/lists/*

# kubectl (the one tool you need to attack a cluster)
RUN curl -fsSL -o /usr/local/bin/kubectl \
        https://dl.k8s.io/release/v1.29.6/bin/linux/amd64/kubectl \
    && chmod +x /usr/local/bin/kubectl

COPY setup/gen-kubeconfig.sh /usr/local/bin/gen-kubeconfig.sh
RUN chmod +x /usr/local/bin/gen-kubeconfig.sh

WORKDIR /root
