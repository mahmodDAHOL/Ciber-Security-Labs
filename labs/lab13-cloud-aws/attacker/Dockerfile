FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
# AWS CLI + jq for cloud enumeration against the (emulated) account
RUN apt-get update && apt-get install -y --no-install-recommends \
        awscli jq ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# convenience wrapper: `awslocal ...` == aws pointed at the LocalStack endpoint
RUN printf '#!/bin/sh\nexec aws --endpoint-url="$AWS_ENDPOINT_URL" "$@"\n' > /usr/local/bin/awslocal \
    && chmod +x /usr/local/bin/awslocal

WORKDIR /root
