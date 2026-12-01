FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip perl libnet-ssleay-perl libwww-perl libxml-writer-perl \
        git curl ca-certificates jq \
    && rm -rf /var/lib/apt/lists/*

# Wapiti (active DAST scanner: finds SQLi, XSS, etc.) via pip
RUN pip3 install --break-system-packages --no-cache-dir wapiti3

# Nikto (web server / header / misconfig scanner) from source
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

WORKDIR /root
