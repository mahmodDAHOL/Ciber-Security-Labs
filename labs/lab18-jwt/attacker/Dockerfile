FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git curl jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool
RUN pip install --no-cache-dir "PyJWT==2.9.0" "cryptography==43.0.1" requests termcolor pycryptodomex \
    && pip install --no-cache-dir -r /opt/jwt_tool/requirements.txt
COPY wordlist.txt /opt/wordlist.txt
RUN printf '#!/bin/sh\npython3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool
WORKDIR /root
CMD ["sleep", "infinity"]
