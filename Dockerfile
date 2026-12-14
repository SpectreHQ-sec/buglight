# syntax=docker/dockerfile:1

# buglight's web UI is built from web/ by the hatch build hook (npm ci && npm
# run build) when the wheel is built, so building the wheel needs Node 22+;
# installing the built wheel does not. Build the wheel in a stage carrying both
# Python 3.12 and Node, then install only the wheel into a slim runtime that has
# no Node and no build toolchain.

# Node 22 binaries, copied into the Python builder so there is a single base.
FROM node:22-bookworm-slim AS node

FROM python:3.12-slim-bookworm AS builder
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
WORKDIR /src
COPY . .
# The hook runs npm ci && npm run build and force-includes src/buglight/web.
RUN pip install --no-cache-dir build \
 && python -m build --wheel --outdir /dist

FROM python:3.12-slim-bookworm AS runtime
# ca-certificates: egress and model/API calls go out over HTTPS and the slim
# base ships none. curl_cffi and cryptography ride in as self-contained
# manylinux wheels. bubblewrap + the host tools below back sandbox_exec: the
# sandbox reaches the image's own tooling, so the image is its "host" - without
# these the no-net lane has nothing to run. (Running the sandbox inside this
# container needs docker run --privileged; see the README. On a pip host it
# needs no such flag.)
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      bubblewrap \
      jq \
      ripgrep \
      openssl \
 && rm -rf /var/lib/apt/lists/*
# Global config and secrets are read from BUGLIGHT_CONFIG (buglight's own
# override; it does not honor XDG), so mount the host config.toml at
# /config/config.toml. The workspace, one folder per engagement, lives at /data.
# Both are mounted by the operator.
ENV BUGLIGHT_CONFIG=/config/config.toml
RUN useradd --create-home --uid 10001 buglight \
 && mkdir -p /config /data \
 && chown -R buglight:buglight /config /data
COPY --from=builder /dist/*.whl /tmp/
# Install with the serve extras (FastAPI, uvicorn, MCP). The wheel carries the
# prebuilt UI, so there is no Node in this stage.
RUN pip install --no-cache-dir "$(ls /tmp/*.whl)[serve]" && rm -f /tmp/*.whl
# Crypto beyond openssl for sandbox_exec: JOSE (JWT/JWE) and Ethereum signing
# (EIP-191/712), so a crypto-gated target is reachable from the sandbox inside
# the container too. Imported read-only in the bwrap jail via /usr.
RUN pip install --no-cache-dir pyjwt jwcrypto eth-account
USER buglight
WORKDIR /data
VOLUME ["/config", "/data"]
EXPOSE 8733
# serve binds 127.0.0.1 by default; in a container it must listen on all
# interfaces to be reachable through the published port.
ENTRYPOINT ["buglight"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8733", "--root", "/data"]
