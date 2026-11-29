FROM golang:1.26.11-trixie AS build
WORKDIR /src
COPY upstream/ .
RUN CGO_ENABLED=0 go build -mod=readonly -o /upstream .

# The older-only upstream is the same server built on an SDK release that
# speaks only the older protocol.
FROM golang:1.26.11-trixie AS legacy-build
WORKDIR /src
COPY upstream-legacy/go.mod upstream-legacy/go.sum ./
COPY upstream/main.go .
RUN CGO_ENABLED=0 go build -mod=readonly -o /upstream .

FROM golang:1.26.11-trixie AS probe-build
WORKDIR /src
COPY probe/ .
RUN CGO_ENABLED=0 go build -mod=readonly -o /probe .
COPY --from=mcp-pdp . /mcp-pdp
# The plug-in's go.sum lists only what the gateway build adds to Tyk's
# modules, so the command resolves its own, as the shared-store job does.
RUN cd /mcp-pdp && CGO_ENABLED=0 go build -mod=mod -o /cedar-policy ./cmd/cedar-policy

FROM scratch AS upstream
COPY --from=build /upstream /upstream
ENTRYPOINT ["/upstream"]

FROM scratch AS upstream-legacy
COPY --from=legacy-build /upstream /upstream
ENTRYPOINT ["/upstream"]

FROM scratch AS probe
COPY --from=probe-build /probe /probe
COPY --from=probe-build /cedar-policy /cedar-policy
ENTRYPOINT ["/probe"]

FROM golang:1.26.11-trixie AS sandbox-probe-build
WORKDIR /src
COPY sandbox-probe/ .
RUN CGO_ENABLED=0 go build -mod=readonly -o /sandbox-probe .

FROM scratch AS sandbox-probe
COPY --from=sandbox-probe-build /sandbox-probe /sandbox-probe
ENTRYPOINT ["/sandbox-probe"]

# The echo upstream and probe of tests/forwarding.compose.yaml.
FROM golang:1.26.11-trixie AS forwarding-build
WORKDIR /src
COPY forwarding/echo/ ./echo/
COPY forwarding/probe/ ./probe/
RUN cd echo && CGO_ENABLED=0 go build -mod=readonly -o /echo . && \
    cd ../probe && CGO_ENABLED=0 go build -mod=readonly -o /forwarding-probe .

FROM scratch AS forwarding-echo
COPY --from=forwarding-build /echo /echo
ENTRYPOINT ["/echo"]

FROM scratch AS forwarding-probe
COPY --from=forwarding-build /forwarding-probe /forwarding-probe
ENTRYPOINT ["/forwarding-probe"]

# Test upstreams built with the official MCP TypeScript and Python SDKs,
# installed from their lockfiles, for the SDK compose job (PROBE_PHASE=sdk).
FROM node:24-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS upstream-ts
WORKDIR /app
COPY upstream-ts/package.json upstream-ts/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY upstream-ts/server.mjs ./
USER node
ENTRYPOINT ["node", "server.mjs"]

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS upstream-py
WORKDIR /app
COPY upstream-py/requirements.txt ./
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.txt
COPY upstream-py/server.py ./
USER nobody
ENTRYPOINT ["python", "-I", "server.py"]
