# syntax=docker/dockerfile:1
# Images for the conformance check (tests/conformance.compose.yaml).

FROM node:24-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS node

# The conformance suite's own reference server, which serves the fixtures the
# suite's server scenarios look for. It comes from the commit npm records as the
# source of the pinned suite version (its gitHead): the repository tags stable
# releases only, not the 0.2.0 pre-releases. When package.json moves to another
# suite version, set this to that version's gitHead in the same change:
#   npm view @modelcontextprotocol/conformance@VERSION gitHead
FROM node AS reference-server
ADD https://github.com/modelcontextprotocol/conformance.git#f44482ba17df816d3176962a11cdf36aec9bda00 /src
WORKDIR /src/examples/servers/typescript
RUN npm ci --no-audit --no-fund
USER node
ENV PORT=3000
EXPOSE 3000
CMD ["npx", "--no-install", "tsx", "everything-server.ts"]

# The suite and the proxy that adds the test caller's key, in one container:
# the suite reaches the proxy at localhost, and the proxy reaches the gateway.
FROM node AS runner
WORKDIR /conformance
COPY runner/package.json runner/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY runner/ ./
COPY expected-failures/ ./expected-failures/
RUN mkdir results && chown node:node results
USER node
ENTRYPOINT ["node", "run.mjs"]
