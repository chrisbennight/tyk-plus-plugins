# Tyk's source for the release below, as Tyk ships it for building plug-ins.
FROM --platform=linux/amd64 tykio/tyk-plugin-compiler:v5.16.0@sha256:ae914c7906034fe7bbaa4175bcffea18cd055be2777990a4b06431041bd54cfa AS tyk
# Tyk and the plug-in are built here together: a Go plug-in loads only into a
# binary built with the same Go release and the same dependencies, and
# building Tyk ourselves lets it take Go fixes without waiting for Tyk.
FROM golang:1.26.11-trixie@sha256:f9e99477a80ccd7adfb69780510b22c7249ce9169885f18aa762cd886e75e018 AS compiler
WORKDIR /src
COPY --from=tyk /go/src/github.com/TykTechnologies/tyk ./tyk
COPY --from=mcp-pdp . ./plugins/mcp-pdp
# The plug-in shares the sandbox host's message format, which has no
# dependencies of its own.
COPY --from=sandbox-protocol . ./sandbox/protocol
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go work init ./tyk ./plugins/mcp-pdp ./sandbox/protocol && cd plugins/mcp-pdp && \
    go test -race ./policy/ ./identity/ ./bench/ ./drift/ ./cmd/cedar-policy/ ./driftreview/ ./codemode/ ./toolcall/ ./exchange/ ./session/ ./sse/ ./argschema/ ./internal/growth/ && \
    go build -trimpath -tags=goplugin -buildmode=plugin -o /mcp-pdp.so . && \
    CGO_ENABLED=0 go build -trimpath -o /cedar-policy ./cmd/cedar-policy
# The open-source gateway as Tyk's own release builds it (the "std" build in
# ci/goreleaser/goreleaser.yml, without the commercially licensed "ee" code).
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd tyk && build=github.com/TykTechnologies/tyk/internal/build && \
    version=$(git describe --tags --exact-match) && commit=$(git rev-parse HEAD) && \
    go build -trimpath -tags=goplugin -o /tyk -ldflags "\
      -X $build.Version=${version#v} -X $build.Commit=$commit -X $build.BuiltBy=tyk-plus-plugins" . && \
    /tyk version && test "$(/tyk version | sed -n 's/^Go version: *//p')" = "$(go env GOVERSION)"
# The store starts empty. "cedar-policy seed", run before the gateway,
# gives it its first set, so the first set is recorded in the decision log
# like every later change.
RUN mkdir /store /status /pending

# Tyk's release image supplies the gateway's other files, such as templates.
# Its binary is left out, after checking it is the same Tyk release as the
# source built above, so the files and the binary cannot drift apart.
FROM tykio/tyk-gateway:v5.16.0@sha256:7af43f37fcae9bccf050c934e51a2ba710c48b5916290da13ef36fcdee3c60c1 AS tyk-release
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tyk-files
COPY --from=tyk-release /opt/tyk-gateway /opt/tyk-gateway
COPY --from=compiler /tyk /built/tyk
RUN release() { "$1" version | sed -n 's/^Release version: *//p'; } && \
    test -n "$(release /built/tyk)" && \
    test "$(release /opt/tyk-gateway/tyk)" = "$(release /built/tyk)" && \
    rm /opt/tyk-gateway/tyk

# The same distroless Debian 13 base Tyk's own image uses, with no shell or
# package manager.
FROM gcr.io/distroless/base-debian13:nonroot@sha256:b829eafe301110cc1d4e506c54a34d3bec972934911e26c10cbd2900f85ab252 AS gateway
COPY --from=tyk-files /opt/tyk-gateway /opt/tyk-gateway
COPY --from=compiler /tyk /opt/tyk-gateway/tyk
COPY --from=compiler /mcp-pdp.so /opt/tyk-gateway/middleware/mcp-pdp.so
COPY --from=compiler /cedar-policy /opt/tyk-gateway/bin/cedar-policy
COPY tyk.conf /opt/tyk-gateway/tyk.conf
COPY apps /opt/tyk-gateway/mcp-apps
COPY policies /opt/tyk-gateway/policies
# The gateway reads the store; the seed step and the review dashboard,
# running as the same user, write it when they share a volume. A new named
# volume takes this empty directory's owner, so they can.
COPY --from=compiler --chown=65532:65532 /store /opt/tyk-gateway/cedar
# The starting policy "cedar-policy seed" uses when a deployment names no
# other. It grants nothing.
COPY policy/rules.cedar policy/approved_tools.json policy/approved_instructions.json policy/checks.json /opt/tyk-gateway/policy-seed/
# The gateway's user writes its enforcement report here.
COPY --from=compiler --chown=65532:65532 /status /opt/tyk-gateway/cedar-status
# Gateways share what upstreams declare, and queue changes for review, here.
COPY --from=compiler --chown=65532:65532 /pending /opt/tyk-gateway/cedar-pending
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
WORKDIR /opt/tyk-gateway
ENTRYPOINT ["/opt/tyk-gateway/tyk"]
CMD ["--conf=/opt/tyk-gateway/tyk.conf"]

# Tests only: a second proxy, made from the shipped one, so Code Mode can be
# tested calling tools across proxies. Build it with the target "test". It
# needs no compiled code, so the release workflow can add it to a released
# gateway image without rebuilding the plug-in.
FROM golang:1.26.11-trixie@sha256:f9e99477a80ccd7adfb69780510b22c7249ce9169885f18aa762cd886e75e018 AS second-proxy
COPY apps /apps
COPY policies /policies
# governed3 to governed9 are set up for token exchange: their token callers
# get their own policy, as governed's do, so Tyk admits them, and Tyk does not
# strip credentials there, as token exchange requires. The tests turn exchange
# on for governed3 and governed5, which each name their own upstream audience,
# and for governed6 to governed9, whose exchanges fail in different ways.
# governed4 is left out of the exchange settings, as a mistyped proxy ID would
# leave it, so the tests can check that it refuses to forward.
RUN mkdir /second /second-policies && for n in 2 3 4 5 6 7 8 9; do for suffix in "" -mcp; do \
      sed -e "s/\"governed\"/\"governed$n\"/" -e "s#\"/mcp/\"#\"/mcp$n/\"#" -e "s/\"Governed MCP\"/\"Governed MCP $n\"/" \
        "/apps/governed$suffix.json" > "/second/governed$n$suffix.json"; \
    done; done && \
    for n in 3 4 5 6 7 8 9; do \
      sed -i -e "s/\"governed-tokens\"/\"governed$n-tokens\"/" -e 's/"strip_auth_data": true/"strip_auth_data": false/' \
        -e 's/"stripAuthorizationData": true/"stripAuthorizationData": false/' "/second/governed$n.json" "/second/governed$n-mcp.json" && \
      sed -e "s/\"governed-tokens\"/\"governed$n-tokens\"/" -e "s/\"governed\"/\"governed$n\"/g" -e "s/\"Governed MCP\"/\"Governed MCP $n\"/" \
        /policies/governed-tokens.json > "/second-policies/governed$n-tokens.json" && \
      grep -q "\"governed$n-tokens\"" "/second/governed$n-mcp.json" "/second-policies/governed$n-tokens.json" && \
      grep -q '"stripAuthorizationData": false' "/second/governed$n-mcp.json" && grep -q '"strip_auth_data": false' "/second/governed$n.json" || exit 1; \
    done && \
    grep -q '"governed2"' /second/governed2.json /second/governed2-mcp.json

FROM gateway AS test
COPY --from=second-proxy /second/ /opt/tyk-gateway/mcp-apps/
COPY --from=second-proxy /second-policies/ /opt/tyk-gateway/policies/

FROM gateway
