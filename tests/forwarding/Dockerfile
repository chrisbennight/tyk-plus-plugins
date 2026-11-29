# The gateway of tests/forwarding.compose.yaml: the gateway image with one
# proxy whose post plug-in replaces the request body. The named contexts
# "compiler" and "gateway" are the stages of gateway/Dockerfile with those
# names, so the test plug-in is built with the same Tyk source and loads into
# the same gateway binary.
FROM compiler AS build
COPY plugin ./forwarding-plugin
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go work use ./forwarding-plugin && cd forwarding-plugin && \
    go build -trimpath -tags=goplugin -buildmode=plugin -o /forwarding.so .

FROM gateway
COPY --from=build /forwarding.so /opt/tyk-gateway/middleware/forwarding.so
COPY apps /opt/tyk-gateway/forwarding-apps
