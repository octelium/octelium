
FROM golang:1.27.4 AS builder
RUN mkdir /build
ADD . /build/
WORKDIR /build
RUN make build-gwagent

FROM alpine:3.25
RUN apk --no-cache add ca-certificates iptables ip6tables
RUN adduser -S -D -H -u 3454 -h /app octelium
ARG TARGETARCH
RUN case "${TARGETARCH}" in \
        amd64) sum=d5edc8957224e986350751dee39ea408d9333a31337bce2e4f1678f41d950fe6 ;; \
        arm64) sum=5f7a2b6fecc33fedbfde1b37eff0420ae9163fdac55cce79f1e363ff79c22af3 ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2 && exit 1 ;; \
    esac && \
    wget -qO/bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/v0.4.63/grpc_health_probe-linux-${TARGETARCH} && \
    echo "${sum}  /bin/grpc_health_probe" | sha256sum -c - && \
    chmod +x /bin/grpc_health_probe
USER octelium
COPY --from=builder /build/bin/octelium-gwagent /app/
ENTRYPOINT ["/app/octelium-gwagent"]

