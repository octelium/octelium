FROM node:24 AS builder-web

COPY cluster/vigil/vigil/modes/webrdp/web/package /build
ENV NODE_OPTIONS="--max-old-space-size=4096"
RUN cd /build && npm ci && npm run build


FROM rust:1-trixie AS builder-rust

WORKDIR /build
COPY cluster/vigil/vigil/modes/rdp/credssp-rs/Cargo.toml /build/Cargo.toml
COPY cluster/vigil/vigil/modes/rdp/credssp-rs/Cargo.lock /build/Cargo.lock
COPY cluster/vigil/vigil/modes/rdp/credssp-rs/src /build/src
RUN cargo build --release --locked


FROM golang:1.27.4-trixie AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential pkg-config ca-certificates libvectorscan-dev && \
    rm -rf /var/lib/apt/lists/* && \
    rm -f /usr/lib/*/libhs.so /usr/lib/*/libhs_runtime.so

RUN mkdir /build
ADD . /build/
WORKDIR /build

COPY --from=builder-web /build/dist /build/cluster/vigil/vigil/modes/webrdp/web

COPY --from=builder-rust /build/target/release/libwebrdp_credssp.a /usr/local/lib/libwebrdp_credssp.a

RUN make build-vigil && \
    ! readelf -d bin/octelium-vigil | grep -q libhs

FROM gcr.io/distroless/cc-debian13

USER 3454:999

COPY --from=builder /build/bin/octelium-vigil /app/

ENTRYPOINT ["/app/octelium-vigil"]
