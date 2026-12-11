FROM node:24 AS builder-web

COPY cluster/portal/portal/web/package /build
ENV NODE_OPTIONS="--max-old-space-size=4096"
RUN cd /build && npm ci && npm run build

FROM golang:1.27.4 AS builder
RUN mkdir /build
ADD . /build/
WORKDIR /build
COPY --from=builder-web /build/dist /build/cluster/portal/portal/web
RUN ls -la /build
RUN ls -la /build/cluster/portal/portal/web
RUN make build-portal
FROM alpine:3.25 AS certs
RUN apk --no-cache add ca-certificates

FROM gcr.io/distroless/static-debian13
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 3454:65533
EXPOSE 8080
COPY --from=builder /build/bin/octelium-portal /app/
ENTRYPOINT ["/app/octelium-portal"]

