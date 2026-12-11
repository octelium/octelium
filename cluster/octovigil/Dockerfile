
FROM golang:1.27.4 AS builder
RUN mkdir /build
ADD . /build/
WORKDIR /build
RUN make build-octovigil
FROM alpine:3.25 AS certs
RUN apk --no-cache add ca-certificates

FROM gcr.io/distroless/static-debian13
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 3454:65533
EXPOSE 8080
COPY --from=builder /build/bin/octelium-octovigil /app/
ENTRYPOINT ["/app/octelium-octovigil"]

