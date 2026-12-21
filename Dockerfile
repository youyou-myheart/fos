FROM golang:1.24-bookworm AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN mkdir -p /out && \
    for svc in fos-gateway fos-meta fos-data fos-iam fos-gc fos-rebalancer; do \
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/$svc ./cmd/$svc; \
    done

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/* /usr/local/bin/
EXPOSE 9100 9101 9102 9103 9104 9105
ENTRYPOINT ["/usr/local/bin/fos-gateway"]
