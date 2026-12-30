FROM golang:1.27.5-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=0.1.2
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/splitgate ./cmd/splitgate

FROM alpine:3.22

RUN addgroup -S -g 10001 splitgate \
    && adduser -S -D -H -u 10001 -G splitgate splitgate \
    && mkdir -p /var/lib/splitgate /etc/splitgate \
    && chown -R splitgate:splitgate /var/lib/splitgate /etc/splitgate

COPY --from=builder /out/splitgate /usr/local/bin/splitgate

USER splitgate
WORKDIR /var/lib/splitgate

ENTRYPOINT ["/usr/local/bin/splitgate"]
CMD ["run", "--config", "/etc/splitgate/config.json"]
