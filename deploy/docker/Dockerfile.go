# SENTINEL Go Module — Multi-stage Docker Build
# Usage: docker build -f deploy/docker/Dockerfile.go \
#   --build-arg GO_MODULE=modules/02-siem-ai-log-intelligence/go-ingestor \
#   --build-arg BINARY_NAME=siem-ingestor \
#   -t sentinel/siem-ingestor .

# ── Stage 1: Build ──
FROM golang:1.22-alpine AS builder

ARG GO_MODULE
ARG BINARY_NAME

RUN apk add --no-cache gcc musl-dev

WORKDIR /app

# Copy go.mod and go.sum for dependency caching
COPY ${GO_MODULE}/go.mod ${GO_MODULE}/go.sum* ./module/
WORKDIR /app/module
RUN go mod download 2>/dev/null || true

# Copy source and build
COPY ${GO_MODULE}/ ./
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=1.0.0" \
    -o /app/sentinel-binary ./cmd/...

# ── Stage 2: Runtime ──
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /app/sentinel-binary /usr/local/bin/sentinel

# Security: run as non-root
RUN adduser -D -h /home/sentinel sentinel
USER sentinel

ENTRYPOINT ["sentinel"]
