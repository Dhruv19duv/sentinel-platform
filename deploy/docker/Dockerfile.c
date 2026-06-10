# SENTINEL C Module — Multi-stage Docker Build
# Usage: docker build -f deploy/docker/Dockerfile.c \
#   -t sentinel/forensics-imager .

# ── Stage 1: Build ──
FROM gcc:13-bookworm AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y \
    libssl-dev \
    make \
    && rm -rf /var/lib/apt/lists/*

COPY modules/06-digital-forensics/c-imager/ ./module/

WORKDIR /app/module
RUN make clean && make && \
    cp imager /app/sentinel-binary

# ── Stage 2: Runtime ──
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    libssl3 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/sentinel-binary /usr/local/bin/sentinel

RUN useradd -m -s /bin/bash sentinel
USER sentinel

VOLUME ["/data/evidence"]

ENTRYPOINT ["sentinel"]
