# SENTINEL C++ Module — Multi-stage Docker Build
# Usage: docker build -f deploy/docker/Dockerfile.cpp \
#   -t sentinel/ids-engine .

# ── Stage 1: Build ──
FROM gcc:13-bookworm AS builder

WORKDIR /app

# Install CMake
RUN apt-get update && apt-get install -y cmake && rm -rf /var/lib/apt/lists/*

# Copy C++ module
COPY modules/01-network-threat-detection/cpp-ids/ ./module/

WORKDIR /app/module/build
RUN cmake .. -DCMAKE_BUILD_TYPE=Release && \
    cmake --build . --parallel $(nproc) && \
    cp ids-engine /app/sentinel-binary

# ── Stage 2: Runtime ──
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    libstdc++6 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/sentinel-binary /usr/local/bin/sentinel

RUN useradd -m -s /bin/bash sentinel
USER sentinel

ENTRYPOINT ["sentinel"]
