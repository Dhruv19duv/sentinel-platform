# SENTINEL Java Module — Multi-stage Docker Build
# Usage: docker build -f deploy/docker/Dockerfile.java \
#   -t sentinel/stream-processor .

# ── Stage 1: Build with Maven ──
FROM maven:3.9-eclipse-temurin-21 AS builder

WORKDIR /app
COPY modules/02-siem-ai-log-intelligence/java-analytics/pom.xml ./
RUN mvn dependency:go-offline -B 2>/dev/null || true

COPY modules/02-siem-ai-log-intelligence/java-analytics/src ./src
RUN mvn package -DskipTests -B && \
    cp target/*-shaded.jar /app/sentinel-binary.jar

# ── Stage 2: Runtime ──
FROM eclipse-temurin:21-jre-alpine

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /app/sentinel-binary.jar /app/sentinel.jar

RUN adduser -D -h /app sentinel
USER sentinel
WORKDIR /app

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD java -version || exit 1

ENTRYPOINT ["java", "-jar", "/app/sentinel.jar"]
