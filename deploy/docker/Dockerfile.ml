FROM python:3.12-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY modules/01-network-threat-detection/python-ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy ML module
COPY modules/01-network-threat-detection/python-ml/ ./app/

# Create models directory
RUN mkdir -p models

# Expose ML API port
EXPOSE 8001

# Health check
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

# Run the ML API server
CMD ["python", "-m", "src.anomaly_detector"]
