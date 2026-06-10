"""
SENTINEL ML Anomaly Detection API Server
=========================================
FastAPI server for real-time network anomaly detection.
Receives parsed packets from the Rust sniffer and returns anomaly scores.
"""

import os
import logging
from typing import Dict, Any, List, Optional
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import numpy as np
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import uvicorn

from .feature_extractor import FeatureExtractor, FlowFeatures
from .models import AnomalyDetector, ModelTrainer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
)
logger = logging.getLogger("sentinel.ml")

# Global model instance
model: Optional[AnomalyDetector] = None
feature_extractor: Optional[FeatureExtractor] = None
model_training_status: str = "not_started"


# --- Pydantic Models ---

class PacketData(BaseModel):
    """Schema for incoming packet data from Rust sniffer."""
    timestamp_ns: int = Field(..., description="Packet timestamp in nanoseconds")
    src_ip: str = Field(..., description="Source IP address")
    dst_ip: str = Field(..., description="Destination IP address")
    src_port: int = Field(0, description="Source port")
    dst_port: int = Field(0, description="Destination port")
    protocol: str = Field("TCP", description="Transport protocol")
    packet_size: int = Field(0, description="Packet size in bytes")
    tcp_flags: Optional[Dict[str, bool]] = Field(None, description="TCP flags")
    payload_entropy: float = Field(0.0, description="Payload Shannon entropy")
    dns_query: Optional[str] = Field(None, description="DNS query name")
    http_method: Optional[str] = Field(None, description="HTTP method")
    http_host: Optional[str] = Field(None, description="HTTP host header")
    http_path: Optional[str] = Field(None, description="HTTP request path")


class PredictionResponse(BaseModel):
    """Schema for anomaly detection results."""
    is_anomaly: bool
    anomaly_score: float
    confidence: float
    contributing_features: List[str]
    description: str
    model_version: str = "1.0.0"
    timestamp: str


class ModelStatus(BaseModel):
    """Schema for model status information."""
    is_fitted: bool
    training_samples: int
    anomaly_threshold: float
    total_predictions: int
    anomaly_rate: float
    feature_count: int
    flows_tracked: int
    status: str


class TrainRequest(BaseModel):
    """Request to train/retrain the model."""
    n_normal: int = Field(10000, description="Number of normal samples")
    n_anomalies: int = Field(100, description="Number of anomaly samples")


# --- App Lifecycle ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Model initialization on startup."""
    global model, feature_extractor
    
    model_path = "models/anomaly_detector.pkl"
    feature_extractor = FeatureExtractor()
    
    if os.path.exists(model_path):
        model = AnomalyDetector.load(model_path)
        logger.info("Loaded pre-trained model from disk")
    else:
        logger.info("No pre-trained model found. Starting with heuristic-only mode.")
        model = AnomalyDetector()
    
    yield
    
    # Save model on shutdown if trained
    if model and model.is_fitted:
        os.makedirs("models", exist_ok=True)
        model.save(model_path)
        logger.info("Model saved on shutdown")


# --- FastAPI App ---

app = FastAPI(
    title="SENTINEL ML Anomaly Detection Engine",
    version="1.0.0",
    description="AI-powered network anomaly detection for the SENTINEL security platform",
    lifespan=lifespan,
)

# CORS for dashboard integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Prediction Statistics ---
total_predictions = 0
total_anomalies = 0


# --- API Endpoints ---

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "sentinel-ml-engine",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


@app.post("/predict", response_model=PredictionResponse)
async def predict(packet: PacketData):
    """Predict if a network packet is anomalous."""
    global total_predictions, total_anomalies, feature_extractor, model
    
    total_predictions += 1
    
    # Extract features
    features = feature_extractor.extract(packet.dict())
    
    # Predict
    result = model.predict(features.to_vector())
    
    if result.is_anomaly:
        total_anomalies += 1
    
    return PredictionResponse(
        is_anomaly=result.is_anomaly,
        anomaly_score=result.anomaly_score,
        confidence=result.confidence,
        contributing_features=result.contributing_features,
        description=result.description,
        timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    )


@app.post("/predict/batch", response_model=List[PredictionResponse])
async def predict_batch(packets: List[PacketData]):
    """Batch prediction for multiple packets."""
    results = []
    for packet in packets:
        result = await predict(packet)
        results.append(result)
    return results


@app.get("/model/status", response_model=ModelStatus)
async def get_model_status():
    """Get current model status and statistics."""
    global model, feature_extractor, total_predictions, total_anomalies, model_training_status
    
    return ModelStatus(
        is_fitted=model.is_fitted if model else False,
        training_samples=model.train_samples if model else 0,
        anomaly_threshold=model.anomaly_threshold if model else 0.0,
        total_predictions=total_predictions,
        anomaly_rate=total_anomalies / max(total_predictions, 1),
        feature_count=len(FeatureExtractor.FEATURE_NAMES),
        flows_tracked=len(feature_extractor._flow_buffer) if feature_extractor else 0,
        status=model_training_status,
    )


@app.post("/model/train")
async def train_model(request: TrainRequest = TrainRequest(), background_tasks: BackgroundTasks = None):
    """Train the anomaly detection model."""
    global model, model_training_status, feature_extractor
    
    model_training_status = "training"
    
    def train_task():
        global model, model_training_status, feature_extractor
        
        try:
            logger.info(f"Starting model training: {request.n_normal} normal, "
                       f"{request.n_anomalies} anomaly samples")
            
            # Generate synthetic training data
            X, y = ModelTrainer.generate_synthetic_data(
                n_normal=request.n_normal,
                n_anomalies=request.n_anomalies,
                n_features=len(FeatureExtractor.FEATURE_NAMES),
            )
            
            # Create and train model
            new_model = AnomalyDetector()
            new_model.fit(X, FeatureExtractor.FEATURE_NAMES)
            
            # Swap models
            model = new_model
            
            model_training_status = "ready"
            logger.info("Model training completed successfully")
            
        except Exception as e:
            model_training_status = "failed"
            logger.error(f"Model training failed: {e}")
    
    if background_tasks:
        background_tasks.add_task(train_task)
        return {"status": "training_started", "message": "Model training initiated in background"}
    else:
        train_task()
        return {"status": "completed", "message": "Model training completed"}


@app.get("/features")
async def get_feature_info():
    """Get feature information from the feature extractor."""
    global feature_extractor
    if feature_extractor:
        return feature_extractor.get_feature_stats()
    return {"status": "not_initialized"}


@app.get("/metrics")
async def get_metrics():
    """Get Prometheus-style metrics."""
    global total_predictions, total_anomalies
    return {
        "predictions_total": total_predictions,
        "anomalies_detected": total_anomalies,
        "anomaly_detection_rate": total_anomalies / max(total_predictions, 1),
    }


# --- Main Entry Point ---

def main():
    """Run the ML API server."""
    port = int(os.environ.get("SENTINEL_ML_PORT", "8001"))
    host = os.environ.get("SENTINEL_ML_HOST", "0.0.0.0")
    
    logger.info(f"Starting SENTINEL ML Engine on {host}:{port}")
    uvicorn.run(
        "src.anomaly_detector:app",
        host=host,
        port=port,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
