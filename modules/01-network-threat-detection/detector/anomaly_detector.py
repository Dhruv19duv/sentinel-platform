"""
SENTINEL — ML-Based Anomaly Detector
=====================================
Machine learning model for detecting anomalous network behaviors
that deviate from established baselines.

Uses Isolation Forest algorithm which:
    - Isolates anomalies instead of profiling normal points
    - Works well with high-dimensional data (20 features)
    - Is computationally efficient for real-time detection
    - Requires minimal parameter tuning

Two modes:
    1. Unsupervised: Learns patterns from live traffic in real-time
    2. Pre-trained: Loads a trained model from disk for immediate use
"""

import os
import time
import logging
import pickle
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from sniffer.packet_sniffer import CapturedPacket
from sniffer.feature_extractor import FeatureExtractor
from config import config

logger = logging.getLogger("sentinel.anomaly")


@dataclass
class AnomalyResult:
    """
    Result of ML-based anomaly detection on a packet.
    
    Attributes:
        is_anomaly: Whether this packet is classified as anomalous
        anomaly_score: Raw anomaly score (-1 to 1, higher = more anomalous)
        contributing_features: Indices of features that most contributed
    """
    is_anomaly: bool
    anomaly_score: float
    contributing_features: List[str]
    feature_vector: np.ndarray


class AnomalyDetector:
    """
    ML-based anomaly detection using Isolation Forest.
    
    The model is trained on normal traffic patterns and flags
    packets that deviate significantly from the learned distribution.
    
    Usage:
        detector = AnomalyDetector()
        detector.train(feature_vectors)  # Train on baseline data
        # OR
        detector.load_model("model.joblib")  # Load pre-trained
        result = detector.predict(feature_vector)
    """
    
    def __init__(self):
        self._model: Optional[IsolationForest] = None
        self._feature_extractor: Optional[FeatureExtractor] = None
        self._is_trained = False
        self._training_data: List[np.ndarray] = []
        self._feature_names = FeatureExtractor.FEATURE_NAMES
        self._anomaly_threshold = config.detector.anomaly_threshold
        self._anomaly_count = 0
        self._total_predictions = 0
    
    def set_feature_extractor(self, extractor: FeatureExtractor) -> None:
        """Connect to a feature extractor for continuous feature extraction."""
        self._feature_extractor = extractor
    
    def collect_training_sample(self, packet: CapturedPacket) -> None:
        """
        Add a packet's features to the training buffer.
        Should be called on packets that are known to be normal.
        
        Args:
            packet: A normal (non-malicious) CapturedPacket
        """
        if self._feature_extractor:
            features = self._feature_extractor.get_feature_vector(packet)
            self._training_data.append(features)
            
            # Keep training data bounded
            if len(self._training_data) > 10000:
                self._training_data.pop(0)
    
    def train(self) -> None:
        """
        Train the Isolation Forest model on collected data.
        
        Uses a contamination factor to determine the expected
        proportion of anomalies in the data.
        """
        if len(self._training_data) < 100:
            logger.warning(f"Not enough training data ({len(self._training_data)} samples, need 100+)")
            return
        
        X = np.array(self._training_data)
        
        logger.info(f"Training Isolation Forest on {len(X)} samples with {X.shape[1]} features")
        
        self._model = IsolationForest(
            n_estimators=200,
            max_samples='auto',
            contamination=config.detector.anomaly_contamination,
            random_state=42,
            n_jobs=-1,
        )
        
        self._model.fit(X)
        self._is_trained = True
        
        logger.info(f"Model trained. Anomaly contamination: {config.detector.anomaly_contamination}")
    
    def predict(self, packet_or_features: CapturedPacket | np.ndarray) -> AnomalyResult:
        """
        Predict whether a packet is anomalous.
        
        Args:
            packet_or_features: Either a CapturedPacket (auto-extracts features)
                               or a numpy feature vector
            
        Returns:
            AnomalyResult with classification and score
        """
        # Extract features if packet was provided
        if isinstance(packet_or_features, np.ndarray):
            features = packet_or_features
        elif self._feature_extractor:
            features = self._feature_extractor.get_feature_vector(packet_or_features)
        else:
            # Extract basic features directly from the packet when no feature extractor
            features = self._extract_basic_features(packet_or_features)
        
        # If model isn't trained yet, use simple heuristic
        if not self._is_trained or self._model is None:
            return self._heuristic_detection(features, packet_or_features)
        
        self._total_predictions += 1
        
        # Get anomaly score from Isolation Forest
        # decision_function returns negative for anomalies, positive for normal
        raw_score = self._model.decision_function(features.reshape(1, -1))[0]
        
        # Convert to 0-1 scale where higher = more anomalous
        normalized_score = 1.0 - (raw_score + 0.5) / 1.0
        normalized_score = max(0.0, min(1.0, normalized_score))
        
        is_anomaly = normalized_score > self._anomaly_threshold
        
        if is_anomaly:
            self._anomaly_count += 1
        
        # Find contributing features (features with highest values)
        contributions = []
        for idx in np.argsort(features)[-5:]:
            if idx < len(self._feature_names):
                contributions.append(self._feature_names[idx])
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=float(normalized_score),
            contributing_features=contributions,
            feature_vector=features,
        )
    
    def _extract_basic_features(self, packet: CapturedPacket) -> np.ndarray:
        """Extract basic features directly from a packet without a FeatureExtractor."""
        features = np.zeros(len(self._feature_names), dtype=np.float32)
        features[0] = min(packet.packet_size / 1500.0, 1.0)           # packet_size
        features[1] = min(packet.payload_size / max(packet.packet_size, 1), 1.0)  # payload_ratio
        features[2] = min(packet.ttl / 255.0, 1.0)                     # ttl
        features[16] = 1.0 if packet.dst_port in config.detector.suspicious_ports else 0.0  # suspicious_port
        features[17] = 1.0 if (packet.protocol == "TCP" and "SYN" in packet.flags and "ACK" not in packet.flags) else 0.0  # syn_only
        features[18] = min(abs(packet.packet_size - 300) / 1000.0, 1.0)  # packet_size_zscore (crude estimate)
        features[19] = 0.5  # burst_score (moderate default for first packet)
        if packet.payload_size > 1000:
            features[18] = min(features[18] + 0.5, 1.0)
        return features
    
    def _heuristic_detection(self, features: np.ndarray, original_packet=None) -> AnomalyResult:
        """
        Simple statistical detection when ML model isn't trained.
        
        Uses threshold-based rules on individual features as fallback.
        """
        anomaly_score = 0.0
        triggers = []
        
        # Feature 0: Packet size > 90% MTU (also check raw packet if available)
        if features[0] > 0.9:
            anomaly_score += 0.3
            triggers.append("large_packet")
        
        # Feature 11: High SYN ratio (>0.8)
        if features[11] > 0.8:
            anomaly_score += 0.4
            triggers.append("high_syn_ratio")
        
        # Feature 16: Suspicious port
        if features[16] > 0.5:
            anomaly_score += 0.3
            triggers.append("suspicious_port")
        
        # Feature 17: SYN-only packet (no ACK)
        if features[17] > 0.5:
            anomaly_score += 0.2
            triggers.append("syn_only")
        
        # Feature 19: Burst score high
        if features[19] > 0.7:
            anomaly_score += 0.3
            triggers.append("burst_traffic")
        
        is_anomaly = anomaly_score > self._anomaly_threshold
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=min(anomaly_score, 1.0),
            contributing_features=triggers[:3],
            feature_vector=features,
        )
    
    def save_model(self, path: Optional[str] = None) -> str:
        """Save trained model to disk."""
        save_path = path or config.detector.model_path
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        model_data = {
            "model": self._model,
            "feature_names": self._feature_names,
            "anomaly_threshold": self._anomaly_threshold,
            "training_samples": len(self._training_data),
        }
        
        with open(save_path, 'wb') as f:
            pickle.dump(model_data, f)
        
        logger.info(f"Model saved to {save_path}")
        return save_path
    
    def load_model(self, path: Optional[str] = None) -> bool:
        """Load a trained model from disk."""
        load_path = path or config.detector.model_path
        
        if not os.path.exists(load_path):
            logger.warning(f"No model found at {load_path}")
            return False
        
        try:
            with open(load_path, 'rb') as f:
                model_data = pickle.load(f)
            
            self._model = model_data["model"]
            self._feature_names = model_data.get("feature_names", self._feature_names)
            self._anomaly_threshold = model_data.get("anomaly_threshold", self._anomaly_threshold)
            self._is_trained = True
            
            logger.info(f"Model loaded from {load_path} ({model_data.get('training_samples', '?')} training samples)")
            return True
        
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    @property
    def is_trained(self) -> bool:
        return self._is_trained
    
    def get_stats(self) -> Dict:
        """Get detection statistics."""
        return {
            "is_trained": self._is_trained,
            "model_trained": self._is_trained,
            "total_predictions": self._total_predictions,
            "total_alerts": self._anomaly_count,
            "anomalies_detected": self._anomaly_count,
            "anomaly_detection_rate": round(self._anomaly_count / max(self._total_predictions, 1), 2),
            "training_samples": len(self._training_data),
            "feature_count": len(self._feature_names),
            "threshold": self._anomaly_threshold,
        }
