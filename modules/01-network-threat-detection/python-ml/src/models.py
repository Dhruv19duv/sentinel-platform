"""
ML Models for Network Anomaly Detection
========================================
Ensemble of Isolation Forest + LOF for unsupervised anomaly detection.
Designed for zero-day threat detection without labeled training data.
"""

import pickle
import numpy as np
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
import logging

logger = logging.getLogger(__name__)


@dataclass
class AnomalyResult:
    """Result from ML anomaly detection."""
    is_anomaly: bool
    anomaly_score: float
    confidence: float
    model_name: str
    contributing_features: List[str]
    description: str


class AnomalyDetector:
    """Ensemble anomaly detector combining multiple ML models."""
    
    def __init__(
        self,
        contamination: float = 0.1,
        n_estimators: int = 200,
        random_state: int = 42,
    ):
        self.contamination = contamination
        self.random_state = random_state
        
        # Isolation Forest — good for high-dimensional anomaly detection
        self.isolation_forest = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            bootstrap=True,
            n_jobs=-1,
        )
        
        # Local Outlier Factor — good for local density anomalies
        self.lof = LocalOutlierFactor(
            n_neighbors=20,
            contamination=contamination,
            novelty=True,
            n_jobs=-1,
        )
        
        self.scaler = StandardScaler()
        self.is_fitted = False
        self.feature_names: List[str] = []
        
        # Training stats
        self.train_samples: int = 0
        self.anomaly_threshold: float = 0.0
    
    def fit(self, X: np.ndarray, feature_names: List[str]) -> None:
        """Fit both models on training data."""
        n_samples, n_features = X.shape
        
        # Validate minimum samples for LOF with n_neighbors=20
        min_samples = 20
        if n_samples < min_samples:
            raise ValueError(
                f"Training requires at least {min_samples} samples, got {n_samples}. "
                f"Call generate_synthetic_data() with n_normal >= {min_samples}."
            )
        
        logger.info(f"Training anomaly detector on {n_samples} samples "
                    f"with {n_features} features")
        
        self.feature_names = feature_names
        X_scaled = self.scaler.fit_transform(X)
        
        # Fit Isolation Forest
        self.isolation_forest.fit(X_scaled)
        
        # Fit LOF with novelty detection
        self.lof.fit(X_scaled)
        
        self.is_fitted = True
        self.train_samples = X.shape[0]
        
        # Set threshold based on training data
        train_scores = -self.isolation_forest.score_samples(X_scaled)
        self.anomaly_threshold = float(np.percentile(train_scores, 90))
        
        logger.info(f"Model trained. Anomaly threshold: {self.anomaly_threshold:.4f}")
    
    def predict(self, X: np.ndarray) -> AnomalyResult:
        """Predict if a sample is anomalous using ensemble."""
        if not self.is_fitted:
            return AnomalyResult(
                is_anomaly=False,
                anomaly_score=0.0,
                confidence=0.0,
                model_name="ensemble",
                contributing_features=[],
                description="Model not yet trained — using heuristic detection",
            )
        
        X_scaled = self.scaler.transform(X)
        
        # Ensure 2D shape
        if X_scaled.ndim == 1:
            X_scaled = X_scaled.reshape(1, -1)
        
        # Get scores from both models
        if_score = -self.isolation_forest.score_samples(X_scaled)[0]
        lof_score = -self.lof.score_samples(X_scaled)[0]
        
        # Ensemble: weighted average of both scores
        ensemble_score = 0.6 * if_score + 0.4 * lof_score
        
        # Normalize score to [0, 1] range
        normalized_score = float(1.0 / (1.0 + np.exp(-ensemble_score + 3)))
        
        # Determine anomaly (convert from np.bool_ to Python bool)
        is_anomaly = bool(ensemble_score > self.anomaly_threshold)
        
        # Feature importance (which features contribute most)
        contributions = self._feature_importance(X_scaled[0])
        
        confidence = min(1.0, normalized_score * 1.5)
        
        return AnomalyResult(
            is_anomaly=is_anomaly,
            anomaly_score=normalized_score,
            confidence=confidence,
            model_name="ensemble",
            contributing_features=contributions,
            description=self._generate_description(normalized_score, contributions),
        )
    
    def _feature_importance(self, sample: np.ndarray) -> List[str]:
        """Determine which features contribute most to anomaly score."""
        if not self.feature_names:
            return []
        
        # Use feature values relative to training distribution
        # Higher absolute values after scaling indicate more anomalous features
        feature_impacts = [
            (abs(sample[i]), self.feature_names[i])
            for i in range(len(sample))
        ]
        feature_impacts.sort(reverse=True)
        
        return [name for _, name in feature_impacts[:5]]
    
    def _generate_description(
        self, score: float, features: List[str]
    ) -> str:
        """Generate human-readable description of the anomaly."""
        if score > 0.8:
            severity = "Critical"
        elif score > 0.6:
            severity = "High"
        elif score > 0.4:
            severity = "Medium"
        else:
            severity = "Low"
        
        feature_str = ", ".join(features[:3])
        return (
            f"[{severity}] Anomaly detected (score: {score:.3f}). "
            f"Contributing features: {feature_str}"
        )
    
    def save(self, path: str) -> None:
        """Save the trained model to disk."""
        model_data = {
            'isolation_forest': self.isolation_forest,
            'lof': self.lof,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'is_fitted': self.is_fitted,
            'train_samples': self.train_samples,
            'anomaly_threshold': self.anomaly_threshold,
            'contamination': self.contamination,
        }
        with open(path, 'wb') as f:
            pickle.dump(model_data, f)
        logger.info(f"Model saved to {path}")
    
    @classmethod
    def load(cls, path: str) -> 'AnomalyDetector':
        """Load a trained model from disk."""
        with open(path, 'rb') as f:
            model_data = pickle.load(f)
        
        detector = cls(
            contamination=model_data['contamination'],
        )
        detector.isolation_forest = model_data['isolation_forest']
        detector.lof = model_data['lof']
        detector.scaler = model_data['scaler']
        detector.feature_names = model_data['feature_names']
        detector.is_fitted = model_data['is_fitted']
        detector.train_samples = model_data['train_samples']
        detector.anomaly_threshold = model_data['anomaly_threshold']
        
        logger.info(f"Model loaded from {path}")
        return detector


class ModelTrainer:
    """Trains the anomaly detection model on baseline traffic."""
    
    @staticmethod
    def generate_synthetic_data(
        n_normal: int = 10000,
        n_anomalies: int = 100,
        n_features: int = 27,
        random_state: int = 42,
    ) -> Tuple[np.ndarray, np.ndarray]:
        """
        Generate synthetic network traffic data for training.
        Normal traffic follows a specific distribution, anomalies are outliers.
        """
        rng = np.random.RandomState(random_state)
        
        # Normal traffic patterns
        normal = rng.multivariate_normal(
            mean=np.zeros(n_features),
            cov=np.diag(np.ones(n_features) * 0.5),
            size=n_normal,
        )
        
        # Anomalous patterns
        anomalies = rng.uniform(
            low=-5, high=5,
            size=(n_anomalies, n_features),
        )
        
        X = np.vstack([normal, anomalies])
        y = np.hstack([np.zeros(n_normal), np.ones(n_anomalies)])
        
        # Shuffle
        idx = rng.permutation(len(X))
        return X[idx], y[idx]
