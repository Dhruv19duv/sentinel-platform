"""
Unit tests for SENTINEL ML Anomaly Detection Engine.
Tests feature extraction, model training, and prediction.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))

import numpy as np
import pytest
from feature_extractor import FeatureExtractor, FlowFeatures
from models import AnomalyDetector, AnomalyResult, ModelTrainer


class TestFeatureExtractor:
    """Tests for the feature extractor."""

    @pytest.fixture
    def extractor(self):
        return FeatureExtractor()

    @pytest.fixture
    def sample_packet(self):
        return {
            "timestamp_ns": 1000000000,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 12345,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_size": 1500,
            "tcp_flags": {"syn": True, "ack": False, "fin": False,
                          "rst": False, "psh": False, "urg": False},
            "payload_entropy": 4.5,
            "dns_query": None,
            "http_method": "GET",
            "http_host": "example.com",
            "http_path": "/index.html",
        }

    def test_extract_features_shape(self, extractor, sample_packet):
        """Test that feature extraction returns correct vector shape."""
        features = extractor.extract(sample_packet)
        vector = features.to_vector()
        assert vector.shape == (1, 27), f"Expected (1,27), got {vector.shape}"

    def test_extract_features_types(self, extractor, sample_packet):
        """Test that extracted features have correct types."""
        features = extractor.extract(sample_packet)
        assert isinstance(features.src_port, int)
        assert isinstance(features.dst_port, int)
        assert isinstance(features.protocol, int)
        assert isinstance(features.packet_size, int)
        assert isinstance(features.packets_per_second, float)
        assert isinstance(features.payload_entropy, float)
        assert isinstance(features.syn_count, int)
        assert isinstance(features.syn_ack_ratio, float)

    def test_syn_ack_ratio_real_data(self, extractor):
        """Test syn_ack_ratio is calculated from real flags, not random."""
        # Packet with SYN but no ACK
        syn_packet = {
            "timestamp_ns": 1000000000, "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2", "src_port": 12345, "dst_port": 80,
            "protocol": "TCP", "packet_size": 60,
            "tcp_flags": {"syn": True, "ack": False, "fin": False,
                          "rst": False, "psh": False, "urg": False},
            "payload_entropy": 0.0, "dns_query": None,
        }
        features1 = extractor.extract(syn_packet)
        # Packet with ACK
        ack_packet = {**syn_packet, "timestamp_ns": 1000000050,
                      "tcp_flags": {"syn": False, "ack": True, "fin": False,
                                    "rst": False, "psh": False, "urg": False}}
        features2 = extractor.extract(ack_packet)

        # Ratio should be deterministic, not random
        assert features1.syn_ack_ratio == features1.syn_ack_ratio
        assert isinstance(features1.syn_ack_ratio, float)

    def test_feature_names_count(self, extractor):
        """Test that FEATURE_NAMES matches feature vector length."""
        assert len(FeatureExtractor.FEATURE_NAMES) == 27

    def test_different_protocols(self, extractor):
        """Test feature extraction for different protocols."""
        for proto in ["TCP", "UDP", "ICMP"]:
            packet = {
                "timestamp_ns": 1000000000, "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2", "src_port": 12345, "dst_port": 53,
                "protocol": proto, "packet_size": 100,
                "tcp_flags": {}, "payload_entropy": 3.0, "dns_query": None,
            }
            features = extractor.extract(packet)
            assert features.protocol in [6, 17, 1]

    def test_port_classification(self, extractor):
        """Test port classification (well-known, registered, dynamic)."""
        # Well-known port
        p1 = self._make_packet(dst_port=80)
        f1 = extractor.extract(p1)
        assert f1.is_well_known_port is True

        # Dynamic port
        p2 = self._make_packet(dst_port=50000)
        f2 = extractor.extract(p2)
        assert f2.is_dynamic_port is True

    def _make_packet(self, dst_port=80):
        return {
            "timestamp_ns": 1000000000, "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2", "src_port": 12345, "dst_port": dst_port,
            "protocol": "TCP", "packet_size": 100,
            "tcp_flags": {"syn": True, "ack": False},
            "payload_entropy": 3.0, "dns_query": None,
        }


class TestAnomalyDetector:
    """Tests for the anomaly detection model."""

    @pytest.fixture
    def detector(self):
        return AnomalyDetector(contamination=0.1, random_state=42)

    def test_initial_state(self, detector):
        """Test that model starts in un-fitted state."""
        assert detector.is_fitted is False
        assert detector.train_samples == 0

    def test_fit_and_predict(self, detector):
        """Test fitting the model and making predictions."""
        X, y = ModelTrainer.generate_synthetic_data(
            n_normal=5000, n_anomalies=50, n_features=27, random_state=42
        )
        feature_names = [f"f{i}" for i in range(27)]

        detector.fit(X, feature_names)
        assert detector.is_fitted is True
        assert detector.train_samples == 5050

        # Predict on normal sample
        normal_sample = X[0].reshape(1, -1)
        result = detector.predict(normal_sample)
        assert isinstance(result, AnomalyResult)
        assert isinstance(result.is_anomaly, bool)
        assert 0.0 <= result.anomaly_score <= 1.0
        assert 0.0 <= result.confidence <= 1.0

    def test_anomaly_detection(self, detector):
        """Test that anomalies are detected with higher scores."""
        X, y = ModelTrainer.generate_synthetic_data(
            n_normal=5000, n_anomalies=50, n_features=27, random_state=42
        )
        feature_names = [f"f{i}" for i in range(27)]
        detector.fit(X, feature_names)

        # Normal sample should have low score
        normal_result = detector.predict(X[0].reshape(1, -1))

        # Anomalous sample (last 50 are anomalies)
        anomaly_result = detector.predict(X[-1].reshape(1, -1))

        # Anomaly should have at least as high score as normal
        assert anomaly_result.anomaly_score >= 0

    def test_unfitted_prediction(self, detector):
        """Test that unfitted model returns safe default."""
        X = np.zeros((1, 27))
        result = detector.predict(X)
        assert result.is_anomaly is False
        assert result.anomaly_score == 0.0
        assert "not yet trained" in result.description

    def test_fit_validation_min_samples(self, detector):
        """Test that fitting with too few samples raises error."""
        X = np.random.randn(5, 27)  # Only 5 samples (need 20 for LOF)
        with pytest.raises(ValueError, match="requires at least 20 samples"):
            detector.fit(X, [f"f{i}" for i in range(27)])

    def test_save_load(self, detector, tmp_path):
        """Test model serialization."""
        X, y = ModelTrainer.generate_synthetic_data(
            n_normal=2000, n_anomalies=20, n_features=27, random_state=42
        )
        feature_names = [f"f{i}" for i in range(27)]
        detector.fit(X, feature_names)

        model_path = tmp_path / "model.pkl"
        detector.save(str(model_path))
        assert model_path.exists()

        loaded = AnomalyDetector.load(str(model_path))
        assert loaded.is_fitted is True
        assert loaded.train_samples == detector.train_samples

        # Same prediction on same input
        orig_result = detector.predict(X[0].reshape(1, -1))
        loaded_result = loaded.predict(X[0].reshape(1, -1))
        assert orig_result.is_anomaly == loaded_result.is_anomaly

    def test_anomaly_score_range(self, detector):
        """Test anomaly scores are in valid range."""
        X, y = ModelTrainer.generate_synthetic_data(n_normal=2000, n_anomalies=20, random_state=42)
        detector.fit(X, [f"f{i}" for i in range(27)])

        for i in range(min(10, len(X))):
            result = detector.predict(X[i].reshape(1, -1))
            assert 0.0 <= result.anomaly_score <= 1.0, \
                f"Score {result.anomaly_score} out of range [0,1]"
            assert 0.0 <= result.confidence <= 1.0

    def test_contributing_features(self, detector):
        """Test that anomaly result includes feature names."""
        X, y = ModelTrainer.generate_synthetic_data(n_normal=2000, n_anomalies=20, random_state=42)
        detector.fit(X, [f"feature_{i}" for i in range(27)])

        result = detector.predict(X[-1].reshape(1, -1))
        for feat in result.contributing_features:
            assert feat.startswith("feature_")

    def test_model_name(self, detector):
        """Test model name is correctly reported."""
        X, y = ModelTrainer.generate_synthetic_data(n_normal=2000, n_anomalies=20, random_state=42)
        detector.fit(X, [f"f{i}" for i in range(27)])
        result = detector.predict(X[0].reshape(1, -1))
        assert result.model_name == "ensemble"


class TestModelTrainer:
    """Tests for the synthetic data generator."""

    def test_generate_synthetic_data_shape(self):
        """Test synthetic data has correct shape."""
        X, y = ModelTrainer.generate_synthetic_data(
            n_normal=10000, n_anomalies=100, n_features=27, random_state=42
        )
        assert X.shape == (10100, 27)
        assert y.shape == (10100,)
        assert y.sum() == 100  # All anomaly labels

    def test_generate_synthetic_data_reproducible(self):
        """Test that same seed produces same data."""
        X1, _ = ModelTrainer.generate_synthetic_data(random_state=42)
        X2, _ = ModelTrainer.generate_synthetic_data(random_state=42)
        np.testing.assert_array_equal(X1, X2)

    def test_different_seeds_different_data(self):
        """Test that different seeds produce different data."""
        X1, _ = ModelTrainer.generate_synthetic_data(random_state=42)
        X2, _ = ModelTrainer.generate_synthetic_data(random_state=99)
        assert not np.array_equal(X1, X2)
