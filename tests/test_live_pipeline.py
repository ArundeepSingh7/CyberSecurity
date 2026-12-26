"""
Unit and integration tests for the live pipeline verification.
Tests the end-to-end data path from synthetic flow batch through
the trained FeaturePipeline and ThreatEngine, verifying model scoring
and correctness checks without requiring scapy or live network capture.
"""
import pytest
import pandas as pd
from unittest.mock import MagicMock

import config
from src.features.pipeline import FeaturePipeline
from src.engine.threat_engine import ThreatEngine
from live.stream_runner import StreamRunner
from live.flow_aggregator import FlowAggregator
from api.schemas import AlertResponse, AlertSchema


def test_synthetic_dos_pipeline_and_engine_wiring():
    """Verify synthetic DoS flow batch runs through trained pipeline and ThreatEngine.
    
    Proves:
      1. pipeline.make_batch does not raise on synthetic flow data.
      2. engine.analyze(batch) returns at least one alert.
      3. The alert's detector_scores dict contains non-zero scores from
         RandomForest, XGBoost, and DoSDetector, proving both ML models
         and the rule detector executed on real batch features.
    """
    assert config.PIPELINE_PATH.exists(), "FeaturePipeline model file must exist"
    assert config.ENGINE_PATH.exists(), "ThreatEngine model file must exist"

    pipeline = FeaturePipeline.load(config.PIPELINE_PATH)
    engine = ThreatEngine.load(config.ENGINE_PATH)

    # Use a real DoS flow from demo_flows.csv if available (triggers RF, XGBoost, and DoSDetector)
    if config.DEMO_FLOWS_PATH.exists():
        demo_df = pd.read_csv(config.DEMO_FLOWS_PATH)
        dos_rows = demo_df[(demo_df["attack_type"] == "DoS") & (demo_df["Flow Packets/s"] > 5000)]
        df = dos_rows.head(1).drop(columns=["Label", "attack_type", "is_attack"], errors="ignore")
    else:
        # Fallback synthetic DoS flow row
        dos_data = [
            {
                "Destination Port": 80.0,
                "Flow Duration": 40.0,
                "Total Fwd Packets": 1.0,
                "Total Backward Packets": 1.0,
                "Flow Bytes/s": 200000.0,
                "Flow Packets/s": 50000.0,
                "SYN Flag Count": 1.0,
                "ACK Flag Count": 1.0,
                "Packet Length Mean": 5.33,
                "Average Packet Size": 8.0,
                "Init_Win_bytes_forward": 229.0,
            }
        ]
        df = pd.DataFrame(dos_data)

    # 1. pipeline.make_batch does not raise
    batch = pipeline.make_batch(df)
    assert batch is not None
    assert len(batch) == 1
    assert batch.scaled.shape[0] == 1

    # 2. engine.analyze(batch) returns at least one alert
    alerts = engine.analyze(batch, strategy="max")
    assert len(alerts) >= 1, "Expected at least one alert for high-rate DoS flow"

    alert = alerts[0]
    scores = alert.detector_scores

    # 3. detector_scores dict contains RandomForest, XGBoost, and DoSDetector
    assert "RandomForest" in scores, "RandomForest score must be present in detector_scores"
    assert "XGBoost" in scores, "XGBoost score must be present in detector_scores"
    assert "DoSDetector" in scores, "DoSDetector score must be present in detector_scores"

    # Verify that all three actually evaluated the data
    assert scores["RandomForest"] > 0.0, f"Expected RandomForest > 0, got {scores['RandomForest']}"
    assert scores["XGBoost"] > 0.0, f"Expected XGBoost > 0, got {scores['XGBoost']}"
    assert scores["DoSDetector"] > 0.0, f"Expected DoSDetector > 0, got {scores['DoSDetector']}"


def test_stream_runner_untrained_engine_fails_loudly():
    """StreamRunner startup must fail loudly if ML detectors are not fitted."""
    mock_pipeline = MagicMock(spec=FeaturePipeline)
    mock_engine = MagicMock(spec=ThreatEngine)

    # Create mock detectors where is_fitted is False
    rf = MagicMock()
    rf.name = "RandomForest"
    rf.is_fitted = False

    xgb = MagicMock()
    xgb.name = "XGBoost"
    xgb.is_fitted = False

    mock_engine.detectors = [rf, xgb]

    with pytest.raises(RuntimeError, match="Models not trained — run python -m src.training.train first"):
        StreamRunner(engine=mock_engine, pipeline=mock_pipeline)


def test_flow_aggregator_missing_core_features_raises_error(monkeypatch):
    """FlowAggregator.get_window_batch must raise ValueError if core features are missing."""
    from live import flow_aggregator

    mock_pipeline = MagicMock(spec=FeaturePipeline)
    mock_pipeline.columns = list(config.KEY_FEATURES)

    agg = FlowAggregator(pipeline=mock_pipeline, window_seconds=1.0)
    agg.ingest_flow(dst_port=5000, src_port=54321, src_ip="127.0.0.1")

    orig_to_row = flow_aggregator._FlowRecord.to_feature_row

    def broken_to_row(self):
        row = orig_to_row(self)
        row.pop("Flow Packets/s", None)
        return row

    monkeypatch.setattr(flow_aggregator._FlowRecord, "to_feature_row", broken_to_row)

    with pytest.raises(ValueError, match="missing core live features"):
        agg.get_window_batch()


def test_alert_response_schema_additive_fields():
    """Verify AlertResponse schema includes detector_scores and window_packet_count."""
    data = {
        "index": 0,
        "final_score": 0.95,
        "attack_type": "DoS",
        "reasons": ["High packet rate"],
        "severity": "CRITICAL",
        "detector_scores": {"RandomForest": 0.88, "XGBoost": 0.94, "DoSDetector": 1.0},
        "window_packet_count": 150,
        "source_ip": "127.0.0.1",
        "source_port": 54321,
        "destination_port": 5000,
        "trace": [
            "[capture] 150 packets captured in window",
            "[aggregate] 1 flows built",
            "[pipeline] batch shape: (1, 78)",
            "[engine] scores: {'RandomForest': [0.88], 'XGBoost': [0.94], 'DoSDetector': [1.0]}",
            "[alert] 1 alerts generated (threshold=0.50, strategy=weighted)",
        ],
    }
    schema = AlertResponse(**data)
    assert schema.detector_scores["RandomForest"] == 0.88
    assert schema.detector_scores["XGBoost"] == 0.94
    assert schema.detector_scores["DoSDetector"] == 1.0
    assert schema.window_packet_count == 150
    assert len(schema.trace) == 5
    assert schema == AlertSchema(**data)
