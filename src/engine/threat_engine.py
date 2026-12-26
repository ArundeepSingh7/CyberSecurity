"""
Threat Engine Module
--------------------
Orchestrates network flow transformation, multi-detector analysis, and alert generation.

OOP Concepts demonstrated:
  1. Composition (HAS-A): ThreatEngine HAS-A FeaturePipeline, list[BaseDetector], and ScoringStrategy
  2. Encapsulation: Internal state protected with properties & setters (threshold, strategy)
  3. Polymorphism: Calls .score(), .attack_type(), and .explain() uniformly on all detectors
"""

from pathlib import Path
import joblib
import config
from src.core.exceptions import ThreatEngineError
from src.core.types import FlowBatch
from src.detectors.base import BaseDetector
from src.detectors.factory import DetectorFactory
from src.engine.alert import Alert
from src.features.pipeline import FeaturePipeline
from src.scoring.strategies import ScoringStrategy, WeightedAverage


class ThreatEngine:
    """Core engine combining preprocessing, detectors, and score aggregation."""

    def __init__(
        self,
        pipeline: FeaturePipeline,
        detectors: list[BaseDetector],
        strategy=None,
        weights: dict = None,
        threshold: float = config.DEFAULT_THRESHOLD,
    ):
        self._pipeline = pipeline
        self._detectors = detectors
        self._strategy = (
            DetectorFactory.get_strategy(strategy)
            if strategy is not None
            else WeightedAverage()
        )
        self._weights = weights or dict(config.DEFAULT_WEIGHTS)
        self._threshold = threshold

    @property
    def detectors(self) -> list[BaseDetector]:
        """Return a copy of registered detectors."""
        return list(self._detectors)

    @property
    def strategy(self) -> ScoringStrategy:
        """Return active scoring strategy."""
        return self._strategy

    def set_strategy(self, strategy) -> None:
        """Swap the scoring strategy at runtime (Strategy Pattern)."""
        self._strategy = DetectorFactory.get_strategy(strategy)

    @property
    def threshold(self) -> float:
        """Return alert confidence threshold."""
        return self._threshold

    def set_threshold(self, threshold: float) -> None:
        """Update alert confidence threshold."""
        self._threshold = float(threshold)

    def _pick_attack_type(self, scores: dict, types: dict, idx: int, final_score: float) -> str:
        """Select the attack label from the highest-scoring non-BENIGN detector."""
        candidates = [
            (float(scores[d.name][idx]), types[d.name][idx])
            for d in self._detectors
            if types[d.name][idx] not in {"BENIGN", "Anomaly", ""}
        ]
        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            return candidates[0][1]
        return "DoS" if final_score >= 0.7 else "PortScan"

    def _collect_reasons(self, batch: FlowBatch, scores: dict, idx: int) -> list[str]:
        """Collect explanations from detectors that fired on row `idx`."""
        row_dict = batch.row(idx)
        reasons: list[str] = []
        for d in self._detectors:
            if scores[d.name][idx] >= 0.5:
                reasons.extend(d.explain(row_dict))
        return reasons

    def analyze(self, df, strategy=None, threshold: float = None) -> list[Alert]:
        """Analyze flows and return Alert objects for flows >= threshold."""
        if isinstance(df, FlowBatch):
            if len(df) == 0:
                return []
            batch = df
        else:
            if df.empty:
                return []
            batch = self._pipeline.make_batch(df)

        active_strategy = (
            DetectorFactory.get_strategy(strategy)
            if strategy is not None
            else self._strategy
        )
        active_threshold = threshold if threshold is not None else self._threshold

        # Polymorphism: evaluate every detector through the same BaseDetector interface
        scores = {d.name: d.score(batch) for d in self._detectors}
        types = {d.name: d.attack_type(batch) for d in self._detectors}
        final_scores = active_strategy.combine(scores, self._weights)

        alerts: list[Alert] = []
        max_explained = 50
        for i, score_val in enumerate(final_scores):
            if score_val < active_threshold:
                continue

            pred_type = self._pick_attack_type(scores, types, i, float(score_val))
            reasons = self._collect_reasons(batch, scores, i) if len(alerts) < max_explained else []
            row_scores = {d.name: round(float(scores[d.name][i]), 4) for d in self._detectors}

            alerts.append(
                Alert.create(
                    index=i,
                    final_score=float(score_val),
                    attack_type=pred_type,
                    reasons=reasons,
                    detector_scores=row_scores,
                )
            )
        return alerts

    def save(self, path) -> None:
        """Serialize engine to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, target)

    @classmethod
    def load(cls, path) -> "ThreatEngine":
        """Load a serialized ThreatEngine from disk."""
        loaded = joblib.load(path)
        if not isinstance(loaded, ThreatEngine):
            raise ThreatEngineError("Loaded file is not a valid ThreatEngine instance.")
        return loaded
