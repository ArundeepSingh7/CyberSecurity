"""
Scoring Strategies Module
-------------------------
Implements the Strategy Design Pattern for aggregating anomaly scores from multiple detectors.

OOP Concepts demonstrated:
  1. Abstraction: ScoringStrategy base class defines the interface `combine()`
  2. Polymorphism: Each subclass implements `combine()` differently (WeightedAverage, MaxScore, MajorityVote)
  3. Open/Closed Principle: New scoring strategies can be added without modifying existing code
"""

from abc import ABC, abstractmethod
import numpy as np


class ScoringStrategy(ABC):
    """Abstract base class for all scoring combination algorithms (Strategy Pattern)."""

    @abstractmethod
    def combine(self, scores: dict[str, np.ndarray], weights: dict[str, float] = None) -> np.ndarray:
        """Combine scores from multiple detectors into a single confidence array."""
        pass


class WeightedAverage(ScoringStrategy):
    """Calculates a weighted average score across all detectors."""

    def combine(self, scores: dict[str, np.ndarray], weights: dict[str, float] = None) -> np.ndarray:
        if not scores:
            return np.array([], dtype=float)

        weights = weights or {}
        # Get weight for each detector (default to 1.0 if not specified)
        active_weights = {name: float(weights.get(name, 1.0)) for name in scores.keys()}
        total_weight = sum(active_weights.values())

        if total_weight <= 0:
            total_weight = float(len(scores))
            active_weights = {name: 1.0 for name in scores.keys()}

        # Normalize weights so they sum to 1.0
        normalized = {name: w / total_weight for name, w in active_weights.items()}

        # Compute weighted sum
        first_array = next(iter(scores.values()))
        result = np.zeros_like(first_array, dtype=float)
        for name, score_array in scores.items():
            result += score_array * normalized[name]

        return result


class MaxScore(ScoringStrategy):
    """Takes the maximum score among all detectors (pessimistic / high sensitivity)."""

    def combine(self, scores: dict[str, np.ndarray], weights: dict[str, float] = None) -> np.ndarray:
        if not scores:
            return np.array([], dtype=float)
        # Element-wise maximum across all score arrays
        return np.maximum.reduce(list(scores.values()))


class MajorityVote(ScoringStrategy):
    """Calculates the proportion of detectors that flagged the flow as an attack (score >= 0.5)."""

    def combine(self, scores: dict[str, np.ndarray], weights: dict[str, float] = None) -> np.ndarray:
        if not scores:
            return np.array([], dtype=float)
        # Each detector votes 1.0 if score >= 0.5, else 0.0
        votes = [(arr >= 0.5).astype(float) for arr in scores.values()]
        return np.mean(votes, axis=0)

