"""
Detector Factory Module
-----------------------
Implements the Factory Design Pattern for instantiating detectors and strategies.

OOP Concepts demonstrated:
  1. Factory Pattern: Encapsulates object creation logic behind simple factory methods
  2. Loose Coupling: Caller asks for an object by name ("dos", "rf", "weighted") without
     needing to import or instantiate concrete classes directly
"""

from src.detectors.base import BaseDetector
from src.detectors.ml_detectors import RandomForestDetector, XGBoostDetector
from src.detectors.rule_detectors import BruteForceDetector, DoSDetector, PortScanDetector
from src.scoring.strategies import MajorityVote, MaxScore, ScoringStrategy, WeightedAverage


class DetectorFactory:
    """Factory class to create detector and scoring strategy instances."""

    # Registry mapping simple string names to their respective classes
    _DETECTOR_REGISTRY = {
        "rf": RandomForestDetector,
        "xgb": XGBoostDetector,
        "dos": DoSDetector,
        "portscan": PortScanDetector,
        "bruteforce": BruteForceDetector,
    }

    _STRATEGY_REGISTRY = {
        "weighted": WeightedAverage,
        "max": MaxScore,
        "vote": MajorityVote,
    }

    @classmethod
    def create(cls, key: str) -> BaseDetector:
        """Creates and returns a detector instance based on its name."""
        name = key.strip().lower()
        if name not in cls._DETECTOR_REGISTRY:
            valid_options = ", ".join(cls._DETECTOR_REGISTRY.keys())
            raise ValueError(f"Unknown detector '{key}'. Choose from: {valid_options}")
        return cls._DETECTOR_REGISTRY[name]()

    @classmethod
    def create_many(cls, keys: list[str]) -> list[BaseDetector]:
        """Creates a list of detectors from a list of names."""
        return [cls.create(k) for k in keys]

    @classmethod
    def get_strategy(cls, name) -> ScoringStrategy:
        """Returns a scoring strategy object from a string name or returns it if already an instance."""
        if isinstance(name, ScoringStrategy):
            return name
        key = str(name).strip().lower()
        if key not in cls._STRATEGY_REGISTRY:
            valid_options = ", ".join(cls._STRATEGY_REGISTRY.keys())
            raise ValueError(f"Unknown strategy '{name}'. Choose from: {valid_options}")
        return cls._STRATEGY_REGISTRY[key]()

