"""
Base Detector Module
--------------------
Defines the abstract foundation for all cybersecurity detection mechanisms.

OOP Concepts demonstrated:
  1. Abstraction (ABC): BaseDetector defines standard contract (_fit, _score, _attack_type)
  2. Encapsulation: Protects internal state (_name, _is_fitted) with read-only properties
  3. Template Method Pattern: Public methods (fit, score, attack_type) enforce validation
     before delegating to subclass-specific implementations
"""

from abc import ABC, abstractmethod
import numpy as np
import pandas as pd
from src.core.exceptions import NotFittedError
from src.core.types import FlowBatch


class BaseDetector(ABC):
    """Abstract Base Class for all detection models (ML-based and Rule-based)."""

    def __init__(self, name: str):
        # Encapsulation: Private attributes prefixed with underscore
        self._name = name
        self._is_fitted = False
        self._model = None

    # Encapsulation: Read-only property getters
    @property
    def name(self) -> str:
        """Detector name (e.g. 'RandomForest', 'DoSDetector')."""
        return self._name

    @property
    def is_fitted(self) -> bool:
        """Flag showing if the detector has been trained or is ready for inference."""
        return self._is_fitted

    # Abstraction: Subclasses MUST implement these three methods
    @abstractmethod
    def _fit(self, batch: FlowBatch, labels=None) -> None:
        """Train or initialize the specific detector model."""
        pass

    @abstractmethod
    def _score(self, batch: FlowBatch) -> np.ndarray:
        """Calculate anomaly probability (0.0 to 1.0) for each network flow."""
        pass

    @abstractmethod
    def _attack_type(self, batch: FlowBatch) -> list[str]:
        """Predict the attack label (e.g. 'DoS', 'PortScan', 'BENIGN') for each flow."""
        pass

    # Template Methods: Common validation and execution logic
    def fit(self, batch: FlowBatch, labels=None) -> None:
        """Public fit method: fits the detector and marks it as ready."""
        self._fit(batch, labels=labels)
        self._is_fitted = True

    def score(self, batch: FlowBatch) -> np.ndarray:
        """Public score method: validates fitting and clips scores between 0.0 and 1.0."""
        if not self._is_fitted:
            raise NotFittedError(f"Detector '{self._name}' is not fitted yet.")
        raw_scores = self._score(batch)
        return np.clip(np.asarray(raw_scores, dtype=float), 0.0, 1.0)

    def attack_type(self, batch: FlowBatch) -> list[str]:
        """Public attack_type method: validates fitting and returns predicted labels."""
        if not self._is_fitted:
            raise NotFittedError(f"Detector '{self._name}' is not fitted yet.")
        return self._attack_type(batch)

    def predict(self, batch: FlowBatch, threshold: float = 0.5) -> np.ndarray:
        """Returns binary predictions: 1 for attack (score >= threshold), 0 for benign."""
        return (self.score(batch) >= threshold).astype(int)

    def explain(self, row) -> list[str]:
        """Optional hook for explainability: returns reasons why an alert triggered."""
        return []

    def __repr__(self) -> str:
        """String representation of the detector object."""
        return f"{self.__class__.__name__}(name='{self._name}', fitted={self._is_fitted})"

