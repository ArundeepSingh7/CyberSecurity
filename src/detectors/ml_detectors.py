"""
Machine Learning Detectors Module
---------------------------------
Implements AI/ML threat detectors using a shared MLDetector base class.

OOP Hierarchy:
  BaseDetector (ABC)
    └── MLDetector (shared fit, predict_proba scoring, and SHAP explanation)
          ├── RandomForestDetector
          └── XGBoostDetector
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier
import config
from src.core.types import FlowBatch
from src.detectors.base import BaseDetector


class MLDetector(BaseDetector):
    """Shared base class for scikit-learn / XGBoost multi-class detectors."""

    def __init__(self, name: str, model, use_sample_weights: bool = False):
        super().__init__(name=name)
        self._model = model
        self._classes = config.ATTACK_CLASSES
        self._feature_names: list[str] = []
        self._explainer = None
        self._use_sample_weights = use_sample_weights

    def _fit(self, batch: FlowBatch, labels=None) -> None:
        """Encode attack labels and fit the underlying classifier."""
        if labels is None:
            raise ValueError("Training requires class labels.")
        self._feature_names = list(batch.feature_names)
        y_encoded = np.array([self._classes.index(str(lbl)) for lbl in labels])
        if self._use_sample_weights:
            weights = compute_sample_weight("balanced", y_encoded)
            self._model.fit(batch.scaled, y_encoded, sample_weight=weights)
        else:
            self._model.fit(batch.scaled, y_encoded)

    def _score(self, batch: FlowBatch) -> np.ndarray:
        """Return attack confidence defined as 1 - P(BENIGN)."""
        probs = self._model.predict_proba(batch.scaled)
        class_list = list(getattr(self._model, "classes_", range(probs.shape[1])))
        if 0 not in class_list:
            return np.ones(len(batch.scaled), dtype=float)
        benign_col = class_list.index(0)
        return 1.0 - probs[:, benign_col]

    def _attack_type(self, batch: FlowBatch) -> list[str]:
        """Return 'BENIGN' below threshold, or the most likely attack class."""
        probs = self._model.predict_proba(batch.scaled)
        scores = self._score(batch)
        class_list = list(getattr(self._model, "classes_", range(probs.shape[1])))
        attack_cols = [idx for idx, cls_id in enumerate(class_list) if cls_id != 0]

        predictions: list[str] = []
        for i, row in enumerate(probs):
            if scores[i] < 0.35 or not attack_cols:
                predictions.append("BENIGN")
                continue
            best_col = attack_cols[int(np.argmax(row[attack_cols]))]
            predictions.append(self._classes[class_list[best_col]])
        return predictions

    def explain(self, row) -> list[str]:
        """Return top 3 contributing features via SHAP (with importance fallback)."""
        row_dict = row.to_dict() if isinstance(row, pd.Series) else row
        if not self._feature_names:
            return []

        try:
            import shap

            if self._explainer is None:
                self._explainer = shap.TreeExplainer(self._model)

            features = [float(row_dict.get(k, 0.0)) for k in self._feature_names]
            shap_values = self._explainer.shap_values(np.array(features).reshape(1, -1))
            vals = (
                shap_values[1][0]
                if isinstance(shap_values, list) and len(shap_values) > 1
                else (shap_values[0] if len(shap_values.shape) == 2 else shap_values[0, :, 1])
            )
            top_idx = np.argsort(np.abs(vals))[-3:][::-1]
            return [f"{self._feature_names[i]} ({vals[i]:+.2f})" for i in top_idx]
        except Exception:
            if hasattr(self._model, "feature_importances_"):
                importances = self._model.feature_importances_
                top_idx = np.argsort(importances)[-3:][::-1]
                return [
                    f"{self._feature_names[i]}: {float(row_dict.get(self._feature_names[i], 0.0)):.1f}"
                    for i in top_idx
                ]
            return []


class RandomForestDetector(MLDetector):
    """Multi-class Random Forest threat detector."""

    def __init__(self, **params):
        rf_kwargs = {
            "n_estimators": 200,
            "class_weight": "balanced",
            "n_jobs": -1,
            "random_state": config.RANDOM_SEED,
        }
        rf_kwargs.update(params)
        super().__init__(
            name="RandomForest",
            model=RandomForestClassifier(**rf_kwargs),
            use_sample_weights=False,
        )


class XGBoostDetector(MLDetector):
    """Multi-class XGBoost threat detector."""

    def __init__(self, **params):
        xgb_kwargs = {
            "objective": "multi:softprob",
            "num_class": len(config.ATTACK_CLASSES),
            "n_estimators": 300,
            "max_depth": 8,
            "tree_method": "hist",
            "random_state": config.RANDOM_SEED,
        }
        xgb_kwargs.update(params)
        super().__init__(
            name="XGBoost",
            model=XGBClassifier(**xgb_kwargs),
            use_sample_weights=True,
        )
