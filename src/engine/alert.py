"""
Security Alert Module
---------------------
Defines the Alert class used to store and format threat detection results.

OOP Concepts demonstrated:
  1. Class & Object: Alert blueprint for security incidents
  2. Encapsulation: Grouping alert data and methods together
  3. Factory Method Pattern: Alert.create() to build objects with calculated severity
  4. Special Methods (Dunder): __str__ for printing, __eq__ for comparison
"""

import config


class Alert:
    """Represents a security alert for suspicious network traffic."""

    def __init__(
        self,
        index: int,
        final_score: float,
        attack_type: str,
        reasons: list = None,
        severity: str = "LOW",
        detector_scores: dict = None,
    ):
        """Initialize alert attributes (Constructor)."""
        self.index = index
        self.final_score = final_score
        self.attack_type = attack_type
        self.reasons = reasons if reasons is not None else []
        self.severity = severity
        self.detector_scores = detector_scores if detector_scores is not None else {}

    @classmethod
    def create(
        cls,
        index: int,
        final_score: float,
        attack_type: str,
        reasons: list = None,
        detector_scores: dict = None,
    ):
        """
        Factory method: Creates an Alert and automatically calculates
        severity (HIGH, MEDIUM, LOW) based on the threat score.
        """
        score = float(final_score)

        # Determine severity level from score thresholds
        if score >= config.SEVERITY_HIGH_THRESHOLD:
            severity = "HIGH"
        elif score >= config.SEVERITY_MEDIUM_THRESHOLD:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return cls(
            index=index,
            final_score=round(score, 4),
            attack_type=attack_type,
            reasons=reasons or [],
            severity=severity,
            detector_scores=detector_scores or {},
        )

    def to_dict(self) -> dict:
        """Converts the Alert object into a standard dictionary (for JSON / API)."""
        return {
            "index": self.index,
            "final_score": self.final_score,
            "attack_type": self.attack_type,
            "reasons": self.reasons,
            "severity": self.severity,
            "detector_scores": self.detector_scores,
        }

    def __str__(self) -> str:
        """User-friendly text representation when printing an Alert."""
        reasons_text = "; ".join(self.reasons) if self.reasons else "None"
        return (
            f"[Alert {self.index}] {self.severity} - {self.attack_type} "
            f"(Score: {self.final_score:.2f}) Reasons: {reasons_text}"
        )

    def __eq__(self, other) -> bool:
        """Checks equality between two Alert objects."""
        if not isinstance(other, Alert):
            return False
        return (
            self.index == other.index
            and self.final_score == other.final_score
            and self.attack_type == other.attack_type
            and self.reasons == other.reasons
            and self.severity == other.severity
            and self.detector_scores == other.detector_scores
        )

