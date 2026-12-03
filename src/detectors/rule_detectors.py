"""
Rule-Based Detectors Module
---------------------------
Implements heuristic, signature-based cyberattack detection.

OOP Concepts demonstrated:
  1. Multilevel Inheritance: BaseDetector -> RuleBasedDetector -> DoSDetector / PortScanDetector / BruteForceDetector
  2. Method Overriding (Polymorphism): Each child class overrides _score(), _attack_type(), and explain()
  3. Super(): Calls the parent constructor to initialize shared state
"""

import numpy as np
import config
from src.core.types import FlowBatch
from src.detectors.base import BaseDetector


class RuleBasedDetector(BaseDetector):
    """
    Intermediate base class for rule-based detectors.
    Unlike ML models, rule-based detectors don't require training data to be fitted.
    """

    def __init__(self, name: str):
        super().__init__(name=name)
        # Rule detectors are immediately ready to evaluate traffic
        self._is_fitted = True

    def _fit(self, batch: FlowBatch, labels=None) -> None:
        """No training phase needed for heuristic rules."""
        pass


class DoSDetector(RuleBasedDetector):
    """
    Denial of Service (DoS) Detector.
    Rule: Flags traffic if the packet transmission rate (Flow Packets/s) is abnormally high.
    """

    def __init__(self):
        super().__init__(name="DoSDetector")

    def _score(self, batch: FlowBatch) -> np.ndarray:
        if "Flow Packets/s" not in batch.raw.columns:
            return np.zeros(len(batch.raw), dtype=float)
        # Check if flow packet rate exceeds threshold
        is_attack = batch.raw["Flow Packets/s"] > config.DOS_FLOW_PACKETS_THRESHOLD
        return is_attack.astype(float).to_numpy()

    def _attack_type(self, batch: FlowBatch) -> list[str]:
        scores = self._score(batch)
        return ["DoS" if s >= 0.5 else "BENIGN" for s in scores]

    def explain(self, row) -> list[str]:
        rate = float(row.get("Flow Packets/s", 0.0))
        if rate > config.DOS_FLOW_PACKETS_THRESHOLD:
            return [f"High packet rate: {rate:.1f} pkts/s exceeds threshold {config.DOS_FLOW_PACKETS_THRESHOLD}"]
        return []


class PortScanDetector(RuleBasedDetector):
    """
    Port Scan Detector.
    Rule: Flags reconnaissance scanning when SYN flags are high but forward packets are low.
    """

    def __init__(self):
        super().__init__(name="PortScanDetector")

    def _score(self, batch: FlowBatch) -> np.ndarray:
        has_fwd = "Total Fwd Packets" in batch.raw.columns
        has_syn = "SYN Flag Count" in batch.raw.columns
        if not (has_fwd and has_syn):
            return np.zeros(len(batch.raw), dtype=float)

        # Port scan signature: few packets sent per flow, but SYN flag is repeatedly set
        is_attack = (
            (batch.raw["Total Fwd Packets"] <= config.PORT_SCAN_MAX_FWD_PACKETS)
            & (batch.raw["SYN Flag Count"] >= config.PORT_SCAN_MIN_SYN_FLAGS)
        )
        return is_attack.astype(float).to_numpy()

    def _attack_type(self, batch: FlowBatch) -> list[str]:
        scores = self._score(batch)
        return ["PortScan" if s >= 0.5 else "BENIGN" for s in scores]

    def explain(self, row) -> list[str]:
        fwd = float(row.get("Total Fwd Packets", 0.0))
        syn = float(row.get("SYN Flag Count", 0.0))
        if fwd <= config.PORT_SCAN_MAX_FWD_PACKETS and syn >= config.PORT_SCAN_MIN_SYN_FLAGS:
            return [f"Port scan signature: SYN flags ({int(syn)}) with low packet count ({int(fwd)})"]
        return []


class BruteForceDetector(RuleBasedDetector):
    """
    Brute Force Detector.
    Rule: Flags repeated authentication requests on administrative ports (SSH=22, FTP=21).
    """

    def __init__(self):
        super().__init__(name="BruteForceDetector")

    def _score(self, batch: FlowBatch) -> np.ndarray:
        has_port = "Destination Port" in batch.raw.columns
        has_fwd = "Total Fwd Packets" in batch.raw.columns
        if not (has_port and has_fwd):
            return np.zeros(len(batch.raw), dtype=float)

        is_admin_port = batch.raw["Destination Port"].astype(int).isin(config.BRUTE_FORCE_PORTS)
        has_many_packets = batch.raw["Total Fwd Packets"] > config.BRUTE_FORCE_MIN_FWD_PACKETS
        is_attack = is_admin_port & has_many_packets
        return is_attack.astype(float).to_numpy()

    def _attack_type(self, batch: FlowBatch) -> list[str]:
        scores = self._score(batch)
        return ["BruteForce" if s >= 0.5 else "BENIGN" for s in scores]

    def explain(self, row) -> list[str]:
        port = int(row.get("Destination Port", 0))
        fwd = float(row.get("Total Fwd Packets", 0.0))
        if port in config.BRUTE_FORCE_PORTS and fwd > config.BRUTE_FORCE_MIN_FWD_PACKETS:
            return [f"Brute force signature: Targeted service port {port} with {int(fwd)} forward packets"]
        return []

