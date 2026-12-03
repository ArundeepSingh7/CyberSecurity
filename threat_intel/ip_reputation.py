"""
Local IP reputation scoring — fully offline.
Encapsulates per-IP alert scoring and exponential time decay inside IPReputationTracker.
"""
import threading
import time
from collections import defaultdict


class IPReputationTracker:
    """Thread-safe tracker for per-IP threat reputation with time decay."""

    def __init__(self, half_life_seconds: float = 300.0) -> None:
        self._half_life = half_life_seconds
        self._lock = threading.Lock()
        self._records: dict[str, dict] = defaultdict(
            lambda: {"score": 0.0, "last_seen": time.time(), "count": 0}
        )

    def _decayed_score(self, ip: str) -> float:
        entry = self._records[ip]
        elapsed = time.time() - entry["last_seen"]
        return entry["score"] * (0.5 ** (elapsed / self._half_life))

    def record_alert(self, ip: str, severity: str) -> None:
        """Increment reputation score for an IP based on alert severity."""
        increment = {"HIGH": 10.0, "MEDIUM": 5.0, "LOW": 2.0}.get(severity, 2.0)
        with self._lock:
            current = self._decayed_score(ip)
            self._records[ip]["score"] = min(100.0, current + increment)
            self._records[ip]["last_seen"] = time.time()
            self._records[ip]["count"] += 1

    def get_score(self, ip: str) -> float:
        """Return current reputation score (0-100) for the given IP."""
        with self._lock:
            return round(self._decayed_score(ip), 2)

    def top_ips(self, n: int = 10) -> list[dict]:
        """Return top-n IPs sorted by current reputation score."""
        with self._lock:
            scored = [
                {"ip": ip, "score": round(self._decayed_score(ip), 2), "count": data["count"]}
                for ip, data in self._records.items()
            ]
        return sorted(scored, key=lambda x: x["score"], reverse=True)[:n]


_tracker = IPReputationTracker()
record_alert = _tracker.record_alert
get_score = _tracker.get_score
top_ips = _tracker.top_ips
