"""
Base Attack Module (Educational / Localhost Only)
-------------------------------------------------
Defines the abstract base class for all simulated attack traffic generators.

OOP Concepts demonstrated:
  1. Abstraction (ABC): BaseAttack defines the abstract `run()` contract
  2. Encapsulation: Safety guard `_check_target()` prevents running on non-localhost targets
  3. Inheritance & Code Reuse: `send_telemetry()` is inherited by all attack subclasses
"""
from abc import ABC, abstractmethod
import json
import sys
import threading
import urllib.request


class BaseAttack(ABC):
    """Abstract base for all traffic-pattern attack simulations."""

    TELEMETRY_URL = "http://127.0.0.1:8000/live/ingest"

    def __init__(self, target: str = "127.0.0.1", port: int = 5000, duration: int = 10) -> None:
        self.target = target
        self.port = port
        self.duration = duration
        self._check_target()

    def _check_target(self) -> None:
        """Safety guard: refuse to run against any non-localhost target."""
        if self.target not in {"127.0.0.1", "localhost", "::1"}:
            print(
                f"[SAFETY] Target '{self.target}' is NOT localhost. "
                "This tool is for educational use against your own "
                "local test environment ONLY. Exiting."
            )
            sys.exit(1)

    def send_telemetry(self, **fields) -> None:
        """Send non-blocking flow telemetry to the IDS backend (inherited helper)."""
        def _post() -> None:
            try:
                payload = json.dumps(fields).encode("utf-8")
                req = urllib.request.Request(
                    self.TELEMETRY_URL,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=0.5)
            except Exception:
                pass

        threading.Thread(target=_post, daemon=True).start()

    @abstractmethod
    def run(self) -> None:
        """Execute the simulated attack pattern."""

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(target={self.target}, port={self.port}, duration={self.duration}s)"
