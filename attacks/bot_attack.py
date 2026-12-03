"""Bot simulation: mimics C2 beaconing behaviour (localhost only)."""
import random
import time
import requests as req
from attacks.attack_base import BaseAttack


class BotAttack(BaseAttack):
    """Simulates bot/C2 beaconing with periodic jittered callbacks."""

    def __init__(self, target: str = "127.0.0.1", port: int = 5000, duration: int = 10) -> None:
        super().__init__(target=target, port=port, duration=duration)
        self._beacon_interval = 0.8
        self._jitter = 0.3

    def run(self) -> None:
        """Simulate periodic C2 beacons and command polling."""
        base_url = f"http://{self.target}:{self.port}"
        print(f"[Bot] Starting C2 beaconing simulation to {base_url}")
        deadline = time.time() + self.duration
        beacon_count = 0

        while time.time() < deadline:
            beacon_count += 1
            try:
                endpoint = random.choice(["/", "/api/items"])
                r = req.get(f"{base_url}{endpoint}", timeout=3, headers={"X-Bot-ID": f"bot-{beacon_count}"})
                self.send_telemetry(
                    dst_port=random.choice([443, 8443, 4444, 8080, 9090]),
                    src_ip="127.0.0.1",
                    src_port=random.randint(49152, 65535),
                    fwd_pkts=random.randint(2, 8),
                    bwd_pkts=random.randint(1, 4),
                    syn=1,
                    ack=1,
                    pkt_len=random.randint(64, 256),
                    duration_us=random.uniform(10000, 100000),
                    attack_type="Bot",
                )
                print(f"  [Beacon #{beacon_count:3d}] HTTP {r.status_code}")
            except Exception as exc:
                print(f"  [Beacon #{beacon_count:3d}] ERROR: {exc}")

            sleep_time = self._beacon_interval + random.uniform(-self._jitter, self._jitter)
            time.sleep(max(0.1, sleep_time))

        print(f"\n[Bot] Beaconing finished after {self.duration}s. {beacon_count} beacons sent.")
