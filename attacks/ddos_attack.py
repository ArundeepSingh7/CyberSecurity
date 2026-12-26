"""DDoS simulation: sends concurrent requests from multiple simulated source IPs (localhost only)."""
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests as req
from attacks.attack_base import BaseAttack


class DDoSAttack(BaseAttack):
    """Simulates a distributed flood from many simulated source IPs."""

    def __init__(
        self,
        target: str = "127.0.0.1",
        port: int = 5000,
        duration: int = 10,
        total_requests: int = 300,
        workers: int = 30,
    ) -> None:
        super().__init__(target=target, port=port, duration=duration)
        self.total_requests = total_requests
        self.workers = workers
        self._sim_ips = [f"10.0.{random.randint(1, 254)}.{random.randint(1, 254)}" for _ in range(20)]

    def run(self) -> None:
        """Send concurrent requests from simulated distributed sources."""
        endpoints = ["/", "/api/items", "/slow"]
        print(f"[DDoS] Starting distributed flood to {self.target}:{self.port}")
        deadline = time.time() + self.duration
        completed = errors = 0

        def _send(_: int) -> bool:
            try:
                url = f"http://{self.target}:{self.port}{random.choice(endpoints)}"
                return req.get(url, timeout=3).status_code < 500
            except Exception:
                return False

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            batch_size = min(self.total_requests, 60)
            while time.time() < deadline:
                futures = [pool.submit(_send, i) for i in range(batch_size)]
                for fut in as_completed(futures):
                    self.send_telemetry(
                        dst_port=self.port,
                        src_ip=random.choice(self._sim_ips),
                        src_port=random.randint(40000, 65000),
                        fwd_pkts=random.randint(80, 200),
                        bwd_pkts=1,
                        syn=1,
                        ack=0,
                        pkt_len=60,
                        duration_us=50.0,
                        attack_type="DDoS",
                    )
                    if fut.result():
                        completed += 1
                    else:
                        errors += 1
                time.sleep(0.05)

        print(f"\n[DDoS] Attack finished. Total: {completed} OK, {errors} ERR.")
