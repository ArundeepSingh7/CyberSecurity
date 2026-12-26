"""DoS simulation: sends rapid GET requests to /slow using a thread pool (localhost only)."""
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests as req
from attacks.attack_base import BaseAttack


class DoSAttack(BaseAttack):
    """Simulates a DoS by flooding the /slow endpoint with concurrent requests."""

    def __init__(
        self,
        target: str = "127.0.0.1",
        port: int = 5000,
        duration: int = 10,
        total_requests: int = 200,
        workers: int = 20,
    ) -> None:
        super().__init__(target=target, port=port, duration=duration)
        self.total_requests = total_requests
        self.workers = workers

    def run(self) -> None:
        """Send concurrent GET /slow requests and report telemetry."""
        url = f"http://{self.target}:{self.port}/slow"
        print(f"[DoS] Starting flood to {url} ({self.duration}s)")
        start = time.time()
        deadline = start + self.duration
        completed = errors = 0

        def _send(_: int) -> bool:
            try:
                return req.get(url, timeout=3).status_code < 500
            except Exception:
                return False

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            batch_size = min(self.total_requests, 50)
            while time.time() < deadline:
                futures = [pool.submit(_send, i) for i in range(batch_size)]
                for fut in as_completed(futures):
                    self.send_telemetry(
                        dst_port=self.port,
                        src_ip="127.0.0.1",
                        src_port=random.randint(40000, 65000),
                        fwd_pkts=random.randint(100, 300),
                        bwd_pkts=random.randint(0, 2),
                        syn=1,
                        ack=0,
                        pkt_len=60,
                        duration_us=random.uniform(50, 200),
                        attack_type="DoS",
                    )
                    if fut.result():
                        completed += 1
                    else:
                        errors += 1
                time.sleep(0.1)

        print(f"\n[DoS] Attack finished. Total: {completed} OK, {errors} ERR.")
