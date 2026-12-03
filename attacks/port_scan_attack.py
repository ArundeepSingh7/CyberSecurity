"""Port scan simulation using plain Python sockets (localhost only)."""
import socket
import time
from attacks.attack_base import BaseAttack

_SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
               3306, 3389, 5000, 5432, 8080, 8443, 9200, 27017]


class PortScanAttack(BaseAttack):
    """Simulates a port scan by probing common ports with short-timeout sockets."""

    def run(self) -> None:
        """Scan ports in a loop for `duration` seconds."""
        print(f"[PortScan] Starting scan on {self.target} for {self.duration}s")
        start = time.time()
        iteration = 0
        while time.time() - start < self.duration:
            iteration += 1
            print(f"\n[PortScan] Sweep #{iteration}")
            for p in _SCAN_PORTS:
                status = "CLOSED"
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.15)
                        status = "OPEN" if s.connect_ex((self.target, p)) == 0 else "CLOSED"
                except OSError:
                    pass
                print(f"  Port {p:5d}: {status}")
                self.send_telemetry(
                    dst_port=p,
                    fwd_pkts=1,
                    syn=1,
                    duration_us=500.0,
                    pkt_len=40,
                    attack_type="PortScan",
                )
            time.sleep(0.5)
        print(f"\n[PortScan] Attack finished after {self.duration}s.")
