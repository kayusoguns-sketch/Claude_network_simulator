import socket
import threading
from typing import Optional, List, Dict
from concurrent.futures import ThreadPoolExecutor, as_completed

from modules.base_module import BaseModule, ModuleResult, TechniqueResult
from utils.network import is_port_open, get_banner

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                 3306, 3389, 5900, 8080, 8443]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


class PortScanner(BaseModule):
    name = "port_scanner"
    description = "TCP connect scan to enumerate open ports on target host"
    technique_id = "T1046"
    tactic = "Reconnaissance"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        if not target:
            return self._make_result(
                TechniqueResult.FAILURE, "No target specified"
            )

        self._start_timer()
        ports: List[int] = kwargs.get("ports", DEFAULT_PORTS)
        timeout: float = float(self.config.get("timeout", 1.0))
        max_threads: int = int(self.config.get("max_threads", 50))
        open_ports: Dict[int, str] = {}

        def probe(port: int):
            if is_port_open(target, port, timeout):
                banner = get_banner(target, port, timeout)
                svc = SERVICE_MAP.get(port, "unknown")
                return port, svc, banner
            return None

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(probe, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    port, svc, banner = result
                    open_ports[port] = {"service": svc, "banner": banner[:80] if banner else ""}

        details = (
            f"Scanned {len(ports)} ports on {target}, found {len(open_ports)} open"
        )
        status = TechniqueResult.SUCCESS if open_ports else TechniqueResult.PARTIAL

        return self._make_result(
            status,
            details,
            artifacts={"target": target, "open_ports": open_ports, "scanned_count": len(ports)},
        )
