import socket
import subprocess
import platform
from typing import Optional, Dict, List

from modules.base_module import BaseModule, ModuleResult, TechniqueResult


class ServiceEnumerator(BaseModule):
    name = "service_enum"
    description = "Enumerate running services and processes on local/remote host"
    technique_id = "T1007"
    tactic = "Discovery"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        is_local = not target or target in ("localhost", "127.0.0.1")

        if is_local:
            return self._enumerate_local()
        return self._enumerate_remote(target)

    def _enumerate_local(self) -> ModuleResult:
        services: List[Dict] = []
        try:
            import psutil
            for proc in psutil.process_iter(["pid", "name", "username", "cmdline"]):
                try:
                    info = proc.info
                    services.append({
                        "pid": info["pid"],
                        "name": info["name"],
                        "user": info.get("username", ""),
                        "cmdline": " ".join(info.get("cmdline") or [])[:120],
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except ImportError:
            return self._make_result(
                TechniqueResult.FAILURE, "psutil not available"
            )

        return self._make_result(
            TechniqueResult.SUCCESS,
            f"Enumerated {len(services)} processes on local host",
            artifacts={"host": "localhost", "process_count": len(services), "processes": services[:50]},
        )

    def _enumerate_remote(self, target: str) -> ModuleResult:
        # Simulate remote service query via banner grabbing common mgmt ports
        mgmt_ports = [22, 135, 445, 5985, 5986]
        found: Dict[int, str] = {}
        for port in mgmt_ports:
            try:
                with socket.create_connection((target, port), timeout=1.5) as s:
                    found[port] = "open"
            except Exception:
                pass

        return self._make_result(
            TechniqueResult.SUCCESS if found else TechniqueResult.PARTIAL,
            f"Probed management ports on {target}, {len(found)} reachable",
            artifacts={"target": target, "reachable_mgmt_ports": found},
        )
