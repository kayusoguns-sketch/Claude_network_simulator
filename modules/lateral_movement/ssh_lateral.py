import socket
import subprocess
import os
from typing import Optional, List, Dict

from modules.base_module import BaseModule, ModuleResult, TechniqueResult
from utils.network import is_port_open


class SSHLateralMovement(BaseModule):
    name = "ssh_lateral"
    description = "Simulate SSH-based lateral movement attempts (T1021.004)"
    technique_id = "T1021.004"
    tactic = "Lateral Movement"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        targets: List[str] = kwargs.get("targets", [])
        if target:
            targets.insert(0, target)
        if not targets:
            targets = ["127.0.0.1"]

        results: List[Dict] = []
        ssh_keys = self._discover_ssh_keys()

        for host in targets[:10]:  # cap at 10 hosts
            entry = {
                "host": host,
                "ssh_port_open": False,
                "key_auth_attempted": False,
                "connected": False,
            }

            if is_port_open(host, 22, timeout=1.5):
                entry["ssh_port_open"] = True

                if ssh_keys:
                    entry["key_auth_attempted"] = True
                    connected = self._try_ssh_connect(host, ssh_keys[0])
                    entry["connected"] = connected
                    entry["key_used"] = ssh_keys[0]

            results.append(entry)

        reachable = sum(1 for r in results if r["ssh_port_open"])
        connected = sum(1 for r in results if r["connected"])

        return self._make_result(
            TechniqueResult.SUCCESS if reachable > 0 else TechniqueResult.PARTIAL,
            f"Probed SSH on {len(targets)} hosts — {reachable} reachable, {connected} connected",
            artifacts={
                "targets_probed": results,
                "ssh_keys_found": ssh_keys,
            },
        )

    def _discover_ssh_keys(self) -> List[str]:
        key_paths = [
            os.path.expanduser("~/.ssh/id_rsa"),
            os.path.expanduser("~/.ssh/id_ed25519"),
            os.path.expanduser("~/.ssh/id_ecdsa"),
        ]
        return [p for p in key_paths if os.path.exists(p)]

    def _try_ssh_connect(self, host: str, key_path: str) -> bool:
        try:
            result = subprocess.run(
                [
                    "ssh",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "ConnectTimeout=3",
                    "-o", "BatchMode=yes",
                    "-i", key_path,
                    f"user@{host}",
                    "echo sim_ok",
                ],
                capture_output=True, text=True, timeout=5,
            )
            return "sim_ok" in result.stdout
        except Exception:
            return False
