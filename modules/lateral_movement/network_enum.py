import subprocess
import platform
import socket
import os
from typing import Optional, List, Dict

from modules.base_module import BaseModule, ModuleResult, TechniqueResult
from utils.network import get_local_ip, cidr_to_hosts, is_port_open


class NetworkEnumerator(BaseModule):
    name = "network_enum"
    description = "Enumerate local network topology and SMB shares (T1135 / T1016)"
    technique_id = "T1135"
    tactic = "Lateral Movement"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        local_ip = get_local_ip()
        subnet = kwargs.get("subnet", self._guess_subnet(local_ip))

        hosts = cidr_to_hosts(subnet)[:50]  # limit scan to 50 hosts
        live_hosts: List[Dict] = []

        for host in hosts:
            if is_port_open(host, 445, timeout=0.5) or is_port_open(host, 139, timeout=0.5):
                entry = {"ip": host, "smb_open": True, "shares": []}
                shares = self._enum_smb_shares(host)
                entry["shares"] = shares
                live_hosts.append(entry)

        routing = self._get_routing_info()

        return self._make_result(
            TechniqueResult.SUCCESS if live_hosts else TechniqueResult.PARTIAL,
            f"Scanned {len(hosts)} hosts in {subnet}, found {len(live_hosts)} with SMB",
            artifacts={
                "local_ip": local_ip,
                "subnet_scanned": subnet,
                "smb_hosts": live_hosts,
                "routing_table": routing,
            },
        )

    def _guess_subnet(self, ip: str) -> str:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return "127.0.0.0/24"

    def _enum_smb_shares(self, host: str) -> List[str]:
        shares = []
        try:
            if platform.system() != "Windows":
                result = subprocess.run(
                    ["smbclient", "-L", host, "-N"],
                    capture_output=True, text=True, timeout=5,
                )
                for line in result.stdout.splitlines():
                    if "Disk" in line or "IPC" in line:
                        share_name = line.split()[0].strip()
                        if share_name:
                            shares.append(share_name)
        except Exception:
            pass
        return shares

    def _get_routing_info(self) -> List[str]:
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["route", "print"], capture_output=True, text=True, timeout=5)
            else:
                result = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5)
            return result.stdout.strip().splitlines()[:20]
        except Exception:
            return []
