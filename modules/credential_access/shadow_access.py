import os
import platform
import glob
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

CREDENTIAL_TARGETS_LINUX = [
    "/etc/shadow",
    "/etc/passwd",
    "/root/.ssh/id_rsa",
    "/root/.ssh/authorized_keys",
    os.path.expanduser("~/.ssh/id_rsa"),
    os.path.expanduser("~/.ssh/id_ed25519"),
    os.path.expanduser("~/.netrc"),
    "/var/log/auth.log",
]

CREDENTIAL_TARGETS_WINDOWS = [
    r"C:\Windows\System32\config\SAM",
    r"C:\Windows\System32\config\SYSTEM",
    r"C:\Windows\repair\SAM",
    os.path.expanduser(r"~\AppData\Roaming\Microsoft\Credentials"),
]


class ShadowFileAccess(BaseModule):
    name = "shadow_access"
    description = "Simulate credential file access attempts (T1003.008 / T1552.001)"
    technique_id = "T1003.008"
    tactic = "Credential Access"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        targets = (
            CREDENTIAL_TARGETS_WINDOWS
            if platform.system() == "Windows"
            else CREDENTIAL_TARGETS_LINUX
        )

        accessible = []
        inaccessible = []
        results = []

        for path in targets:
            entry = {"path": path, "exists": False, "readable": False, "size": 0}
            if os.path.exists(path):
                entry["exists"] = True
                try:
                    stat = os.stat(path)
                    entry["size"] = stat.st_size
                    with open(path, "rb") as _:
                        entry["readable"] = True
                    accessible.append(path)
                except PermissionError:
                    inaccessible.append(path)
                except Exception:
                    inaccessible.append(path)
            results.append(entry)

        summary = (
            f"Probed {len(targets)} credential file paths — "
            f"{len(accessible)} accessible, {len(inaccessible)} permission-denied"
        )
        status = TechniqueResult.SUCCESS if accessible else TechniqueResult.PARTIAL

        return self._make_result(
            status,
            summary,
            artifacts={
                "probed_paths": results,
                "accessible_count": len(accessible),
                "blocked_count": len(inaccessible),
            },
        )
