import os
import platform
import subprocess
from typing import Optional, List, Dict

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

LOG_PATHS_LINUX = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/secure",
    "/var/log/wtmp",
    "/var/log/lastlog",
    "/var/log/faillog",
    os.path.expanduser("~/.bash_history"),
]

LOG_PATHS_WINDOWS = [
    r"C:\Windows\System32\winevt\Logs\Security.evtx",
    r"C:\Windows\System32\winevt\Logs\System.evtx",
    r"C:\Windows\System32\winevt\Logs\Application.evtx",
]


class LogClearingSimulator(BaseModule):
    name = "log_clearing"
    description = "Simulate log enumeration and clearing (T1070.001 / T1070.003)"
    technique_id = "T1070.003"
    tactic = "Defense Evasion"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        simulate_clear: bool = kwargs.get("simulate_clear", False)

        paths = (
            LOG_PATHS_WINDOWS
            if platform.system() == "Windows"
            else LOG_PATHS_LINUX
        )

        survey: List[Dict] = []
        for path in paths:
            entry = {"path": path, "exists": False, "readable": False, "size_bytes": 0}
            if os.path.exists(path):
                entry["exists"] = True
                try:
                    entry["size_bytes"] = os.path.getsize(path)
                    with open(path, "rb") as _:
                        entry["readable"] = True
                except PermissionError:
                    entry["readable"] = False
            survey.append(entry)

        accessible = [e for e in survey if e["readable"]]

        # Simulate shell history clearing (safe — only affects current shell session)
        history_action = "not attempted"
        if simulate_clear and platform.system() != "Windows":
            try:
                result = subprocess.run(
                    ["bash", "-c", "history -c 2>/dev/null; echo ok"],
                    capture_output=True, text=True, timeout=3,
                )
                history_action = "shell history cleared in subprocess" if result.returncode == 0 else "failed"
            except Exception as e:
                history_action = f"error: {e}"

        return self._make_result(
            TechniqueResult.SUCCESS,
            f"Surveyed {len(paths)} log file paths, {len(accessible)} accessible. History clear: {history_action}",
            artifacts={
                "log_files": survey,
                "accessible_count": len(accessible),
                "simulate_clear": simulate_clear,
                "history_action": history_action,
            },
        )
