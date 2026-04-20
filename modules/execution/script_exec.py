import subprocess
import tempfile
import os
import platform
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

# Benign scripts that mimic attacker scripting patterns
LINUX_SCRIPT = """#!/bin/bash
# Simulate attacker recon script (BENIGN - for EDR testing)
echo "[sim] Starting recon..."
id
hostname
uname -r
cat /etc/os-release | head -5
ps aux | head -10
netstat -an 2>/dev/null | head -10 || ss -an | head -10
echo "[sim] Recon complete"
"""

WINDOWS_SCRIPT = """@echo off
REM Simulate attacker recon script (BENIGN - for EDR testing)
echo [sim] Starting recon...
whoami
hostname
ver
ipconfig /all
netstat -an
echo [sim] Recon complete
"""


class ScriptExecutor(BaseModule):
    name = "script_exec"
    description = "Write and execute a reconnaissance script mimicking attacker tooling (T1059.004)"
    technique_id = "T1059.004"
    tactic = "Execution"
    requires_root = False

    def __init__(self, config=None):
        super().__init__(config)
        self._script_path: Optional[str] = None

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        is_windows = platform.system() == "Windows"
        suffix = ".bat" if is_windows else ".sh"
        script_content = WINDOWS_SCRIPT if is_windows else LINUX_SCRIPT

        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=suffix, delete=False, prefix="sim_recon_"
            ) as f:
                f.write(script_content)
                self._script_path = f.name

            os.chmod(self._script_path, 0o755)

            if is_windows:
                cmd = ["cmd.exe", "/c", self._script_path]
            else:
                cmd = ["/bin/bash", self._script_path]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            output = result.stdout.strip()

            return self._make_result(
                TechniqueResult.SUCCESS if result.returncode == 0 else TechniqueResult.FAILURE,
                f"Dropped and executed recon script at {self._script_path}",
                artifacts={
                    "script_path": self._script_path,
                    "script_size_bytes": len(script_content),
                    "output_preview": output[:300],
                    "return_code": result.returncode,
                },
            )
        except subprocess.TimeoutExpired:
            return self._make_result(TechniqueResult.FAILURE, "Script execution timed out")
        except Exception as e:
            return self._make_result(TechniqueResult.FAILURE, str(e))

    def cleanup(self):
        if self._script_path and os.path.exists(self._script_path):
            os.remove(self._script_path)
            self._script_path = None
