import os
import platform
import tempfile
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

MARKER = "# EDR_SIM_PERSISTENCE_TEST"
PAYLOAD_LINE = f'alias ls="ls --color=auto"  {MARKER}'

WINDOWS_REG_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
WINDOWS_VALUE_NAME = "SimBeacon"


class StartupScriptPersistence(BaseModule):
    name = "startup_script"
    description = "Simulate persistence via shell profile modification (T1546.004)"
    technique_id = "T1546.004"
    tactic = "Persistence"
    requires_root = False

    def __init__(self, config=None):
        super().__init__(config)
        self._modified_file: Optional[str] = None

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()

        if platform.system() == "Windows":
            return self._windows_registry_run()

        return self._linux_bashrc()

    def _linux_bashrc(self) -> ModuleResult:
        bashrc = os.path.expanduser("~/.bashrc")
        try:
            existing = ""
            if os.path.exists(bashrc):
                with open(bashrc, "r") as f:
                    existing = f.read()

            if MARKER in existing:
                return self._make_result(
                    TechniqueResult.PARTIAL,
                    "Simulated persistence entry already present in ~/.bashrc",
                )

            with open(bashrc, "a") as f:
                f.write(f"\n{PAYLOAD_LINE}\n")

            self._modified_file = bashrc
            return self._make_result(
                TechniqueResult.SUCCESS,
                f"Appended simulated persistence entry to {bashrc}",
                artifacts={"file": bashrc, "injected_line": PAYLOAD_LINE},
            )
        except Exception as e:
            return self._make_result(TechniqueResult.FAILURE, str(e))

    def _windows_registry_run(self) -> ModuleResult:
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0,
                winreg.KEY_SET_VALUE,
            )
            winreg.SetValueEx(key, WINDOWS_VALUE_NAME, 0, winreg.REG_SZ, "cmd.exe /c echo sim")
            winreg.CloseKey(key)
            return self._make_result(
                TechniqueResult.SUCCESS,
                f"Set Registry Run key: {WINDOWS_REG_KEY}\\{WINDOWS_VALUE_NAME}",
                artifacts={"registry_key": WINDOWS_REG_KEY, "value_name": WINDOWS_VALUE_NAME},
            )
        except ImportError:
            return self._make_result(TechniqueResult.FAILURE, "winreg not available")
        except Exception as e:
            return self._make_result(TechniqueResult.FAILURE, str(e))

    def cleanup(self):
        if self._modified_file and os.path.exists(self._modified_file):
            with open(self._modified_file, "r") as f:
                content = f.read()
            cleaned = "\n".join(
                line for line in content.splitlines() if MARKER not in line
            )
            with open(self._modified_file, "w") as f:
                f.write(cleaned)
            self._modified_file = None
