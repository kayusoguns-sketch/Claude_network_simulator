import subprocess
import platform
import tempfile
import os
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

CRON_MARKER = "# EDR_SIM_TEST_MARKER"
FAKE_CRON_JOB = f"*/5 * * * * /tmp/sim_beacon.sh {CRON_MARKER}"


class CronPersistence(BaseModule):
    name = "cron_persistence"
    description = "Add simulated persistence via crontab (T1053.003)"
    technique_id = "T1053.003"
    tactic = "Persistence"
    requires_root = False

    def __init__(self, config=None):
        super().__init__(config)
        self._injected = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        if platform.system() == "Windows":
            return self._make_result(
                TechniqueResult.SKIPPED, "Cron not available on Windows; use scheduled_task module"
            )

        self._start_timer()
        try:
            # Read current crontab
            current = subprocess.run(
                ["crontab", "-l"], capture_output=True, text=True
            )
            existing = current.stdout if current.returncode == 0 else ""

            if CRON_MARKER in existing:
                return self._make_result(
                    TechniqueResult.PARTIAL,
                    "Simulated cron entry already present (previous run not cleaned up)",
                )

            new_crontab = existing.rstrip("\n") + "\n" + FAKE_CRON_JOB + "\n"

            proc = subprocess.run(
                ["crontab", "-"],
                input=new_crontab,
                capture_output=True,
                text=True,
            )

            if proc.returncode == 0:
                self._injected = True
                return self._make_result(
                    TechniqueResult.SUCCESS,
                    f"Injected simulated persistence cron job (auto-cleanup will remove it)",
                    artifacts={"cron_entry": FAKE_CRON_JOB},
                )
            else:
                return self._make_result(
                    TechniqueResult.FAILURE,
                    f"crontab write failed: {proc.stderr.strip()}",
                )
        except FileNotFoundError:
            return self._make_result(TechniqueResult.FAILURE, "crontab binary not found")
        except Exception as e:
            return self._make_result(TechniqueResult.FAILURE, str(e))

    def cleanup(self):
        if not self._injected:
            return
        try:
            current = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
            if current.returncode != 0:
                return
            cleaned = "\n".join(
                line for line in current.stdout.splitlines()
                if CRON_MARKER not in line
            ) + "\n"
            subprocess.run(["crontab", "-"], input=cleaned, capture_output=True)
            self._injected = False
        except Exception:
            pass
