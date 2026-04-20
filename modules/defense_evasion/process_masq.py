import subprocess
import platform
import os
import shutil
import tempfile
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

# Benign binaries that can be copied under suspicious names to test EDR name-based detection
MASQUERADE_TARGETS = [
    {"original": "ls", "fake_name": "svchost"},
    {"original": "cat", "fake_name": "lsass"},
    {"original": "echo", "fake_name": "csrss"},
]

WINDOWS_MASQUERADE_TARGETS = [
    {"original": "cmd.exe", "fake_name": "svchost32.exe"},
]


class ProcessMasquerading(BaseModule):
    name = "process_masq"
    description = "Copy benign binary under a suspicious name and execute it (T1036.005)"
    technique_id = "T1036.005"
    tactic = "Defense Evasion"
    requires_root = False

    def __init__(self, config=None):
        super().__init__(config)
        self._temp_files = []

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        is_windows = platform.system() == "Windows"
        targets = WINDOWS_MASQUERADE_TARGETS if is_windows else MASQUERADE_TARGETS

        results = []
        tmpdir = tempfile.mkdtemp(prefix="sim_masq_")

        for entry in targets:
            original_path = shutil.which(entry["original"])
            if not original_path:
                results.append({
                    "original": entry["original"],
                    "fake_name": entry["fake_name"],
                    "status": "original_not_found",
                })
                continue

            fake_path = os.path.join(tmpdir, entry["fake_name"])
            try:
                shutil.copy2(original_path, fake_path)
                os.chmod(fake_path, 0o755)
                self._temp_files.append(fake_path)

                proc = subprocess.run(
                    [fake_path] + (["--version"] if not is_windows else []),
                    capture_output=True, text=True, timeout=5
                )
                results.append({
                    "original": entry["original"],
                    "fake_name": entry["fake_name"],
                    "fake_path": fake_path,
                    "executed": True,
                    "return_code": proc.returncode,
                })
            except Exception as e:
                results.append({
                    "original": entry["original"],
                    "fake_name": entry["fake_name"],
                    "status": str(e),
                })

        self._temp_files.append(tmpdir)
        executed_count = sum(1 for r in results if r.get("executed"))

        return self._make_result(
            TechniqueResult.SUCCESS if executed_count > 0 else TechniqueResult.FAILURE,
            f"Masqueraded and executed {executed_count}/{len(targets)} processes under suspicious names",
            artifacts={"masquerade_results": results, "temp_dir": tmpdir},
        )

    def cleanup(self):
        import shutil as _shutil
        for path in self._temp_files:
            try:
                if os.path.isdir(path):
                    _shutil.rmtree(path, ignore_errors=True)
                elif os.path.exists(path):
                    os.remove(path)
            except Exception:
                pass
        self._temp_files.clear()
