import os
import glob
import tempfile
import shutil
import platform
from typing import Optional, List, Dict

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

SENSITIVE_PATTERNS_LINUX = [
    os.path.expanduser("~/.ssh/*"),
    os.path.expanduser("~/.aws/credentials"),
    os.path.expanduser("~/.gnupg/secring.gpg"),
    os.path.expanduser("~/Documents/*.pdf"),
    os.path.expanduser("~/Desktop/*.docx"),
    "/etc/hosts",
    "/etc/passwd",
]

SENSITIVE_PATTERNS_WINDOWS = [
    os.path.expandvars(r"%USERPROFILE%\Documents\*.docx"),
    os.path.expandvars(r"%USERPROFILE%\.ssh\*"),
    os.path.expandvars(r"%APPDATA%\Microsoft\Credentials\*"),
]

STAGING_DIR_PREFIX = "sim_stage_"


class FileStaging(BaseModule):
    name = "file_staging"
    description = "Simulate sensitive file discovery and staging for exfil (T1074.001)"
    technique_id = "T1074.001"
    tactic = "Collection"
    requires_root = False

    def __init__(self, config=None):
        super().__init__(config)
        self._staging_dir: Optional[str] = None

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        patterns = (
            SENSITIVE_PATTERNS_WINDOWS
            if platform.system() == "Windows"
            else SENSITIVE_PATTERNS_LINUX
        )

        discovered: List[Dict] = []
        for pattern in patterns:
            try:
                matches = glob.glob(pattern, recursive=False)
                for path in matches:
                    try:
                        stat = os.stat(path)
                        discovered.append({
                            "path": path,
                            "size_bytes": stat.st_size,
                            "pattern": pattern,
                        })
                    except Exception:
                        pass
            except Exception:
                pass

        # Create a simulated staging directory
        staging_dir = tempfile.mkdtemp(prefix=STAGING_DIR_PREFIX)
        self._staging_dir = staging_dir

        staged = []
        for item in discovered[:5]:  # stage at most 5 files
            try:
                dest = os.path.join(staging_dir, os.path.basename(item["path"]))
                shutil.copy2(item["path"], dest)
                staged.append(dest)
            except Exception:
                pass

        return self._make_result(
            TechniqueResult.SUCCESS if discovered else TechniqueResult.PARTIAL,
            f"Discovered {len(discovered)} sensitive files, staged {len(staged)} in {staging_dir}",
            artifacts={
                "discovered_files": discovered,
                "staged_count": len(staged),
                "staging_dir": staging_dir,
            },
        )

    def cleanup(self):
        if self._staging_dir and os.path.exists(self._staging_dir):
            shutil.rmtree(self._staging_dir, ignore_errors=True)
            self._staging_dir = None
