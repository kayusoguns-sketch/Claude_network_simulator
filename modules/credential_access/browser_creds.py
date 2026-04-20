import os
import platform
import glob
from typing import Optional, List, Dict

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

BROWSER_PATHS = {
    "linux": {
        "Chrome": [
            os.path.expanduser("~/.config/google-chrome/Default/Login Data"),
            os.path.expanduser("~/.config/google-chrome/Default/Cookies"),
        ],
        "Firefox": glob.glob(os.path.expanduser("~/.mozilla/firefox/*.default*/logins.json")),
        "Chromium": [
            os.path.expanduser("~/.config/chromium/Default/Login Data"),
        ],
    },
    "windows": {
        "Chrome": [
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data"),
        ],
        "Edge": [
            os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Login Data"),
        ],
        "Firefox": [],
    },
}

def _get_browser_targets() -> Dict[str, List[str]]:
    system = platform.system().lower()
    key = "windows" if system == "windows" else "linux"
    return BROWSER_PATHS.get(key, {})


class BrowserCredHarvest(BaseModule):
    name = "browser_creds"
    description = "Simulate browser credential file discovery (T1555.003)"
    technique_id = "T1555.003"
    tactic = "Credential Access"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        browser_targets = _get_browser_targets()
        findings: List[Dict] = []

        for browser, paths in browser_targets.items():
            for path in paths:
                if not path:
                    continue
                entry = {"browser": browser, "path": path, "exists": False, "size": 0}
                if os.path.exists(path):
                    entry["exists"] = True
                    try:
                        entry["size"] = os.path.getsize(path)
                    except Exception:
                        pass
                findings.append(entry)

        found_count = sum(1 for f in findings if f["exists"])
        return self._make_result(
            TechniqueResult.SUCCESS if found_count > 0 else TechniqueResult.PARTIAL,
            f"Surveyed {len(findings)} browser credential paths, {found_count} found",
            artifacts={"browser_credential_files": findings, "found_count": found_count},
        )
