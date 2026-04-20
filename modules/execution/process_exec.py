import subprocess
import platform
import os
from typing import Optional

from modules.base_module import BaseModule, ModuleResult, TechniqueResult

# Benign commands that mimic suspicious execution patterns detected by EDRs
SUSPICIOUS_PATTERNS = [
    {
        "name": "whoami_recon",
        "cmd": ["whoami"],
        "description": "Identity enumeration via whoami",
    },
    {
        "name": "net_user_enum",
        "cmd": ["id"] if platform.system() != "Windows" else ["net", "user"],
        "description": "User account enumeration",
    },
    {
        "name": "hostname_enum",
        "cmd": ["hostname"],
        "description": "Hostname discovery",
    },
    {
        "name": "env_dump",
        "cmd": ["env"] if platform.system() != "Windows" else ["set"],
        "description": "Environment variable collection",
    },
    {
        "name": "uname_fingerprint",
        "cmd": ["uname", "-a"] if platform.system() != "Windows" else ["ver"],
        "description": "OS fingerprinting via uname",
    },
]


class ProcessExecutor(BaseModule):
    name = "process_exec"
    description = "Simulate suspicious process execution patterns (T1059 family)"
    technique_id = "T1059"
    tactic = "Execution"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        pattern_name = kwargs.get("pattern", "whoami_recon")
        pattern = next((p for p in SUSPICIOUS_PATTERNS if p["name"] == pattern_name), SUSPICIOUS_PATTERNS[0])

        try:
            result = subprocess.run(
                pattern["cmd"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            output = result.stdout.strip() or result.stderr.strip()
            success = result.returncode == 0
            return self._make_result(
                TechniqueResult.SUCCESS if success else TechniqueResult.FAILURE,
                f"Executed '{pattern['description']}' — exit code {result.returncode}",
                artifacts={
                    "command": " ".join(pattern["cmd"]),
                    "output": output[:500],
                    "return_code": result.returncode,
                    "pattern": pattern_name,
                },
            )
        except FileNotFoundError:
            return self._make_result(
                TechniqueResult.FAILURE,
                f"Command not found: {pattern['cmd'][0]}",
            )
        except subprocess.TimeoutExpired:
            return self._make_result(TechniqueResult.FAILURE, "Command timed out")


class AllPatternsExecutor(BaseModule):
    """Runs all suspicious execution patterns in sequence."""

    name = "all_patterns_exec"
    description = "Run all suspicious execution patterns to test EDR coverage"
    technique_id = "T1059"
    tactic = "Execution"
    requires_root = False

    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        self._start_timer()
        results = []
        executor = ProcessExecutor(self.config)

        for pattern in SUSPICIOUS_PATTERNS:
            r = executor.run(pattern=pattern["name"])
            results.append(r.to_dict())

        success_count = sum(1 for r in results if r["result"] == "success")
        return self._make_result(
            TechniqueResult.SUCCESS,
            f"Ran {len(results)} execution patterns, {success_count} succeeded",
            artifacts={"pattern_results": results},
        )
