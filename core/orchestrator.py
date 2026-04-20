import importlib
import time
import yaml
from pathlib import Path
from typing import List, Dict, Any, Optional, Type

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from modules.base_module import BaseModule, ModuleResult, TechniqueResult
from core.session import AttackSession
from utils.logger import logger

console = Console()

MODULE_REGISTRY: Dict[str, str] = {
    "port_scanner":      "modules.reconnaissance.port_scanner.PortScanner",
    "service_enum":      "modules.reconnaissance.service_enum.ServiceEnumerator",
    "process_exec":      "modules.execution.process_exec.ProcessExecutor",
    "all_patterns_exec": "modules.execution.process_exec.AllPatternsExecutor",
    "script_exec":       "modules.execution.script_exec.ScriptExecutor",
    "cron_persistence":  "modules.persistence.cron_persistence.CronPersistence",
    "startup_script":    "modules.persistence.startup_script.StartupScriptPersistence",
    "shadow_access":     "modules.credential_access.shadow_access.ShadowFileAccess",
    "browser_creds":     "modules.credential_access.browser_creds.BrowserCredHarvest",
    "log_clearing":      "modules.defense_evasion.log_clearing.LogClearingSimulator",
    "process_masq":      "modules.defense_evasion.process_masq.ProcessMasquerading",
    "ssh_lateral":       "modules.lateral_movement.ssh_lateral.SSHLateralMovement",
    "network_enum":      "modules.lateral_movement.network_enum.NetworkEnumerator",
    "file_staging":      "modules.collection.file_staging.FileStaging",
    "dns_beacon":        "modules.c2.dns_beacon.DNSBeacon",
    "http_beacon":       "modules.c2.http_beacon.HTTPBeacon",
    "dns_exfil":         "modules.exfiltration.dns_exfil.DNSExfiltration",
    "http_exfil":        "modules.exfiltration.http_exfil.HTTPExfiltration",
}


def load_module_class(dotpath: str) -> Type[BaseModule]:
    module_path, class_name = dotpath.rsplit(".", 1)
    mod = importlib.import_module(module_path)
    return getattr(mod, class_name)


class Orchestrator:
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.cleanup_after_run: bool = self.config.get("simulator", {}).get("cleanup_after_run", True)

    def list_modules(self) -> Dict[str, str]:
        result = {}
        for name, dotpath in MODULE_REGISTRY.items():
            try:
                cls = load_module_class(dotpath)
                result[name] = f"{cls.tactic} — {cls.description}"
            except Exception as e:
                result[name] = f"(load error: {e})"
        return result

    def run_module(
        self,
        module_name: str,
        target: Optional[str] = None,
        session: Optional[AttackSession] = None,
        **kwargs,
    ) -> ModuleResult:
        if module_name not in MODULE_REGISTRY:
            raise ValueError(f"Unknown module: {module_name}. Run 'list' to see available modules.")

        cls = load_module_class(MODULE_REGISTRY[module_name])
        instance: BaseModule = cls(config=self.config)

        console.print(f"  [cyan]→[/] Running [bold]{module_name}[/] ({cls.technique_id})", end=" ")
        try:
            result = instance.run(target=target, **kwargs)
            color = {"success": "green", "failure": "red", "partial": "yellow", "skipped": "dim"}.get(
                result.result.value, "white"
            )
            console.print(f"[{color}][{result.result.value.upper()}][/] ({result.duration_ms:.0f} ms)")
        except Exception as e:
            logger.exception(f"Module {module_name} raised an exception")
            import datetime
            result = ModuleResult(
                module_name=module_name,
                technique_id=cls.technique_id,
                tactic=cls.tactic,
                result=TechniqueResult.FAILURE,
                details=f"Exception: {e}",
                timestamp=datetime.datetime.utcnow().isoformat() + "Z",
            )
            console.print(f"[red][ERROR][/]")
        finally:
            if self.cleanup_after_run:
                try:
                    instance.cleanup()
                except Exception:
                    pass

        if session:
            session.add_result(result)

        return result

    def run_scenario(
        self,
        scenario_path: str,
        target: Optional[str] = None,
    ) -> AttackSession:
        with open(scenario_path) as f:
            scenario = yaml.safe_load(f)

        session = AttackSession(
            name=scenario.get("name", "Attack Scenario"),
            target=target or scenario.get("default_target"),
        )
        session.metadata["scenario_file"] = scenario_path
        session.metadata["description"] = scenario.get("description", "")

        console.print(
            f"\n[bold blue]▶ Scenario:[/] [bold]{session.name}[/]\n"
            f"  {scenario.get('description', '')}\n"
        )

        steps: List[Dict] = scenario.get("steps", [])
        for i, step in enumerate(steps, 1):
            module_name = step.get("module")
            if not module_name:
                continue

            step_target = step.get("target", target)
            kwargs = {k: v for k, v in step.items() if k not in ("module", "target", "description")}

            console.print(
                f"[dim][{i}/{len(steps)}][/] {step.get('description', module_name)}"
            )

            if not step.get("enabled", True):
                console.print("  [dim]  (skipped — disabled in scenario)[/]")
                continue

            self.run_module(module_name, target=step_target, session=session, **kwargs)

            delay = step.get("delay", 0)
            if delay:
                time.sleep(delay)

        session.finish()
        return session

    def run_all(self, target: Optional[str] = None) -> AttackSession:
        session = AttackSession(name="Full EDR Coverage Run", target=target)
        console.print(f"\n[bold blue]▶ Running all {len(MODULE_REGISTRY)} modules[/]\n")
        for module_name in MODULE_REGISTRY:
            self.run_module(module_name, target=target, session=session)
        session.finish()
        return session
