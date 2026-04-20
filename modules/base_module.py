import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, Any, Optional
from enum import Enum


class TechniqueResult(Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    PARTIAL = "partial"
    SKIPPED = "skipped"


@dataclass
class ModuleResult:
    module_name: str
    technique_id: str
    tactic: str
    result: TechniqueResult
    details: str
    artifacts: Dict[str, Any] = field(default_factory=dict)
    duration_ms: float = 0.0
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module_name,
            "mitre_technique": self.technique_id,
            "tactic": self.tactic,
            "result": self.result.value,
            "details": self.details,
            "artifacts": self.artifacts,
            "duration_ms": round(self.duration_ms, 2),
            "timestamp": self.timestamp,
        }


class BaseModule(ABC):
    """Abstract base for all attack simulation modules."""

    name: str = "base"
    description: str = ""
    technique_id: str = "T0000"
    tactic: str = "unknown"
    requires_root: bool = False

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self._start_time: float = 0.0

    def _start_timer(self):
        self._start_time = time.time()

    def _elapsed_ms(self) -> float:
        return (time.time() - self._start_time) * 1000

    def _make_result(
        self,
        result: TechniqueResult,
        details: str,
        artifacts: Dict[str, Any] = None,
    ) -> ModuleResult:
        import datetime
        return ModuleResult(
            module_name=self.name,
            technique_id=self.technique_id,
            tactic=self.tactic,
            result=result,
            details=details,
            artifacts=artifacts or {},
            duration_ms=self._elapsed_ms(),
            timestamp=datetime.datetime.utcnow().isoformat() + "Z",
        )

    @abstractmethod
    def run(self, target: Optional[str] = None, **kwargs) -> ModuleResult:
        """Execute the attack simulation technique."""
        pass

    def cleanup(self):
        """Override to clean up artifacts created during run()."""
        pass
