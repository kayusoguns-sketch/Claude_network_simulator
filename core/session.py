import uuid
import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from modules.base_module import ModuleResult, TechniqueResult


@dataclass
class AttackSession:
    session_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str = "Attack Simulation"
    target: Optional[str] = None
    started_at: str = field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z"
    )
    finished_at: Optional[str] = None
    results: List[ModuleResult] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_result(self, result: ModuleResult):
        self.results.append(result)

    def finish(self):
        self.finished_at = datetime.datetime.utcnow().isoformat() + "Z"

    @property
    def success_count(self) -> int:
        return sum(1 for r in self.results if r.result == TechniqueResult.SUCCESS)

    @property
    def failure_count(self) -> int:
        return sum(1 for r in self.results if r.result == TechniqueResult.FAILURE)

    @property
    def partial_count(self) -> int:
        return sum(1 for r in self.results if r.result == TechniqueResult.PARTIAL)

    @property
    def skipped_count(self) -> int:
        return sum(1 for r in self.results if r.result == TechniqueResult.SKIPPED)

    @property
    def total_duration_ms(self) -> float:
        return sum(r.duration_ms for r in self.results)

    def tactics_covered(self) -> List[str]:
        return list({r.tactic for r in self.results})

    def technique_ids(self) -> List[str]:
        return list({r.technique_id for r in self.results})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "name": self.name,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": {
                "total_modules": len(self.results),
                "success": self.success_count,
                "failure": self.failure_count,
                "partial": self.partial_count,
                "skipped": self.skipped_count,
                "total_duration_ms": round(self.total_duration_ms, 2),
                "tactics_covered": self.tactics_covered(),
                "technique_ids": self.technique_ids(),
            },
            "results": [r.to_dict() for r in self.results],
            "metadata": self.metadata,
        }
