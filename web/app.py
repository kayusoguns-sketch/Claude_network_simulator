import sys
import json
import asyncio
import threading
import datetime
from pathlib import Path
from typing import Optional, Dict, Any

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.orchestrator import Orchestrator, MODULE_REGISTRY, load_module_class
from core.session import AttackSession
from modules.base_module import ModuleResult, TechniqueResult

_ROOT = Path(__file__).parent.parent
CONFIG_PATH = _ROOT / "config" / "config.yaml"
with open(CONFIG_PATH) as _f:
    CONFIG: Dict[str, Any] = yaml.safe_load(_f)

REPORTS_DIR = _ROOT / CONFIG.get("simulator", {}).get("reports_dir", "reports")
REPORTS_DIR.mkdir(exist_ok=True)
SCENARIOS_DIR = _ROOT / "config" / "scenarios"

app = FastAPI(title="EDR Attack Simulator")

_STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


class StreamingOrchestrator(Orchestrator):
    def __init__(self, config: Dict[str, Any], on_event=None):
        super().__init__(config)
        self._on_event = on_event or (lambda e: None)

    def run_module(self, module_name, target=None, session=None, **kwargs):
        if module_name not in MODULE_REGISTRY:
            raise ValueError(f"Unknown module: {module_name}")

        self._on_event({"type": "module_start", "module": module_name})

        cls = load_module_class(MODULE_REGISTRY[module_name])
        instance = cls(config=self.config)

        try:
            result = instance.run(target=target, **kwargs)
        except Exception as exc:
            result = ModuleResult(
                module_name=module_name,
                technique_id=cls.technique_id,
                tactic=cls.tactic,
                result=TechniqueResult.FAILURE,
                details=f"Exception: {exc}",
            )
        finally:
            if self.cleanup_after_run:
                try:
                    instance.cleanup()
                except Exception:
                    pass

        if session:
            session.add_result(result)

        self._on_event({"type": "result", **result.to_dict()})
        return result


async def _sse_run(run_fn) -> StreamingResponse:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def on_event(event: dict):
        loop.call_soon_threadsafe(queue.put_nowait, event)

    def thread_target():
        try:
            orch = StreamingOrchestrator(CONFIG, on_event=on_event)
            session = run_fn(orch)
            path = REPORTS_DIR / f"session_{session.session_id}.json"
            path.write_text(json.dumps(session.to_dict(), indent=2))
            loop.call_soon_threadsafe(
                queue.put_nowait,
                {"type": "done", "session": session.to_dict()},
            )
        except Exception as exc:
            loop.call_soon_threadsafe(
                queue.put_nowait,
                {"type": "error", "message": str(exc)},
            )

    threading.Thread(target=thread_target, daemon=True).start()

    async def generate():
        while True:
            item = await queue.get()
            yield f"data: {json.dumps(item)}\n\n"
            if item.get("type") in ("done", "error"):
                break

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/")
def index():
    return FileResponse(str(_STATIC / "index.html"))


@app.get("/api/modules")
def list_modules():
    modules = {}
    for name, dotpath in MODULE_REGISTRY.items():
        try:
            cls = load_module_class(dotpath)
            modules[name] = {
                "tactic": cls.tactic,
                "description": cls.description,
                "technique_id": cls.technique_id,
                "requires_root": cls.requires_root,
            }
        except Exception as exc:
            modules[name] = {
                "tactic": "Unknown",
                "description": f"(load error: {exc})",
                "technique_id": "",
                "requires_root": False,
            }
    return modules


@app.get("/api/scenarios")
def list_scenarios():
    scenarios = []
    for f in sorted(SCENARIOS_DIR.glob("*.yaml")):
        try:
            with open(f) as fh:
                data = yaml.safe_load(fh)
            scenarios.append({
                "file": f.name,
                "name": data.get("name", f.stem),
                "description": data.get("description", ""),
                "steps": len(data.get("steps", [])),
            })
        except Exception:
            scenarios.append({"file": f.name, "name": f.stem, "description": "", "steps": 0})
    return scenarios


@app.get("/api/sessions")
def list_sessions():
    sessions = []
    for f in sorted(REPORTS_DIR.glob("session_*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            data = json.loads(f.read_text())
            sessions.append({
                "session_id": data.get("session_id"),
                "name": data.get("name"),
                "started_at": data.get("started_at"),
                "summary": data.get("summary", {}),
            })
        except Exception:
            pass
    return sessions


@app.get("/api/sessions/{session_id}")
def get_session(session_id: str):
    path = REPORTS_DIR / f"session_{session_id}.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Session not found")
    return json.loads(path.read_text())


# ── Run endpoints (SSE) ───────────────────────────────────────────────────────

class RunAllRequest(BaseModel):
    target: Optional[str] = None


class RunModuleRequest(BaseModel):
    module_name: str
    target: Optional[str] = None
    kwargs: Dict[str, Any] = {}


class RunScenarioRequest(BaseModel):
    scenario: str
    target: Optional[str] = None


@app.post("/api/run/all")
async def run_all(req: RunAllRequest):
    return await _sse_run(lambda orch: orch.run_all(target=req.target))


@app.post("/api/run/module")
async def run_module(req: RunModuleRequest):
    def run_fn(orch):
        session = AttackSession(name=f"Module: {req.module_name}", target=req.target)
        orch.run_module(req.module_name, target=req.target, session=session, **req.kwargs)
        session.finish()
        return session
    return await _sse_run(run_fn)


@app.post("/api/run/scenario")
async def run_scenario(req: RunScenarioRequest):
    path = SCENARIOS_DIR / req.scenario
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Scenario '{req.scenario}' not found")
    return await _sse_run(lambda orch: orch.run_scenario(str(path), target=req.target))
