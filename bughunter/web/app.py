"""FastAPI app entry for the Bug Hunter Web UI backend."""

from __future__ import annotations

import urllib.parse
from pathlib import Path

from bughunter.web.schemas import (
    ConfigUpdateRequest,
    FindingMergeRequest,
    FindingTriageRequest,
    ModelPoolUpdateRequest,
    OsintSearchRequest,
    ReportGenerateRequest,
    SandboxCommandRequest,
    SandboxCommandResult,
    SandboxStartRequest,
    SwarmScanRequest,
    TaskCreateRequest,
    TaskSteerRequest,
)
from bughunter.web.services.config_service import get_public_config, update_public_config
from bughunter.web.services.constraint_audit_service import get_constraint_audit
from bughunter.web.services.mcp_service import get_mcp_diagnostics
from bughunter.web.services.report_service import (
    generate_target_report,
    list_reports,
    read_report_content,
    resolve_report_path,
)
from bughunter.web.services.skills_service import (
    get_skill_content,
    get_skills_categories,
    search_skills,
)
from bughunter.web.services.swarm_service import (
    get_campaign_status,
    get_playbook_detail,
    list_available_playbooks,
    run_osint_search,
    start_swarm_campaign,
)
from bughunter.web.services.target_service import (
    clear_target,
    get_diff,
    get_preview,
    get_snapshots,
    get_target,
    get_target_coverage,
    get_target_raw,
    list_targets,
    merge_findings,
    rollback_target,
    triage_finding,
)
from bughunter.web.services.task_service import start_task
from bughunter.web.stream import encode_sse
from bughunter.web.task_manager import WebTaskManager

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

    FASTAPI_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised in CLI dry-run and tests
    FastAPI = None  # type: ignore[assignment]
    HTTPException = RuntimeError  # type: ignore[assignment]
    FileResponse = None  # type: ignore[assignment]
    JSONResponse = None  # type: ignore[assignment]
    StreamingResponse = None  # type: ignore[assignment]
    FASTAPI_AVAILABLE = False


PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = Path(__file__).with_name("static")
FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
BUNDLED_DIST_DIR = Path(__file__).with_name("dist")
task_manager = WebTaskManager()


def _is_traversal_asset_path(raw_path: str) -> bool:
    """Return True if a web asset path attempts directory traversal or absolute access."""
    decoded = urllib.parse.unquote(raw_path)
    for candidate in (raw_path, decoded):
        stripped = candidate.strip()
        if "\x00" in candidate or "\\" in candidate:
            return True
        lowered = candidate.lower()
        if "%2e%2e" in lowered or "%5c" in lowered or "%2f" in lowered:
            return True
        if stripped and stripped != "/" and stripped.startswith("/"):
            return True
        if Path(stripped).is_absolute():
            return True
        if len(stripped) >= 2 and stripped[1] == ":" and stripped[0].isalpha():
            return True
        parts = [p for p in stripped.split("/") if p]
        if ".." in parts:
            return True
    return False


def resolve_web_index() -> Path:
    """Return the preferred index file for the Web UI."""
    for candidate_dir in (FRONTEND_DIST_DIR, BUNDLED_DIST_DIR):
        dist_index = candidate_dir / "index.html"
        if dist_index.exists():
            return dist_index
    return STATIC_DIR / "index.html"


def resolve_web_asset(path: str) -> Path:
    """Resolve a frontend asset path from dist or fallback static dir."""
    if not path or path.strip() in {"", "/"}:
        return resolve_web_index()

    if _is_traversal_asset_path(path):
        raise PermissionError(f"Path traversal blocked: {path}")

    normalized = path.lstrip("/").strip()
    if not normalized:
        return resolve_web_index()

    for root_dir in (FRONTEND_DIST_DIR, BUNDLED_DIST_DIR, STATIC_DIR):
        root_resolved = root_dir.resolve()
        candidate = (root_resolved / normalized).resolve()
        if not candidate.is_relative_to(root_resolved):
            raise PermissionError(f"Path traversal blocked: {path}")
        if candidate.exists() and candidate.is_file():
            return candidate

    return resolve_web_index()


def create_app():
    """Create the Web UI backend app."""
    if not FASTAPI_AVAILABLE:
        raise RuntimeError(
            "FastAPI is not installed. Install the web extra first: pip install bughunter[web]"
        )

    app = FastAPI(title="Bug Hunter Web UI", version="1.0.0")

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "service": "bughunter-web"}

    @app.get("/api/config")
    async def config_view():
        return get_public_config().model_dump(mode="json")

    @app.get("/api/mcp")
    async def mcp_view():
        return get_mcp_diagnostics().model_dump(mode="json")

    @app.get("/api/constraint-audit")
    async def constraint_audit_view():
        return get_constraint_audit().model_dump(mode="json")

    @app.post("/api/config")
    async def config_update(request: ConfigUpdateRequest):
        return update_public_config(request).model_dump(mode="json")

    @app.get("/api/models/pool")
    async def models_pool():
        cfg = get_public_config()
        return [entry.model_dump(mode="json") for entry in cfg.model_pool]

    @app.post("/api/models/pool")
    async def update_models_pool(request: ModelPoolUpdateRequest):
        from bughunter.config.schema import ModelPoolEntry
        from bughunter.config.settings import load_config, save_config
        config = load_config()
        config.llm.model_pool = [
            ModelPoolEntry(
                name=e.name,
                provider=e.provider,
                model=e.model,
                role=e.role,
                tier=e.tier,
                enabled=e.enabled,
                base_url=e.base_url,
            )
            for e in request.pool
        ]
        # Update primary model to tier-1 entry
        enabled_pool = [e for e in config.llm.model_pool if e.enabled]
        if enabled_pool:
            enabled_pool.sort(key=lambda x: x.tier)
            config.llm.model = enabled_pool[0].model
            if enabled_pool[0].base_url:
                config.llm.base_url = enabled_pool[0].base_url
        save_config(config)
        return get_public_config().model_dump(mode="json")

    @app.get("/api/tasks")
    async def tasks():
        return [item.model_dump(mode="json") for item in task_manager.list_tasks()]

    @app.post("/api/tasks/run")
    async def create_task(request: TaskCreateRequest):
        task_id = start_task(task_manager, request)
        record = task_manager.get_task(task_id)
        return record.model_dump(mode="json") if record else {"task_id": task_id}

    @app.get("/api/tasks/{task_id}")
    async def task_detail(task_id: str):
        record = task_manager.get_task(task_id)
        if not record:
            raise HTTPException(status_code=404, detail="Task not found")
        return record.model_dump(mode="json")

    @app.post("/api/tasks/{task_id}/stop")
    async def stop_task(task_id: str):
        ok = await task_manager.stop_task(task_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Task not running")
        return {"status": "stopped", "task_id": task_id}

    @app.post("/api/tasks/{task_id}/steer")
    async def steer_task(task_id: str, request: TaskSteerRequest):
        ok = task_manager.steer_task(task_id, request.message)
        if not ok:
            raise HTTPException(status_code=404, detail="Active task agent not running")
        return {"status": "steered", "task_id": task_id, "message": request.message}

    @app.get("/api/tasks/{task_id}/stream")
    async def stream_task(task_id: str):
        if not task_manager.get_task(task_id):
            raise HTTPException(status_code=404, detail="Task not found")

        async def event_iter():
            async for item in task_manager.stream_events(task_id):
                yield encode_sse(item)

        return StreamingResponse(event_iter(), media_type="text/event-stream")

    @app.get("/api/targets")
    async def targets():
        return [item.model_dump(mode="json") for item in list_targets()]

    @app.get("/api/targets/{target:path}/raw")
    async def target_raw(target: str):
        raw = get_target_raw(target)
        if not raw:
            raise HTTPException(status_code=404, detail="Target not found")
        return JSONResponse(raw)

    @app.get("/api/targets/{target:path}/snapshots")
    async def target_snapshots(target: str):
        return [item.model_dump(mode="json") for item in get_snapshots(target)]

    @app.get("/api/targets/{target:path}/coverage")
    async def target_coverage(target: str):
        cov = get_target_coverage(target)
        if not cov:
            raise HTTPException(status_code=404, detail="Target not found")
        return JSONResponse(cov)

    @app.post("/api/targets/{target:path}/findings/triage")
    async def target_finding_triage(target: str, request: FindingTriageRequest):
        try:
            updated = triage_finding(
                target, request.finding_id, request.status, note=request.note
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not updated:
            raise HTTPException(status_code=404, detail="Target or finding not found")
        return JSONResponse({"status": "ok", "finding": updated})

    @app.post("/api/targets/{target:path}/findings/merge")
    async def target_finding_merge(target: str, request: FindingMergeRequest):
        merged = merge_findings(target, request.primary_id, request.duplicate_ids)
        if not merged:
            raise HTTPException(status_code=404, detail="Target or primary finding not found")
        return JSONResponse({"status": "ok", "finding": merged})

    @app.get("/api/targets/{target:path}")
    async def target_detail(target: str):
        item = get_target(target)
        if not item:
            raise HTTPException(status_code=404, detail="Target not found")
        return item.model_dump(mode="json")

    @app.get("/api/target-preview/{target:path}")
    async def target_preview(target: str, snapshot_id: str | None = None):
        item = get_preview(target, snapshot_id=snapshot_id)
        if not item:
            raise HTTPException(status_code=404, detail="Target or snapshot not found")
        return item.model_dump(mode="json")

    @app.get("/api/target-diff/{target:path}")
    async def target_diff(target: str, from_snapshot_id: str, to_snapshot_id: str | None = None):
        item = get_diff(target, from_snapshot_id=from_snapshot_id, to_snapshot_id=to_snapshot_id)
        if not item:
            raise HTTPException(status_code=404, detail="Snapshot or target state not found")
        return item.model_dump(mode="json")

    @app.post("/api/targets/{target:path}/rollback")
    async def target_rollback(target: str, payload: dict):
        snapshot_id = str(payload.get("snapshot_id", "")).strip()
        if not snapshot_id:
            raise HTTPException(status_code=400, detail="snapshot_id is required")
        if not rollback_target(target, snapshot_id):
            raise HTTPException(status_code=404, detail="Snapshot not found")
        return {"status": "ok", "target": target, "snapshot_id": snapshot_id}

    @app.delete("/api/targets/{target:path}")
    async def target_clear(target: str):
        if not clear_target(target):
            raise HTTPException(status_code=404, detail="Target not found")
        return {"status": "ok", "target": target}

    @app.get("/api/reports")
    async def reports():
        return list_reports()

    @app.get("/api/reports/content")
    async def report_content(path: str):
        try:
            content = read_report_content(path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return content.model_dump(mode="json")

    @app.get("/api/reports/download")
    async def report_download(path: str):
        try:
            report_path = resolve_report_path(path)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        name_lower = report_path.name.lower()
        if name_lower.endswith(".sarif.json") or name_lower.endswith(".sarif"):
            media_type = "application/sarif+json"
        elif name_lower.endswith(".json"):
            media_type = "application/json"
        elif report_path.suffix.lower() == ".html":
            media_type = "text/html"
        else:
            media_type = "text/markdown"
        return FileResponse(report_path, media_type=media_type, filename=report_path.name)

    @app.post("/api/reports/target")
    async def report_target(request: ReportGenerateRequest):
        try:
            path = generate_target_report(
                request.target,
                request.output_path,
                request.report_format,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"status": "ok", "path": path}

    # ── Skills endpoints ───────────────────────────────────────────

    @app.get("/api/skills")
    async def skills():
        return get_skills_categories()

    @app.get("/api/skills/search")
    async def skills_search(q: str = ""):
        return search_skills(q)

    @app.get("/api/skills/preview/{skill_name}")
    async def skills_preview(skill_name: str):
        try:
            return get_skill_content(skill_name)
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    # ── Proofs endpoints ───────────────────────────────────────────

    from bughunter.web.services.proof_service import get_proof_detail, list_proofs

    @app.get("/api/proofs")
    async def proofs(target: str | None = None):
        try:
            return list_proofs(target)
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/proofs/{target:path}/{proof_id}")
    async def proof_detail(target: str, proof_id: str):
        try:
            res = get_proof_detail(target, proof_id)
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not res.get("found"):
            raise HTTPException(status_code=404, detail=res.get("error", "Proof not found"))
        return res

    # ── Sandbox endpoints ──────────────────────────────────────────

    from bughunter.web.services.sandbox_service import SandboxManager

    sandbox_manager = SandboxManager()

    @app.on_event("shutdown")
    def _shutdown_sandboxes():
        sandbox_manager.stop_all()

    @app.get("/api/sandbox/status")
    async def sandbox_status():
        sessions = sandbox_manager.list_sessions()
        return [s.to_dict() for s in sessions]

    @app.post("/api/sandbox/start")
    async def sandbox_start(request: SandboxStartRequest):
        session = await sandbox_manager.start_sandbox(request.session_id)
        return session.to_dict()

    @app.post("/api/sandbox/{session_id}/exec")
    async def sandbox_exec(session_id: str, request: SandboxCommandRequest):
        result = await sandbox_manager.execute_command(
            session_id, request.command, timeout=request.timeout
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Sandbox session not found or not running")
        return SandboxCommandResult(
            session_id=session_id,
            command=request.command,
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            truncated=result.truncated,
        ).model_dump(mode="json")

    @app.post("/api/sandbox/{session_id}/stop")
    async def sandbox_stop(session_id: str):
        ok = sandbox_manager.stop_sandbox(session_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Sandbox session not found")
        return {"status": "stopped", "session_id": session_id}


    # ── Swarm & Playbook endpoints ──────────────────────────────────

    @app.get("/api/swarm/status")
    async def swarm_status():
        return {
            "status": "ready",
            "engine": "stigmergic_swarm",
            "specialists": ["recon", "classifier", "exploit", "nuclei_author", "report"],
        }

    @app.post("/api/swarm/scan")
    async def swarm_scan_start(payload: SwarmScanRequest):
        target = payload.target
        if not target:
            raise HTTPException(status_code=400, detail="Target is required")
        scope = payload.scope
        bias = payload.exploration_bias
        duration = payload.max_duration_seconds

        campaign_id = await start_swarm_campaign(
            target=target,
            scope=scope,
            exploration_bias=bias,
            max_duration_seconds=duration,
        )
        return {"status": "started", "campaign_id": campaign_id, "target": target}

    @app.get("/api/swarm/campaigns/{campaign_id}")
    async def swarm_campaign_view(campaign_id: str):
        record = get_campaign_status(campaign_id)
        if not record:
            raise HTTPException(status_code=404, detail="Campaign not found")
        return record

    @app.get("/api/playbooks")
    async def playbooks_list():
        return list_available_playbooks()

    @app.get("/api/playbooks/{name}")
    async def playbook_view(name: str):
        try:
            detail = get_playbook_detail(name)
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not detail:
            raise HTTPException(status_code=404, detail="Playbook not found")
        return detail

    @app.post("/api/osint/search")
    async def osint_search(payload: OsintSearchRequest):
        target = payload.target
        if not target:
            raise HTTPException(status_code=400, detail="Target is required")
        providers = payload.providers
        return await run_osint_search(target, providers)

    @app.get("/")
    async def index():
        return FileResponse(resolve_web_index())

    @app.get("/{full_path:path}")
    async def frontend_routes(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        try:
            return FileResponse(resolve_web_asset(full_path))
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    return app
