import json
from pathlib import Path
from typing import Any
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi import Response

from api.agent.orchestrator import run_triage
from api.agent.tools import TOOL_REGISTRY
from api.schemas import ApprovalActionRequest, Incident, TriageRequest, TriageResponse
from api.security import verify_approval_token

load_dotenv()

app = FastAPI(title="Policy-Gated Incident Triage Agent", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PUBLIC_DIR = BASE_DIR.parent / "public"

if PUBLIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=PUBLIC_DIR), name="static")

@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)

@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(PUBLIC_DIR / "index.html")


def _load_incidents() -> list[dict[str, Any]]:
    with (DATA_DIR / "incidents.json").open("r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/incidents", response_model=list[Incident])
def list_incidents() -> list[dict[str, Any]]:
    return _load_incidents()


@app.post("/api/triage", response_model=TriageResponse)
def triage_incident(req: TriageRequest) -> TriageResponse:
    incidents = _load_incidents()

    if req.incident_id:
        match = next((i for i in incidents if i["id"] == req.incident_id), None)
        if not match:
            raise HTTPException(status_code=404, detail=f"Incident '{req.incident_id}' not found.")
        return run_triage(match, allow_cached_fallback=req.use_cached_fallback)

    if req.custom_description:
        custom_incident = {
            "id": "INC-CUSTOM",
            "title": "Custom user-submitted incident",
            "service": "checkout-api",
            "severity": "medium",
            "description": req.custom_description,
            "reported_at": "2026-12-30T00:00:00Z",
        }
        return run_triage(custom_incident, allow_cached_fallback=req.use_cached_fallback)

    raise HTTPException(status_code=400, detail="Provide either incident_id or custom_description.")


@app.post("/api/approvals/decide")
def decide_approval(req: ApprovalActionRequest) -> dict[str, Any]:
    if not req.approved:
        return {
            "approval_id": req.approval_id,
            "executed": False,
            "message": f"Human operator rejected '{req.tool_name}'. No action was taken.",
        }

    fn = TOOL_REGISTRY.get(req.tool_name)
    if not fn:
        raise HTTPException(status_code=400, detail=f"Tool '{req.tool_name}' is not registered.")

    ok, reason = verify_approval_token(
    req.approval_id,
    req.tool_name,
    req.arguments,
    req.approval_token,
    )
    if not ok:
        raise HTTPException(status_code=403, detail=reason)

    result = fn(**req.arguments)
    return {
        "approval_id": req.approval_id,
        "executed": True,
        "message": f"Human operator approved '{req.tool_name}'.",
        "result": result,
    }