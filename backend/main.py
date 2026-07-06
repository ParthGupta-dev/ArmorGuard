import asyncio
import socket
import sys
import urllib.error
import urllib.request
import uuid as _uuid
import os
import logging
import json
import redis.asyncio as redis_async
from pathlib import Path
from typing import List, Optional
from ipaddress import ip_address
from urllib.parse import urlparse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# --- Logging Configuration ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("armorguard-backend")

# Add repo root to sys.path so `from agent.agent import run_scan` resolves whether
# uvicorn is launched from backend/ (local dev) or from /app (Docker).
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, Response, HTTPException, BackgroundTasks, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from database import (
    get_db,
    insert_consent_record, get_consent_record,
    insert_scan, get_scan_with_findings, update_scan,
    get_sessions as db_get_sessions,
    insert_audit_log_event, insert_intent_drift_event,
    insert_finding,
)
from pdf_export import generate_report_pdf
from agent.secrets_provider import get_secret
from report_integrity import compute_report_hash, sign_report_hash

try:
    from agent.agent import run_scan as _agent_run_scan
    AGENT_AVAILABLE = True
except Exception as _agent_import_err:
    logger.error("Agent import failed — running scaffold fallback: %s", _agent_import_err, exc_info=True)
    AGENT_AVAILABLE = False

# --- Env/Config ---
# Routed through get_secret() rather than os.environ.get() directly so this check
# still passes when SECRETS_PROVIDER=aws|vault supplies these from a managed store.
REQUIRED_ENV_VARS = ["SUPABASE_URL", "SUPABASE_KEY"]
missing_vars = [v for v in REQUIRED_ENV_VARS if not get_secret(v)]
if missing_vars:
    logger.critical(f"Missing required secrets: {', '.join(missing_vars)}")
    sys.exit(1)

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
redis_client = redis_async.from_url(REDIS_URL, decode_responses=True)

app = FastAPI(
    title="ArmorGuard Backend",
    description="FastAPI service for autonomous AI pentesting agent with ArmorIQ governance",
    version="1.0.0",
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:3000")

# Allow both localhost and 127.0.0.1 on the dev ports. Browsers treat these as
# distinct origins, so a user hitting the app via 127.0.0.1:3000 would otherwise
# get a CORS block ("Failed to fetch") on every backend call while login (which
# talks straight to Supabase) still worked — a confusing split failure.
_CORS_ORIGINS = list({
    FRONTEND_URL,
    "http://localhost:3000", "http://127.0.0.1:3000",
    "http://localhost:5173", "http://127.0.0.1:5173",
})

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

def verify_jwt(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str:
    """Verifies Supabase JWT and returns the user's UUID (tenant_id)."""
    token = credentials.credentials
    try:
        user_res = get_db().auth.get_user(token)
        if not user_res or not user_res.user:
            raise ValueError("No user returned")
        return user_res.user.id
    except Exception as e:
        logger.error(f"Auth failed: {e}")
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")


class CamelModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        from_attributes=True,
    )


# --- Models ---

class ConsentRequest(CamelModel):
    target_url: str

class ConsentRecord(CamelModel):
    consent_id: str
    target_url: str
    operator_ip: str
    timestamp: str
    acknowledged: bool

class ScanRequest(CamelModel):
    target_url: str
    scan_mode: str = "default"
    selected_tools: Optional[List[str]] = None
    consent_id: Optional[str] = None

class ScanResponse(CamelModel):
    scan_id: str
    status: str

class Finding(CamelModel):
    finding_id: str
    severity: str
    title: str
    description: str
    remediation: str
    evidence: Optional[str] = None
    confidence: int = 100
    created_at: str

class ScanStatusResponse(CamelModel):
    scan_id: str
    target_url: str
    scan_mode: str
    status: str
    progress: int
    findings: List[Finding]

class SeveritySummary(CamelModel):
    Critical: int = 0
    High: int = 0
    Medium: int = 0
    Low: int = 0

class ReportSummary(CamelModel):
    risk_score: int
    total_findings: int
    by_severity: SeveritySummary

class ReportResponse(CamelModel):
    scan_id: str
    target_url: str
    scan_mode: str
    summary: ReportSummary
    findings: List[Finding]
    fix_prompt: Optional[str] = None
    report_hash: Optional[str] = None
    report_signature: Optional[str] = None

class SessionItem(CamelModel):
    scan_id: str
    target_url: str
    date: str
    severity_summary: SeveritySummary

class SessionsResponse(CamelModel):
    sessions: List[SessionItem]

class ErrorResponse(CamelModel):
    error: str
    message: str


# --- Helpers ---

def validate_target_url(target_url: str) -> Optional[str]:
    """Returns a human-readable error message if the target URL is malformed,
    unresolvable, or unreachable — otherwise None. This exists so a typo'd or
    nonexistent target fails fast with a clear reason instead of silently running
    every tool against nothing and reporting back '0 findings', which looks
    identical to a real clean scan."""
    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https"):
        return "Target URL must start with http:// or https://."
    if not parsed.hostname:
        return "Target URL is missing a valid hostname."

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        socket.getaddrinfo(parsed.hostname, port)
    except socket.gaierror:
        return f"Could not resolve hostname \"{parsed.hostname}\" — check the URL for typos."
    except Exception as e:
        return f"Could not resolve hostname \"{parsed.hostname}\": {e}"

    try:
        req = urllib.request.Request(
            target_url, method="HEAD",
            headers={"User-Agent": "ArmorGuard-Validator/1.0"},
        )
        urllib.request.urlopen(req, timeout=5)
    except urllib.error.HTTPError:
        pass  # Server responded — even an error status means the host is reachable.
    except urllib.error.URLError as e:
        return f"Target did not respond — it may be down or unreachable ({e.reason})."
    except socket.timeout:
        return "Target did not respond in time — it may be down or unreachable."
    except Exception as e:
        return f"Target did not respond — it may be down or unreachable ({e})."

    return None


def is_local_target(target_url: str) -> bool:
    try:
        parsed = urlparse(target_url)
        hostname = parsed.hostname or parsed.path
        if not hostname:
            return True
        if hostname.lower() in ("localhost", "127.0.0.1", "demo-target", "host.docker.internal"):
            return True
        ip = ip_address(hostname)
        return ip.is_private or ip.is_loopback
    except Exception:
        h = target_url.lower()
        return any(x in h for x in ("localhost", "127.0.0.1", "demo-target", "host.docker.internal", "192.168.", "10.", "169.254."))


def _assert_valid_uuid(scan_id: str) -> None:
    try:
        _uuid.UUID(scan_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Scan not found")


def _finding_row(row: dict) -> Finding:
    return Finding(
        finding_id=row["finding_id"],
        severity=row["severity"],
        title=row["title"],
        description=row["description"],
        remediation=row["remediation"],
        evidence=row.get("evidence"),
        confidence=row.get("confidence", 100),
        created_at=row["created_at"],
    )


def _finding_event(row: dict) -> dict:
    """Convert a stored (snake_case) finding row into the camelCase shape the
    `finding_discovered` WebSocket event uses, so replayed findings match live ones."""
    return {
        "findingId": row["finding_id"],
        "scanId": row.get("scan_id"),
        "severity": row["severity"],
        "title": row["title"],
        "description": row["description"],
        "remediation": row["remediation"],
        "evidence": row.get("evidence"),
        "confidence": row.get("confidence", 100),
        "createdAt": row["created_at"],
    }


def _build_report(row: dict) -> ReportResponse:
    findings = [_finding_row(f) for f in row.get("findings", [])]
    by_sev = SeveritySummary()
    for f in findings:
        setattr(by_sev, f.severity, getattr(by_sev, f.severity) + 1)
    risk_score = min(100, by_sev.Critical * 40 + by_sev.High * 25 + by_sev.Medium * 10 + by_sev.Low * 2)

    fix_prompt = None
    if findings:
        sev_order = ["Critical", "High", "Medium", "Low"]
        sorted_findings = sorted(findings, key=lambda f: sev_order.index(f.severity))
        lines = [f"Fix the following security vulnerabilities found in my application:\n"]
        for i, f in enumerate(sorted_findings, 1):
            rem_short = f.remediation.split(".")[0] + "." if "." in f.remediation else f.remediation[:100]
            lines.append(f"{i}. [{f.severity}] {f.title} — {rem_short}")
        lines.append("\nFor each item: locate the relevant code, implement the fix, and output a brief summary of what was changed.")
        fix_prompt = "\n".join(lines)

    report = ReportResponse(
        scan_id=row["scan_id"],
        target_url=row["target_url"],
        scan_mode=row["scan_mode"],
        summary=ReportSummary(
            risk_score=risk_score,
            total_findings=len(findings),
            by_severity=by_sev,
        ),
        findings=findings,
        fix_prompt=fix_prompt,
    )
    report.report_hash = compute_report_hash(report)
    report.report_signature = sign_report_hash(report.report_hash)
    return report


# --- REST Endpoints ---

@app.get("/health")
def get_health():
    return {"status": "ok", "agent_available": AGENT_AVAILABLE}

@app.get("/config")
def get_config():
    return {"use_mock": os.environ.get("USE_MOCK_ARMORIQ", "false").lower() == "true"}

@app.post("/consent", response_model=ConsentRecord)
def post_consent(request: Request, body: ConsentRequest, tenant_id: str = Depends(verify_jwt)):
    operator_ip = request.client.host if request.client else "127.0.0.1"
    row = insert_consent_record(tenant_id, body.target_url, operator_ip)
    return ConsentRecord(
        consent_id=row["consent_id"],
        target_url=row["target_url"],
        operator_ip=row["operator_ip"],
        timestamp=row["timestamp"],
        acknowledged=row["acknowledged"],
    )


@app.post("/scan", response_model=ScanResponse, responses={400: {"model": ErrorResponse}})
@limiter.limit("5/minute")
async def post_scan(request: Request, body: ScanRequest, background_tasks: BackgroundTasks, tenant_id: str = Depends(verify_jwt)):
    validation_error = await asyncio.to_thread(validate_target_url, body.target_url)
    if validation_error:
        raise HTTPException(status_code=400, detail={"error": "invalid_target_url", "message": validation_error})
    
    if is_local_target(body.target_url) and os.environ.get("DEV_MODE", "false").lower() != "true":
        raise HTTPException(status_code=403, detail={"error": "ssrf_blocked", "message": "Local/Private targets are blocked for security unless DEV_MODE is true."})

    if not is_local_target(body.target_url):
        if not body.consent_id:
            raise HTTPException(status_code=400, detail={"error": "consent_required", "message": "Consent is required for public targets."})
        consent = get_consent_record(tenant_id, body.consent_id)
        if not consent or not consent["acknowledged"]:
            raise HTTPException(status_code=400, detail={"error": "consent_required", "message": "Valid consent acknowledgment not found."})
        if consent["target_url"] != body.target_url:
            raise HTTPException(status_code=400, detail={"error": "consent_required", "message": "Consent target mismatch."})

    if body.scan_mode == "custom" and not body.selected_tools:
        raise HTTPException(status_code=400, detail={"error": "tools_required", "message": "Custom scan mode requires at least one selected tool."})

    row = insert_scan(tenant_id, body.target_url, body.scan_mode, body.selected_tools, body.consent_id)
    background_tasks.add_task(
        _start_scan_background,
        tenant_id, row["scan_id"], row["target_url"], row["scan_mode"], row.get("selected_tools") or [],
    )
    return ScanResponse(scan_id=row["scan_id"], status="started")


@app.get("/scan/{scanId}", response_model=ScanStatusResponse)
def get_scan(scanId: str, tenant_id: str = Depends(verify_jwt)):
    _assert_valid_uuid(scanId)
    row = get_scan_with_findings(tenant_id, scanId)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanStatusResponse(
        scan_id=row["scan_id"],
        target_url=row["target_url"],
        scan_mode=row["scan_mode"],
        status=row["status"],
        progress=row["progress"],
        findings=[_finding_row(f) for f in row.get("findings", [])],
    )


@app.get("/report/{scanId}", response_model=ReportResponse)
def get_report(scanId: str, tenant_id: str = Depends(verify_jwt)):
    _assert_valid_uuid(scanId)
    row = get_scan_with_findings(tenant_id, scanId)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _build_report(row)


@app.get("/report/{scanId}/export")
def get_report_export(scanId: str, tenant_id: str = Depends(verify_jwt)):
    _assert_valid_uuid(scanId)
    row = get_scan_with_findings(tenant_id, scanId)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    pdf_bytes = generate_report_pdf(_build_report(row))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="armorguard-report-{scanId}.pdf"'},
    )


@app.get("/sessions", response_model=SessionsResponse)
def get_sessions(tenant_id: str = Depends(verify_jwt)):
    rows = db_get_sessions(tenant_id)
    return SessionsResponse(sessions=[
        SessionItem(
            scan_id=r["scan_id"],
            target_url=r["target_url"],
            date=r["date"],
            severity_summary=SeveritySummary(**r["severity_summary"]),
        )
        for r in rows
    ])


# --- WebSocket ---

async def _publish(scan_id: str, event: dict) -> None:
    """Fan a (already-persisted) event out via Redis Pub/Sub."""
    await redis_client.publish(f"scan_events:{scan_id}", json.dumps(event))

async def _persist_event(tenant_id: str, scan_id: str, event: dict) -> None:
    """Durably record audit / drift / finding / status events, independent of any WS connection."""
    name = event.get("event")
    data = event.get("data", {})
    if name == "tool_status":
        await asyncio.to_thread(
            insert_audit_log_event, tenant_id, scan_id,
            "tool_call", f"{data.get('tool')} {data.get('status')}", data,
        )
    elif name == "intent_drift_detected":
        await asyncio.to_thread(
            insert_intent_drift_event, tenant_id, scan_id,
            data.get("errorCode", ""), data.get("blockReason", ""),
            data.get("driftClassification", ""), data.get("attemptedAction", ""),
        )
    elif name == "finding_discovered":
        await asyncio.to_thread(
            insert_finding, tenant_id, scan_id,
            data.get("severity"), data.get("title"),
            data.get("description"), data.get("remediation"),
            data.get("evidence"), data.get("confidence", 100),
        )
    elif name == "scan_completed":
        await asyncio.to_thread(update_scan, tenant_id, scan_id, {"status": "completed", "progress": 100})
    elif name in ("scan_failed", "agent_halted"):
        logger.error("Scan %s %s: %s", scan_id, name, data)
        await asyncio.to_thread(update_scan, tenant_id, scan_id, {"status": "failed"})


async def _start_scan_background(tenant_id: str, scan_id: str, target_url: str, scan_mode: str, selected_tools: list) -> None:
    """Sole executor of the agent pipeline, run as a background task so the scan proceeds
    regardless of whether any WS client is connected. Each event is persisted (durable)
    and then published to live WS subscribers, so viewers get a real-time stream without
    re-running anything.

    The active scan guard is an atomic setnx in Redis."""
    # Prevent duplicate runs
    acquired = await redis_client.set(f"active_scan:{scan_id}", "1", nx=True, ex=7200)
    if not acquired:
        return

    # Drive a live progress bar: each finished tool advances progress by 1/total.
    # Capped below 100 so only scan_completed (which sets 100) closes it out.
    try:
        from agent.governance.policies import get_tools_for_mode
        total_tools = len(get_tools_for_mode(scan_mode, selected_tools))
    except Exception:
        total_tools = len(selected_tools) if scan_mode == "custom" else 3
    total_tools = max(total_tools, 1)
    done_tools = 0

    try:
        async def db_broadcast(event: dict) -> None:
            nonlocal done_tools
            await _persist_event(tenant_id, scan_id, event)
            if event.get("event") == "tool_status" and event.get("data", {}).get("status") == "done":
                done_tools += 1
                progress = min(95, round(done_tools / total_tools * 100))
                await asyncio.to_thread(update_scan, tenant_id, scan_id, {"progress": progress})
            await _publish(scan_id, event)

        if AGENT_AVAILABLE:
            await _agent_run_scan(scan_id, target_url, scan_mode, selected_tools, db_broadcast)
        else:
            await db_broadcast({"event": "scan_started", "data": {"scanId": scan_id}})
            await db_broadcast({"event": "agent_reasoning", "data": {"text": "Initializing security checks..."}})
            for tool in ("nmap", "nuclei", "httpx"):
                await db_broadcast({"event": "tool_status", "data": {"tool": tool, "status": "running", "message": f"Running {tool}..."}})
                await db_broadcast({"event": "tool_status", "data": {"tool": tool, "status": "done", "message": f"{tool} complete."}})
            await db_broadcast({"event": "scan_completed", "data": {"scanId": scan_id}})
    except Exception as e:
        await _persist_event(tenant_id, scan_id, {"event": "scan_failed", "data": {"reason": str(e)}})
    finally:
        await redis_client.delete(f"active_scan:{scan_id}")

async def _replay_snapshot(send, row: dict) -> None:
    """Stream the stored state of a scan to a (re)connecting client without re-running
    the agent — used for completed/failed scans and for a second viewer of a live scan."""
    scan_id = row["scan_id"]
    await send({"event": "scan_started", "data": {"scanId": scan_id}})
    for f in row.get("findings", []):
        await send({"event": "finding_discovered", "data": _finding_event(f)})
    status = row["status"]
    if status == "completed":
        await send({"event": "scan_completed", "data": {"scanId": scan_id}})
    elif status == "failed":
        await send({"event": "scan_failed", "data": {"reason": "Scan previously failed"}})
    # status == "running" (already in flight elsewhere): snapshot only, no terminal event.


@app.websocket("/ws/scan/{scanId}")
async def websocket_scan(websocket: WebSocket, scanId: str, token: str = Query(None)):
    """Pure subscriber. The scan itself runs in `_start_scan_background`; this endpoint
    only replays what's already stored and then streams live events as the executor
    publishes them. Multiple viewers and reconnects are safe — none of them re-run the
    agent, and a disconnect never affects the scan."""
    await websocket.accept()
    if not token:
        await websocket.close(code=1008, reason="Missing token")
        return
    try:
        user_res = await asyncio.to_thread(get_db().auth.get_user, token)
        if not user_res or not user_res.user:
            raise ValueError("Invalid token")
        tenant_id = user_res.user.id
    except Exception as e:
        logger.error(f"WS auth failed: {e}")
        await websocket.close(code=1008, reason="Invalid authentication credentials")
        return

    row = await asyncio.to_thread(get_scan_with_findings, tenant_id, scanId)
    if not row:
        try:
            await websocket.send_json({"event": "scan_failed", "data": {"reason": "Scan not found"}})
        except Exception:
            pass
        await websocket.close()
        return

    async def send(event: dict) -> None:
        """Best-effort push to this client; a dead socket must never raise."""
        try:
            await websocket.send_json(event)
        except Exception:
            pass

    pubsub = redis_client.pubsub()
    await pubsub.subscribe(f"scan_events:{scanId}")
    try:
        # Replay everything persisted so far (findings + terminal state for a late joiner).
        await _replay_snapshot(send, row)

        # Already finished: the snapshot delivered the terminal event, nothing to stream.
        if row["status"] != "running":
            return

        # Stream live events from the background executor until the scan ends. The timeout
        # is a safety net: if the executor died without emitting a terminal event, we
        # reconcile from the DB so the client never hangs on "running" forever.
        while True:
            try:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=20)
                if message is None:
                    cur = await asyncio.to_thread(get_scan_with_findings, tenant_id, scanId)
                    if cur and cur["status"] != "running":
                        if cur["status"] == "completed":
                            await send({"event": "scan_completed", "data": {"scanId": scanId}})
                        else:
                            await send({"event": "scan_failed", "data": {"reason": "Scan failed"}})
                        break
                    continue
                
                event = json.loads(message["data"])
                await send(event)
                if event.get("event") in ("scan_completed", "scan_failed", "agent_halted"):
                    break
            except Exception:
                logger.error("WS %s: handler raised in message loop", scanId, exc_info=True)
                break
    except WebSocketDisconnect:
        pass
    except Exception:
        # Never let an unexpected error in the stream loop be swallowed silently.
        logger.error("WS %s: handler raised", scanId, exc_info=True)
    finally:
        try:
            await pubsub.unsubscribe(f"scan_events:{scanId}")
            await pubsub.close()
        except Exception:
            pass
        if websocket.client_state.name != "DISCONNECTED":
            await websocket.close()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)