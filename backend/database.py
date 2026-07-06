from typing import Optional
from supabase import create_client, Client
from dotenv import load_dotenv

from agent.secrets_provider import get_secret

load_dotenv()

_client: Optional[Client] = None


def get_db() -> Client:
    global _client
    if _client is None:
        # Routed through get_secret() so SECRETS_PROVIDER=aws|vault can supply these
        # from a managed store instead of plain env vars in production.
        supabase_url = get_secret("SUPABASE_URL")
        supabase_key = get_secret("SUPABASE_KEY")
        if not supabase_url or not supabase_key:
            raise RuntimeError("SUPABASE_URL/SUPABASE_KEY not available from the configured secrets provider")
        _client = create_client(supabase_url, supabase_key)
    return _client


def insert_consent_record(tenant_id: str, target_url: str, operator_ip: str) -> dict:
    res = get_db().table("consent_records").insert({
        "tenant_id": tenant_id,
        "target_url": target_url,
        "operator_ip": operator_ip,
        "acknowledged": True,
    }).execute()
    return res.data[0]


def get_consent_record(tenant_id: str, consent_id: str) -> Optional[dict]:
    res = get_db().table("consent_records").select("*").eq("tenant_id", tenant_id).eq("consent_id", consent_id).execute()
    return res.data[0] if res.data else None


def insert_scan(tenant_id: str, target_url: str, scan_mode: str, selected_tools: Optional[list], consent_id: Optional[str]) -> dict:
    res = get_db().table("scans").insert({
        "tenant_id": tenant_id,
        "target_url": target_url,
        "scan_mode": scan_mode,
        "selected_tools": selected_tools or [],
        "consent_id": consent_id,
    }).execute()
    return res.data[0]


def get_scan_with_findings(tenant_id: str, scan_id: str) -> Optional[dict]:
    try:
        res = get_db().table("scans").select("*, findings(*)").eq("tenant_id", tenant_id).eq("scan_id", scan_id).execute()
        return res.data[0] if res.data else None
    except Exception:
        return None


def update_scan(tenant_id: str, scan_id: str, updates: dict) -> None:
    get_db().table("scans").update(updates).eq("tenant_id", tenant_id).eq("scan_id", scan_id).execute()


def insert_finding(tenant_id: str, scan_id: str, severity: str, title: str, description: str,
                   remediation: str, evidence: Optional[str], confidence: int = 100) -> dict:
    res = get_db().table("findings").insert({
        "tenant_id": tenant_id,
        "scan_id": scan_id,
        "severity": severity,
        "title": title,
        "description": description,
        "remediation": remediation,
        "evidence": evidence,
        "confidence": confidence,
    }).execute()
    return res.data[0]


def get_sessions(tenant_id: str) -> list:
    res = get_db().table("scans") \
        .select("scan_id, target_url, created_at, findings(severity)") \
        .eq("tenant_id", tenant_id) \
        .order("created_at", desc=True) \
        .execute()
    sessions = []
    for scan in (res.data or []):
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for f in scan.get("findings", []):
            if f["severity"] in summary:
                summary[f["severity"]] += 1
        sessions.append({
            "scan_id": scan["scan_id"],
            "target_url": scan["target_url"],
            "date": scan["created_at"],
            "severity_summary": summary,
        })
    return sessions


def insert_audit_log_event(tenant_id: str, scan_id: str, event_type: str, message: str,
                            metadata: Optional[dict] = None) -> None:
    get_db().table("audit_log_events").insert({
        "tenant_id": tenant_id,
        "scan_id": scan_id,
        "event_type": event_type,
        "message": message,
        "metadata": metadata or {},
    }).execute()


def insert_intent_drift_event(tenant_id: str, scan_id: str, error_code: str, block_reason: str,
                               drift_classification: str, attempted_action: str) -> None:
    get_db().table("intent_drift_events").insert({
        "tenant_id": tenant_id,
        "scan_id": scan_id,
        "error_code": error_code,
        "block_reason": block_reason,
        "drift_classification": drift_classification,
        "attempted_action": attempted_action,
    }).execute()
