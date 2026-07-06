"""Report integrity: hash + HMAC signature over a scan report's content.

The hash covers findings/summary/target only (not a "generated at" timestamp), so
re-fetching the same completed scan's report always reproduces the same hash — the
point is proving the *findings* weren't tampered with between generation and review,
not stamping a fresh value on every request.

REPORT_SIGNING_KEY is read via agent.secrets_provider.get_secret(), so it can come
from AWS Secrets Manager / Vault in production instead of a plain env var.
"""
import hashlib
import hmac
import json

from agent.secrets_provider import get_secret

_DEFAULT_SIGNING_KEY = "placeholder-report-signing-key"


def _canonical_payload(report) -> bytes:
    payload = {
        "scan_id": report.scan_id,
        "target_url": report.target_url,
        "scan_mode": report.scan_mode,
        "summary": report.summary.model_dump(),
        "findings": [
            {
                "finding_id": f.finding_id,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "remediation": f.remediation,
                "evidence": f.evidence,
                "confidence": f.confidence,
            }
            for f in sorted(report.findings, key=lambda f: f.finding_id)
        ],
    }
    return json.dumps(payload, sort_keys=True, default=str).encode("utf-8")


def compute_report_hash(report) -> str:
    return hashlib.sha256(_canonical_payload(report)).hexdigest()


def sign_report_hash(report_hash: str) -> str:
    key = get_secret("REPORT_SIGNING_KEY", _DEFAULT_SIGNING_KEY)
    return hmac.new(key.encode("utf-8"), report_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_report_signature(report_hash: str, signature: str) -> bool:
    return hmac.compare_digest(sign_report_hash(report_hash), signature)
