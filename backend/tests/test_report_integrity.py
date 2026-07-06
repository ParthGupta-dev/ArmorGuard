import sys
from pathlib import Path
from types import SimpleNamespace

_BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from report_integrity import compute_report_hash, sign_report_hash, verify_report_signature


class _Summary:
    def __init__(self, **kw):
        self._kw = kw

    def model_dump(self):
        return self._kw


def _make_report(findings, target_url="http://localhost:5000"):
    return SimpleNamespace(
        scan_id="scan-1",
        target_url=target_url,
        scan_mode="default",
        summary=_Summary(risk_score=40, total_findings=len(findings)),
        findings=findings,
    )


def _finding(fid, title="Finding", confidence=90):
    return SimpleNamespace(
        finding_id=fid, severity="High", title=title,
        description="desc", remediation="fix it",
        evidence=None, confidence=confidence,
    )


def test_hash_is_deterministic_for_same_content():
    report_a = _make_report([_finding("f1")])
    report_b = _make_report([_finding("f1")])
    assert compute_report_hash(report_a) == compute_report_hash(report_b)


def test_hash_changes_if_findings_change():
    report_a = _make_report([_finding("f1", confidence=90)])
    report_b = _make_report([_finding("f1", confidence=10)])
    assert compute_report_hash(report_a) != compute_report_hash(report_b)


def test_signature_round_trips():
    report = _make_report([_finding("f1")])
    h = compute_report_hash(report)
    sig = sign_report_hash(h)
    assert verify_report_signature(h, sig)
    assert not verify_report_signature(h, "tampered-signature")
    assert not verify_report_signature("tampered-hash", sig)
