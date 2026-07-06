from agent.agent import _apply_confidence_and_suppress


def test_default_confidence_stamped_per_tool():
    findings = [{"title": "generic header warning"}]
    kept, suppressed = _apply_confidence_and_suppress("nikto", findings)
    assert suppressed == 0
    assert kept[0]["confidence"] == 50


def test_low_confidence_finding_is_suppressed(monkeypatch):
    import agent.agent as agent_module
    monkeypatch.setattr(agent_module, "CONFIDENCE_SUPPRESSION_THRESHOLD", 40)
    findings = [{"title": "noisy finding", "confidence": 10}, {"title": "solid finding", "confidence": 95}]
    kept, suppressed = _apply_confidence_and_suppress("nuclei", findings)
    assert suppressed == 1
    assert [f["title"] for f in kept] == ["solid finding"]


def test_tool_supplied_confidence_is_not_overridden(monkeypatch):
    import agent.agent as agent_module
    monkeypatch.setattr(agent_module, "CONFIDENCE_SUPPRESSION_THRESHOLD", 0)
    findings = [{"title": "already scored", "confidence": 20}]
    kept, suppressed = _apply_confidence_and_suppress("nmap", findings)
    assert suppressed == 0
    assert kept[0]["confidence"] == 20
