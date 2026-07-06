import asyncio

from agent import agent as agent_module
from agent.governance.armoriq_client import client as armoriq_client


def _make_broadcast():
    events = []

    async def broadcast(event):
        events.append(event)

    return broadcast, events


def test_invoke_called_once_per_tool_per_scan(monkeypatch):
    """The governance gate (_armoriq_gate -> armoriq_client.invoke) must be called
    exactly once per scanner per scan — this is the guarantee Phase 1 exists to make:
    every tool actually passes through ArmorIQ's policy engine, not just some of them."""

    tools = ["nmap", "katana", "ffuf", "httpx", "nuclei"]  # default mode, in order

    # Stub every underlying scanner so no real subprocess/binary runs; each just
    # proves the pipeline reached it and returns no findings.
    monkeypatch.setattr(agent_module, "run_nmap_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_module, "run_katana_crawl", lambda *a, **k: ([], []))
    monkeypatch.setattr(agent_module, "run_ffuf_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_module, "run_httpx_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_module, "run_nuclei_scan", lambda *a, **k: [])

    # Skip the LLM summary entirely — it is not part of the per-tool governance
    # guarantee this test asserts, and must not require a real LLM API key/network.
    async def _no_summary(deps, results):
        return None
    monkeypatch.setattr(agent_module, "_summarize", _no_summary)

    invoke_calls = []
    real_invoke = armoriq_client.invoke

    def counting_invoke(*args, **kwargs):
        invoke_calls.append(kwargs.get("action"))
        return real_invoke(*args, **kwargs)

    monkeypatch.setattr(armoriq_client, "invoke", counting_invoke)

    broadcast, events = _make_broadcast()
    asyncio.run(agent_module.run_scan(
        scan_id="test-scan-1",
        target_url="http://localhost:5000",
        scan_mode="default",
        selected_tools=[],
        broadcast=broadcast,
    ))

    for tool in tools:
        assert invoke_calls.count(tool) == 1, (
            f"Expected exactly one ArmorIQ invoke() call for '{tool}', "
            f"got {invoke_calls.count(tool)}. All calls: {invoke_calls}"
        )

    assert not any(e["event"] == "intent_drift_detected" for e in events)
    assert any(e["event"] == "scan_completed" for e in events)


def test_out_of_scope_action_is_blocked(monkeypatch):
    """Sanity check for the same gate in the other direction: an action ArmorIQ's
    plan-binding rejects must actually halt the scan via a real invoke() call, not a
    hand-written string comparison (this is the Phase 1 fix — see Project_mark2.md)."""
    from agent.agent import ScanContext, _armoriq_gate
    from armoriq_sdk import IntentMismatchException

    async def _run():
        plan = agent_module.build_armoriq_plan(["nmap"], "http://localhost:5000", "default")
        plan_capture = armoriq_client.capture_plan(
            llm="test", prompt="test plan", plan=plan,
        )
        intent_token = armoriq_client.get_intent_token(plan_capture, validity_seconds=60.0)
        deps = ScanContext(
            scan_id="test-scan-2",
            target_url="http://localhost:5000",
            scan_mode="default",
            selected_tools=["nmap"],
            broadcast=lambda e: asyncio.sleep(0),
            intent_token=intent_token,
        )
        # "sqlmap" was never bound into this plan, so ArmorIQ must reject it.
        await _armoriq_gate(deps, "sqlmap", "http://localhost:5000")

    raised = False
    try:
        asyncio.run(_run())
    except IntentMismatchException:
        raised = True
    assert raised, "Expected _armoriq_gate to reject an action not present in the bound plan"
