from datetime import datetime
from types import SimpleNamespace

from app.services.scan_flow_narrative import compose_scan_flow_narrative


def _item(id, phase_id, status="completed", tool="httpx", last_error="", created=None, finished=None, metadata=None):
    return SimpleNamespace(
        id=id,
        phase_id=phase_id,
        status=status,
        tool_name=tool,
        last_error=last_error,
        created_at=created or datetime(2026, 11, 24, 18, 20, 16),
        finished_at=finished,
        item_metadata=metadata or {},
    )


def test_flow_narrative_phases_carry_windows_tools_and_waits():
    items = [
        _item(1, "P06", tool="httpx", finished=datetime(2026, 11, 24, 18, 40)),
        _item(2, "P06", status="failed", tool="wafw00f", finished=datetime(2026, 11, 24, 18, 41)),
        _item(3, "P09", status="skipped", tool="nuclei", last_error="waiting_for:P06"),
        _item(4, "P09", tool="nuclei", finished=datetime(2026, 11, 24, 19, 0)),
        # gate drenado na finalização: o motivo original sobrevive na metadata
        _item(5, "P11", status="skipped", tool="zap", last_error="skipped:dependency_gate_drained_at_finalization", metadata={"gate_reason": "waiting_for:P09"}),
    ]

    narrative = compose_scan_flow_narrative(items, {}, [])
    phases = {row["phase_id"]: row for row in narrative["phases"]}

    assert phases["P06"]["status"] == "partial"
    assert phases["P06"]["items"] == 2
    assert phases["P06"]["completed"] == 1
    assert phases["P06"]["top_tools"][0] in {"httpx", "wafw00f"}
    assert phases["P06"]["first_at"]
    assert phases["P06"]["last_at"]
    assert phases["P09"]["waiting_on"] == [{"phase_id": "P06", "items": 1}]
    assert phases["P11"]["waiting_on"] == [{"phase_id": "P09", "items": 1}]

    dependency = [link for link in narrative["links"] if link["kind"] == "dependency_gate"]
    assert dependency == [
        {"from_phase": "P06", "to_phase": "P09", "kind": "dependency_gate", "items": 1, "detail": "itens aguardaram evidência da fase de origem"},
        {"from_phase": "P09", "to_phase": "P11", "kind": "dependency_gate", "items": 1, "detail": "itens aguardaram evidência da fase de origem"},
    ]


def test_flow_narrative_events_cover_requeue_broken_glass_redrain_and_findings():
    items = [
        _item(10, "P16", metadata={"post_scan_redrain": {"at": "2026-11-25T10:00:00", "via": "mcp_async_api_top20_time_budget"}}),
        _item(12, "P16", metadata={"post_scan_redrain": {"at": "2026-11-25T10:01:00", "via": "mcp_async_api_top20_time_budget"}}),
        _item(11, "P10", metadata={"opportunity": {"rule_id": "opp.nuclei_followup", "note": "cheiro de tecnologia", "source_phase_id": "P07"}}),
    ]
    state = {
        "evidence_requeues": [{"at": "2026-11-24T18:23:50", "count": 9}],
        "broken_glass": {"at": "2026-11-24T20:56:26", "status": "auto_finalized", "blocked_work_items": 65},
        "runtime_supervisor": {"history": [
            {"evaluated_at": "2026-11-24T20:00:00", "action": "open_broken_glass", "phase_id": "P13", "status": "unsatisfactory", "diagnosis": {"category": "impossible_state"}},
            {"evaluated_at": "2026-11-24T20:05:00", "action": "open_broken_glass", "phase_id": "P13", "status": "unsatisfactory", "diagnosis": {"category": "impossible_state"}},
            {"evaluated_at": "2026-11-24T20:01:00", "action": "continue"},
        ]},
        "pentest_outcome_learning": {"recent": [
            {"dimension": "tool", "metric_key": "zap-baseline", "ema_precision": 0.5, "updated_at": "2026-11-25T07:44:03"},
        ]},
    }
    findings = [
        SimpleNamespace(verification_status="confirmed", severity="high", title="BOLA no endpoint X", created_at=datetime(2026, 11, 24, 19, 5), tool="api-skill-top20"),
        SimpleNamespace(verification_status="confirmed", severity="medium", title="CORS permissivo", created_at=datetime(2026, 11, 24, 19, 4), tool="zap-baseline"),
        SimpleNamespace(verification_status="refuted", severity="low", title="falso positivo", created_at=datetime(2026, 11, 24, 19, 6), tool="nuclei"),
    ]

    narrative = compose_scan_flow_narrative(items, state, findings)
    kinds = [event["kind"] for event in narrative["events"]]

    assert "evidence_requeue" in kinds
    assert "broken_glass" in kinds
    assert "opportunity" in kinds
    assert "finding" in kinds
    # redrenagens agrupadas por fase+via
    redrain_events = [event for event in narrative["events"] if event["kind"] == "redrain"]
    assert len(redrain_events) == 1
    assert "2 item(ns)" in redrain_events[0]["title"]
    # ação repetida do supervisor é agrupada com contador
    supervisor_events = [event for event in narrative["events"] if event["kind"] == "supervisor"]
    assert len(supervisor_events) == 1
    assert "(2×)" in supervisor_events[0]["title"]
    # achado refutado não vira marco; confirmados até medium entram e a
    # ordenação final dos eventos é cronológica (CORS 19:04 antes de BOLA 19:05)
    finding_events = [event for event in narrative["events"] if event["kind"] == "finding"]
    assert [event["title"] for event in finding_events] == [
        "Achado MEDIUM confirmado: CORS permissivo",
        "Achado HIGH confirmado: BOLA no endpoint X",
    ]
    timestamps = [event["at"] for event in narrative["events"]]
    assert timestamps == sorted(timestamps)
    # o evento de cheiro aponta a fase de origem
    opp = next(event for event in narrative["events"] if event["kind"] == "opportunity")
    assert opp["link_phase_id"] == "P07"

    evolution = narrative["evolution"]
    assert evolution["evidence_requeued_items"] == 9
    assert evolution["redrained_items"] == 2
    assert evolution["opportunity_items"] == 1
    assert evolution["learning"]["samples"] == 1
    assert evolution["learning"]["ema_precision_avg"] == 0.5
    assert evolution["supervisor_actions"][0]["action"] == "open_broken_glass"

    redrain_link = [link for link in narrative["links"] if link["kind"] == "quality_gap_redrain"]
    assert redrain_link and redrain_link[0]["from_phase"] == "P21" and redrain_link[0]["to_phase"] == "P16"
    opp_link = [link for link in narrative["links"] if link["kind"] == "opportunity"]
    assert opp_link and opp_link[0]["from_phase"] == "P07" and opp_link[0]["to_phase"] == "P10"


def test_flow_narrative_empty_scan_is_graceful():
    narrative = compose_scan_flow_narrative([], {}, [])

    assert narrative["phases"] == []
    assert narrative["events"] == []
    assert narrative["links"] == []
    assert narrative["evolution"]["learning"]["samples"] == 0
