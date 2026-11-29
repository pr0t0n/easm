"""attack_chain_synthesis: só cadeias 'proven' viram finding composto, com
evidência hop a hop e relações entre elos."""
from app.services.attack_chain_synthesis import synthesize_chain_findings


def _path(status, steps):
    return {
        "attack_path_id": "AP-abc123",
        "status": status,
        "confidence": 0.9,
        "steps": steps,
        "edges": [
            {"from_signal": "F-1", "to_signal": "F-2", "from_stage": "credential_access",
             "to_stage": "initial_access", "relation": "enables"},
        ],
    }


_STEPS = [
    {"step": 1, "signal_id": "F-1", "family": "secret_exposure", "stage": "credential_access",
     "family_label": "Segredo exposto em JS", "target": "https://t.local/main.js",
     "severity": "high", "confirmed": True, "evidence_ids": ["EV-10"]},
    {"step": 2, "signal_id": "F-2", "family": "jwt", "stage": "initial_access",
     "family_label": "Token forjado aceito", "target": "https://t.local/rest/user/login",
     "severity": "critical", "confirmed": True, "evidence_ids": ["EV-11"]},
    {"step": 3, "signal_id": "F-3", "family": "idor_bola", "stage": "privilege_escalation",
     "family_label": "Leitura cruzada A→B", "target": "https://t.local/rest/basket/9",
     "severity": "high", "confirmed": True, "evidence_ids": ["EV-12"]},
]


def test_cadeia_proven_vira_finding_composto_com_hops():
    raw = synthesize_chain_findings([_path("proven", _STEPS)])

    assert len(raw) == 1
    finding = raw[0]
    assert finding["severity"] == "critical"
    assert finding["details"]["kind"] == "attack_chain_proven"
    evidence = finding["details"]["evidence"]
    assert "Segredo exposto em JS" in evidence
    assert "EV-11" in evidence
    assert "EV-12" in evidence
    assert "credential_access -[enables]-> initial_access" in evidence
    assert finding["details"]["chain"]["steps"][1]["family"] == "jwt"


def test_cadeia_candidate_nao_vira_finding():
    assert synthesize_chain_findings([_path("candidate", _STEPS)]) == []
    assert synthesize_chain_findings([_path("blocker", _STEPS)]) == []


def test_cadeia_com_um_elo_so_nao_vira_finding():
    assert synthesize_chain_findings([_path("proven", _STEPS[:1])]) == []


def test_severidade_high_quando_nenhum_elo_critico():
    steps = [dict(s, severity="high") for s in _STEPS]
    raw = synthesize_chain_findings([_path("proven", steps)])
    assert raw[0]["severity"] == "high"
    assert raw[0]["risk_score"] == 9
