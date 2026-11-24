"""M8 — attack chains tipadas + integridade referencial na escrita."""
from __future__ import annotations

from app.services.attack_path_correlation import _edge_relation, correlate_attack_signals

_HOST = "https://x.test/api/1"


def _signal(id_, family, status, evidence=True):
    return {
        "id": id_,
        "family": family,
        "target": _HOST,
        "title": f"{family} on {_HOST}",
        "severity": "high",
        "status": status,
        "confidence": 0.8,
        "evidence_ids": ["E-" + id_] if evidence else [],
    }


def test_edges_tipadas_ligam_passos_consecutivos():
    signals = [
        _signal("1", "exposed_git", "confirmed"),        # credential_access
        _signal("2", "idor_bola", "confirmed"),          # privilege_escalation
        _signal("3", "data_exposure", "candidate"),      # impact
    ]

    paths = correlate_attack_signals(signals)

    assert len(paths) == 1
    edges = paths[0]["edges"]
    assert [(e["from_signal"], e["to_signal"]) for e in edges] == [("1", "2"), ("2", "3")]
    assert edges[0]["relation"] == "escalates_to"
    assert edges[1]["relation"] == "achieves_impact"


def test_relacao_de_aresta_por_estagio():
    assert _edge_relation("credential_access", "initial_access") == "enables"
    assert _edge_relation("ssrf", "lateral_movement") == "pivots_to"
    assert _edge_relation("collection", "execution") == "leads_to"
    assert _edge_relation("discovery", "discovery") == "corroborates"


def test_integridade_na_escrita_rebaixa_confirmed_sem_evidencia():
    signals = [
        _signal("1", "exposed_git", "confirmed"),                   # com evidência
        _signal("2", "rce", "confirmed", evidence=False),           # SEM evidência
        _signal("3", "data_exposure", "confirmed"),                 # impact com evidência
    ]

    paths = correlate_attack_signals(signals, enforce_evidence_integrity=True)

    assert len(paths) == 1
    path = paths[0]
    steps = {s["signal_id"]: s for s in path["steps"]}
    assert steps["1"]["confirmed"] is True
    assert steps["2"]["confirmed"] is False
    assert steps["2"]["integrity_demoted"] is True
    assert path["integrity_demoted_steps"] == ["2"]
    assert path["chain_proven"] is False  # elo sem prova não sustenta cadeia


def test_sem_enforce_comportamento_legado_preservado():
    signals = [
        _signal("1", "exposed_git", "confirmed", evidence=False),
        _signal("2", "rce", "confirmed", evidence=False),
        _signal("3", "data_exposure", "confirmed", evidence=False),
    ]

    paths = correlate_attack_signals(signals)

    # caller analítico (sem escrita) mantém a leitura antiga
    assert all(s["confirmed"] for p in paths for s in p["steps"])
