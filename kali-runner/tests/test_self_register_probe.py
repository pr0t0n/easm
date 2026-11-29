"""self_register_probe: descoberta de security question e ordem dos payloads.

Apps que exigem security question no registro (convenção comum Express/Angular)
rejeitam os field sets simples com 400 — o probe precisa descobrir o id da
pergunta no catálogo público e colocar os shapes com pergunta na frente.
"""
import importlib.util
import json
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "self_register_probe",
    Path(__file__).resolve().parents[1] / "profiles" / "self_register_probe.py",
)
probe = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(probe)


def test_find_security_question_id_catalogo_data_list():
    body = json.dumps({"data": [{"id": 3, "question": "Pet?"}, {"id": 5}]})
    assert probe._find_security_question_id(body) == 3


def test_find_security_question_id_lista_direta_e_invalidos():
    assert probe._find_security_question_id(json.dumps([{"id": 7}])) == 7
    assert probe._find_security_question_id("not json") is None
    assert probe._find_security_question_id(json.dumps({"data": []})) is None
    assert probe._find_security_question_id(json.dumps({"html": "<p>404</p>"})) is None


def test_field_sets_com_security_question_vao_na_frente(monkeypatch):
    monkeypatch.setattr(probe, "_discover_security_question_id", lambda origin: 4)

    field_sets = probe._registration_field_sets("http://target.local")

    first = field_sets[0]
    assert first["securityQuestion"] == {"id": 4, "answer": probe._SQ_ANSWER}
    assert first["passwordRepeat"] == first["password"]
    assert field_sets[1]["securityQuestion"] == 4
    assert field_sets[1]["securityAnswer"] == probe._SQ_ANSWER
    # shapes simples continuam disponíveis como fallback
    assert all("securityQuestion" not in fs for fs in field_sets[2:])


def test_field_sets_sem_catalogo_mantem_apenas_shapes_simples(monkeypatch):
    monkeypatch.setattr(probe, "_discover_security_question_id", lambda origin: None)

    field_sets = probe._registration_field_sets("http://target.local")

    assert all("securityQuestion" not in fs for fs in field_sets)
    assert len(field_sets) == len(probe._REG_FIELD_SETS)
