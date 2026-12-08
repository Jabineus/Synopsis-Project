from pathlib import Path

import pytest

from threathunter.attack_mapper import AttackKB
from threathunter.models import LLMTechnique

FIXTURE = Path(__file__).parent / "fixtures" / "mini_attack.json"


@pytest.fixture(scope="module")
def kb():
    return AttackKB.from_stix(FIXTURE)


def tech(tid, name="x", tactic="Execution"):
    return LLMTechnique(technique_id=tid, technique_name=name, tactic=tactic, behaviour="b",
                        evidence="e", basis="observed", confidence="high")


def test_loads_and_names_subtechniques(kb):
    assert kb.get("T1059.001").name == "Command and Scripting Interpreter: PowerShell"
    assert kb.get("T1003").tactics == ["Credential Access"]
    assert "T1086" not in kb.compact_catalogue()  # revoked excluded


def test_valid_id_enriched(kb):
    m = kb.validate(tech("t1059.001", "PowerShell"))
    assert m.validated and m.technique_id == "T1059.001"
    assert m.url == "https://attack.mitre.org/techniques/T1059/001/"


def test_unknown_id_rejected(kb):
    m = kb.validate(tech("T9999", "Made Up"))
    assert not m.validated and "does not exist" in m.note


def test_unknown_id_recovered_by_name(kb):
    m = kb.validate(tech("T9999", "OS Credential Dumping"))
    assert m.validated and m.technique_id == "T1003"


def test_revoked_replaced(kb):
    m = kb.validate(tech("T1086", "PowerShell"))
    assert m.validated and m.technique_id == "T1059.001" and "revoked" in m.note


def test_deprecated_rejected(kb):
    assert not kb.validate(tech("T1999")).validated


def test_malformed_rejected(kb):
    assert not kb.validate(tech("Execution", "nonsense")).validated


def test_map_all_dedupes(kb):
    a = tech("T1059.001", "PowerShell")
    b = tech("T1059.001", "PowerShell").model_copy(update={"confidence": "low", "behaviour": "other"})
    accepted, rejected = kb.map_all([b, a, tech("T0000")])
    assert len(accepted) == 1 and accepted[0].confidence == "high"
    assert len(rejected) == 1
