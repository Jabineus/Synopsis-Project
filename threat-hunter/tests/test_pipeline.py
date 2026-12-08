import os
from pathlib import Path

import pytest

from threathunter.attack_mapper import AttackKB
from threathunter.ingest import from_hypothesis, from_text, load_file
from threathunter.llm_client import strict_json_schema
from threathunter.models import LLMExtraction, LLMIOC, LLMTechnique, Usage
from threathunter.pipeline import run_pipeline, to_markdown

KB = AttackKB.from_stix(Path(__file__).parent / "fixtures" / "mini_attack.json")
REPORT = Path(__file__).resolve().parents[1] / "data" / "mock_reports" / "01_ransomware_nightvault.md"


class FakeClient:
    """Stands in for ClaudeClient; returns a canned extraction."""

    def __init__(self, extraction):
        self.extraction = extraction
        self.calls = []

    def structured(self, **kwargs):
        self.calls.append(kwargs)
        return self.extraction, Usage(model=kwargs["model"], served_by=kwargs["model"], input_tokens=10, output_tokens=5)


def make_extraction(**over):
    base = dict(summary="s", threat_actors=[], malware=[], tools=[], iocs=[], behaviours=[], techniques=[],
                targeted_sectors=[], targeted_platforms=[])
    base.update(over)
    return LLMExtraction(**base)


def test_strict_schema_shape():
    schema = strict_json_schema(LLMExtraction)
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(LLMExtraction.model_fields)
    for d in schema["$defs"].values():
        if d.get("type") == "object":
            assert d["additionalProperties"] is False


def test_pipeline_merges_and_validates():
    text = "Beacon to hxxps://evil[.]com/x from 203.0.113.5 using PowerShell."
    ext = make_extraction(
        iocs=[LLMIOC(type="domain", value="evil[.]com", context="C2"),
              LLMIOC(type="ipv4", value="198.51.100.99", context="hallucinated")],
        techniques=[LLMTechnique(technique_id="T1059.001", technique_name="PowerShell", tactic="Execution",
                                 behaviour="ps", evidence="using PowerShell", basis="observed", confidence="high"),
                    LLMTechnique(technique_id="T7777", technique_name="Fake", tactic="Execution",
                                 behaviour="?", evidence="?", basis="inferred", confidence="low")])
    client = FakeClient(ext)
    result = run_pipeline(from_text(text), model="claude-haiku-5-5", effort="low", client=client, kb=KB)

    domain = next(i for i in result.iocs if i.value == "evil.com")
    assert set(domain.sources) == {"regex", "llm"} and "C2" in domain.context
    assert all(i.value != "198.51.100.99" for i in result.iocs)  # hallucination dropped
    assert [m.technique_id for m in result.attack_mappings] == ["T1059.001"]
    assert len(result.rejected_mappings) == 1
    assert any("198.51.100.99" in w for w in result.warnings)
    # the ATT&CK catalogue is sent in the cached system block
    assert "T1059.001" in client.calls[0]["system"][0]["text"]
    assert "#" in to_markdown(result)


def test_hypothesis_mode_prompt():
    client = FakeClient(make_extraction())
    run_pipeline(from_hypothesis("Actor may abuse OAuth apps"), model="claude-haiku-5-5", client=client, kb=KB)
    assert "HYPOTHESIS" in client.calls[0]["system"][1]["text"]


def test_offline_mode_regex_only():
    result = run_pipeline(load_file(REPORT), use_llm=False, kb=KB)
    assert any(i.value == "update-cdn-microsoft.com" for i in result.iocs)
    assert not result.attack_mappings


def test_ingest_rejects_empty():
    with pytest.raises(ValueError):
        from_text("   ")


@pytest.mark.live
def test_live_claude_connection():
    """Real API call - run with: pytest -m live"""
    if not os.getenv("ANTHROPIC_API_KEY"):
        pytest.skip("ANTHROPIC_API_KEY not set")
    from threathunter.attack_mapper import load_kb
    result = run_pipeline(from_hypothesis("An attacker may be using PowerShell to download malware."),
                          model="claude-haiku-5-5", effort="low", kb=load_kb())
    assert result.attack_mappings
