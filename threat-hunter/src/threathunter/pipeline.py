"""Pipeline orchestration.

    ingest -> regex IOC extraction -> LLM extraction -> IOC merge/verification
           -> ATT&CK validation & enrichment -> AnalysisResult

Later milestones add stages that consume AnalysisResult (hunt plan, Sigma rules,
detection opportunities) without changing the stages above.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Callable

from .attack_mapper import AttackKB, load_kb
from .config import get_settings
from .ingest import IngestedInput
from .ioc_extractor import extract_iocs, refang
from .llm_client import ClaudeClient
from .llm_extractor import extract_with_llm
from .models import IOC, AnalysisResult, AttackMapping, IOCType, LLMExtraction

log = logging.getLogger(__name__)

ProgressFn = Callable[[str], None]


def _ioc_key(t, value: str) -> tuple:
    return (t, value.strip().rstrip("\\/").lower())


def merge_iocs(regex_iocs: list[IOC], llm: LLMExtraction, source_text: str) -> tuple[list[IOC], list[str]]:
    """Merge regex and LLM IOCs. LLM IOCs that don't appear in the source are dropped (hallucination guard)."""
    warnings: list[str] = []
    merged: dict[tuple, IOC] = {_ioc_key(i.type, i.value): i.model_copy(deep=True) for i in regex_iocs}
    haystack = refang(source_text).lower()

    for li in llm.iocs:
        value = refang(li.value).strip()
        key = _ioc_key(li.type, value)
        if key in merged:
            ioc = merged[key]
            if "llm" not in ioc.sources:
                ioc.sources.append("llm")
            if li.context and li.context not in ioc.context:
                ioc.context = f"{li.context}; {ioc.context}" if ioc.context else li.context
            continue
        # Same value, different type label (e.g. regex says domain, LLM says url host) -> attach context
        same_value = next((i for k, i in merged.items() if k[1] == key[1]), None)
        if same_value:
            if "llm" not in same_value.sources:
                same_value.sources.append("llm")
            if li.context and not same_value.context:
                same_value.context = li.context
            continue
        if value.lower() not in haystack:
            warnings.append(f"Dropped LLM IOC not found in source text: {li.type.value} '{value}'")
            continue
        merged[key] = IOC(type=li.type, value=value, context=li.context, sources=["llm"])

    order = list(IOCType)
    return sorted(merged.values(), key=lambda i: (order.index(i.type), i.value.lower())), warnings


def run_pipeline(
    doc: IngestedInput,
    *,
    model: str | None = None,
    effort: str | None = None,
    client: ClaudeClient | None = None,
    kb: AttackKB | None = None,
    use_llm: bool = True,
    progress: ProgressFn | None = None,
) -> AnalysisResult:
    settings = get_settings()
    model = model or settings.model
    effort = effort or settings.effort
    say = progress or (lambda msg: log.info(msg))

    result = AnalysisResult(input_type=doc.input_type, source_name=doc.source_name)

    # Stage 1: deterministic IOC extraction
    say("Extracting IOCs with regex...")
    regex_iocs = extract_iocs(doc.text)

    # ATT&CK knowledge base (optional but strongly recommended)
    if kb is None:
        try:
            kb = load_kb()
        except FileNotFoundError as exc:
            result.warnings.append(f"{exc} ATT&CK IDs will not be validated.")

    if not use_llm:
        result.iocs = regex_iocs
        result.warnings.append("LLM stage skipped (offline mode): only regex IOCs extracted.")
        return result

    # Stage 2: LLM extraction
    say(f"Analysing with {model} (effort={effort})...")
    client = client or ClaudeClient()
    extraction, usage = extract_with_llm(
        client, doc, model=model, effort=effort,
        catalogue=kb.compact_catalogue() if kb else None,
        max_tokens=settings.max_tokens,
    )
    result.usage = usage
    if usage.served_by and usage.served_by != model:
        result.warnings.append(f"Request was served by fallback model {usage.served_by}.")

    # Stage 3: merge + verify IOCs
    say("Merging and verifying IOCs...")
    result.iocs, ioc_warnings = merge_iocs(regex_iocs, extraction, doc.text)
    result.warnings.extend(ioc_warnings)

    # Stage 4: ATT&CK mapping
    say("Validating ATT&CK mappings...")
    if kb:
        accepted, rejected = kb.map_all(extraction.techniques)
        result.attack_mappings, result.rejected_mappings = accepted, rejected
        for r in rejected:
            result.warnings.append(f"Rejected ATT&CK mapping {r.technique_id}: {r.note}")
    else:
        result.attack_mappings = [
            AttackMapping(technique_id=t.technique_id, technique_name=t.technique_name, tactics=[t.tactic],
                          behaviour=t.behaviour, evidence=t.evidence, basis=t.basis, confidence=t.confidence)
            for t in extraction.techniques
        ]

    result.summary = extraction.summary
    result.threat_actors = extraction.threat_actors
    result.malware = extraction.malware
    result.tools = extraction.tools
    result.behaviours = extraction.behaviours
    result.targeted_sectors = extraction.targeted_sectors
    result.targeted_platforms = extraction.targeted_platforms
    say("Done.")
    return result


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Stealth", "Defense Impairment", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]


def group_by_tactic(result: AnalysisResult) -> dict[str, list]:
    groups: dict[str, list] = defaultdict(list)
    for m in result.attack_mappings:
        for tactic in m.tactics or ["Unknown"]:
            groups[tactic].append(m)
    return dict(sorted(groups.items(), key=lambda kv: TACTIC_ORDER.index(kv[0]) if kv[0] in TACTIC_ORDER else 99))


def to_markdown(result: AnalysisResult) -> str:
    md = [f"# Threat Analysis: {result.source_name}", "",
          f"*Input type:* {result.input_type}  ", f"*Model:* {result.usage.model or 'n/a'}", ""]
    if result.summary:
        md += ["## Summary", result.summary, ""]

    def entities(title, items):
        if items:
            md.extend([f"## {title}"] + [f"- **{e.name}**: {e.description}" for e in items] + [""])

    entities("Threat actors", result.threat_actors)
    entities("Malware", result.malware)
    entities("Tools", result.tools)

    if result.iocs:
        md += ["## Indicators of compromise", "", "| Type | Value | Context | Source |", "|---|---|---|---|"]
        md += [f"| {i.type.value} | `{i.value}` | {i.context} | {', '.join(i.sources)} |" for i in result.iocs]
        md.append("")
    if result.behaviours:
        md += ["## Attacker behaviours", ""]
        md += [f"- {b.description} *({b.basis})*: \"{b.evidence}\"" for b in result.behaviours]
        md.append("")
    if result.attack_mappings:
        md += ["## MITRE ATT&CK mapping", ""]
        for tactic, maps in group_by_tactic(result).items():
            md.append(f"### {tactic}")
            for m in maps:
                md.append(f"- [{m.technique_id}]({m.url}) {m.technique_name} ({m.confidence}, {m.basis}): {m.behaviour}")
            md.append("")
    if result.warnings:
        md += ["## Warnings", ""] + [f"- {w}" for w in result.warnings] + [""]
    return "\n".join(md)
