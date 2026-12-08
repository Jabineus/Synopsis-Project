"""Pydantic data models shared by every pipeline stage.

`LLMExtraction` is the schema Claude must return (structured output).
`AnalysisResult` is the final pipeline output consumed by the UI, CLI and
(in later milestones) the hunt-plan and Sigma generators.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


class IOCType(str, Enum):
    ipv4 = "ipv4"
    ipv6 = "ipv6"
    domain = "domain"
    url = "url"
    md5 = "md5"
    sha1 = "sha1"
    sha256 = "sha256"
    email = "email"
    cve = "cve"
    file_path = "file_path"
    file_name = "file_name"
    registry_key = "registry_key"
    other = "other"


Basis = Literal["observed", "inferred"]
Confidence = Literal["high", "medium", "low"]


# ---------------------------------------------------------------------------
# Schema returned by Claude (keep it flat and simple for structured outputs)
# ---------------------------------------------------------------------------
class LLMIOC(BaseModel):
    type: IOCType
    value: str = Field(description="The indicator exactly as written, refanged (hxxp->http, [.]->.)")
    context: str = Field(description="Short note on the IOC's role, e.g. 'C2 server', 'dropper hash'")


class LLMBehaviour(BaseModel):
    description: str = Field(description="Concise description of the attacker behaviour")
    evidence: str = Field(description="Short verbatim quote from the input supporting this, or the hypothesis text")
    basis: Basis


class LLMEntity(BaseModel):
    name: str
    description: str = Field(description="One sentence on what it is / how it was used")


class LLMTechnique(BaseModel):
    technique_id: str = Field(description="MITRE ATT&CK Enterprise ID, e.g. T1059.001 (prefer sub-techniques)")
    technique_name: str
    tactic: str = Field(description="ATT&CK tactic name, e.g. 'Execution'")
    behaviour: str = Field(description="Which behaviour in the input this maps to")
    evidence: str = Field(description="Short verbatim quote from the input, or the hypothesis reasoning")
    basis: Basis
    confidence: Confidence


class LLMExtraction(BaseModel):
    summary: str = Field(description="2-4 sentence summary of the threat")
    threat_actors: list[LLMEntity]
    malware: list[LLMEntity]
    tools: list[LLMEntity] = Field(description="Legitimate or offensive tools used (e.g. PsExec, Cobalt Strike, rclone)")
    iocs: list[LLMIOC]
    behaviours: list[LLMBehaviour]
    techniques: list[LLMTechnique]
    targeted_sectors: list[str]
    targeted_platforms: list[str] = Field(description="e.g. Windows, Linux, macOS, Azure AD, AWS, Office 365")


# ---------------------------------------------------------------------------
# Pipeline output
# ---------------------------------------------------------------------------
class IOC(BaseModel):
    type: IOCType
    value: str
    context: str = ""
    sources: list[Literal["regex", "llm"]] = Field(default_factory=list)


class AttackMapping(BaseModel):
    technique_id: str
    technique_name: str
    tactics: list[str] = Field(default_factory=list)
    behaviour: str = ""
    evidence: str = ""
    basis: Basis = "observed"
    confidence: Confidence = "medium"
    validated: bool = False
    url: str = ""
    note: str = ""  # e.g. "ID corrected from revoked T1086"


class Usage(BaseModel):
    model: str = ""
    served_by: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_s: float = 0.0


class AnalysisResult(BaseModel):
    input_type: Literal["report", "hypothesis"]
    source_name: str = ""
    summary: str = ""
    threat_actors: list[LLMEntity] = Field(default_factory=list)
    malware: list[LLMEntity] = Field(default_factory=list)
    tools: list[LLMEntity] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    behaviours: list[LLMBehaviour] = Field(default_factory=list)
    attack_mappings: list[AttackMapping] = Field(default_factory=list)
    rejected_mappings: list[AttackMapping] = Field(default_factory=list)
    targeted_sectors: list[str] = Field(default_factory=list)
    targeted_platforms: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)

    # Reserved for Milestone 2+ (hunt plan generation, Sigma queries, detection opportunities)
    hunt_plan: Optional[dict] = None
    sigma_rules: list[dict] = Field(default_factory=list)
