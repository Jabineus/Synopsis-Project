"""MITRE ATT&CK knowledge base: loads the official Enterprise STIX bundle and
validates / enriches technique mappings proposed by the LLM.

Grounding the LLM's output against the real ATT&CK data catches hallucinated
IDs, revoked/deprecated techniques, and name/ID mismatches.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .config import ATTACK_BUNDLE
from .models import AttackMapping, LLMTechnique

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@dataclass
class Technique:
    id: str
    name: str
    tactics: list[str]
    description: str = ""
    platforms: list[str] = field(default_factory=list)
    is_subtechnique: bool = False
    deprecated: bool = False
    revoked: bool = False
    revoked_by: str | None = None  # technique ID that replaces this one

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    @property
    def is_active(self) -> bool:
        return not (self.revoked or self.deprecated)


class AttackKB:
    def __init__(self, techniques: dict[str, Technique], version: str = ""):
        self.techniques = techniques
        self.version = version
        self._by_name = {t.name.lower(): t for t in techniques.values() if t.is_active}

    # ------------------------------------------------------------------
    @classmethod
    def from_stix(cls, path: str | Path = ATTACK_BUNDLE) -> "AttackKB":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"ATT&CK bundle not found at {path}. Run: python scripts/download_attack.py"
            )
        bundle = json.loads(path.read_text(encoding="utf-8"))
        objects = bundle.get("objects", [])

        tactic_names = {
            o["x_mitre_shortname"]: o["name"]
            for o in objects
            if o.get("type") == "x-mitre-tactic" and "x_mitre_shortname" in o
        }
        version = next(
            (o.get("x_mitre_version", "") for o in objects if o.get("type") == "x-mitre-collection"), ""
        )
        if not version:  # raw mitre/cti bundles have no collection object; use the matrix date
            matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix"), {})
            version = (matrix.get("modified") or "")[:10]

        stix_to_id: dict[str, str] = {}
        techniques: dict[str, Technique] = {}
        for o in objects:
            if o.get("type") != "attack-pattern":
                continue
            ext_id = next(
                (r.get("external_id") for r in o.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"),
                None,
            )
            if not ext_id:
                continue
            tactics = [
                tactic_names.get(p["phase_name"], p["phase_name"].replace("-", " ").title())
                for p in o.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            techniques[ext_id] = Technique(
                id=ext_id,
                name=o.get("name", ""),
                tactics=tactics,
                description=(o.get("description") or "")[:500],
                platforms=o.get("x_mitre_platforms", []),
                is_subtechnique=bool(o.get("x_mitre_is_subtechnique")),
                deprecated=bool(o.get("x_mitre_deprecated")),
                revoked=bool(o.get("revoked")),
            )
            stix_to_id[o["id"]] = ext_id

        # Resolve "revoked-by" relationships so old IDs can be auto-corrected.
        for o in objects:
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
                src, tgt = stix_to_id.get(o.get("source_ref")), stix_to_id.get(o.get("target_ref"))
                if src and tgt:
                    techniques[src].revoked_by = tgt

        # Prefix sub-technique names with their parent, e.g. "Command and Scripting Interpreter: PowerShell"
        for t in techniques.values():
            if t.is_subtechnique:
                parent = techniques.get(t.id.split(".")[0])
                if parent and not t.name.startswith(parent.name):
                    t.name = f"{parent.name}: {t.name}"
        return cls(techniques, version)

    # ------------------------------------------------------------------
    def get(self, technique_id: str) -> Technique | None:
        return self.techniques.get(technique_id.strip().upper())

    def active_techniques(self) -> list[Technique]:
        return sorted((t for t in self.techniques.values() if t.is_active), key=lambda t: t.id)

    def compact_catalogue(self) -> str:
        """One line per active technique: 'T1059.001 Command and Scripting Interpreter: PowerShell'.

        Included in the system prompt (and prompt-cached) so the model picks real IDs.
        """
        return "\n".join(f"{t.id} {t.name}" for t in self.active_techniques())

    def validate(self, proposed: LLMTechnique) -> AttackMapping:
        """Validate one proposed technique and return an enriched AttackMapping."""
        raw_id = proposed.technique_id.strip().upper()
        mapping = AttackMapping(
            technique_id=raw_id,
            technique_name=proposed.technique_name,
            tactics=[proposed.tactic] if proposed.tactic else [],
            behaviour=proposed.behaviour,
            evidence=proposed.evidence,
            basis=proposed.basis,
            confidence=proposed.confidence,
        )

        if not TECHNIQUE_ID_RE.match(raw_id):
            # Try to recover from the name alone
            by_name = self._by_name.get(proposed.technique_name.strip().lower())
            if by_name:
                return self._apply(mapping, by_name, f"ID '{raw_id}' malformed; matched by name")
            mapping.note = f"Malformed technique ID '{raw_id}'"
            return mapping

        tech = self.get(raw_id)
        if tech is None:
            by_name = self._by_name.get(proposed.technique_name.strip().lower())
            if by_name:
                return self._apply(mapping, by_name, f"Unknown ID '{raw_id}'; matched by name")
            mapping.note = f"'{raw_id}' does not exist in ATT&CK ({self.version})"
            return mapping

        if tech.revoked:
            replacement = self.get(tech.revoked_by) if tech.revoked_by else None
            if replacement and replacement.is_active:
                return self._apply(mapping, replacement, f"'{raw_id}' is revoked; replaced by {replacement.id}")
            mapping.note = f"'{raw_id}' is revoked"
            return mapping

        if tech.deprecated:
            mapping.technique_name = tech.name
            mapping.url = tech.url
            mapping.note = f"'{raw_id}' is deprecated in ATT&CK"
            return mapping

        note = ""
        if not _names_match(proposed.technique_name, tech.name):
            note = f"Model named it '{proposed.technique_name}'; official name used"
        return self._apply(mapping, tech, note)

    @staticmethod
    def _apply(mapping: AttackMapping, tech: Technique, note: str) -> AttackMapping:
        mapping.technique_id = tech.id
        mapping.technique_name = tech.name
        mapping.tactics = tech.tactics or mapping.tactics
        mapping.url = tech.url
        mapping.validated = True
        mapping.note = note
        return mapping

    def map_all(self, proposed: list[LLMTechnique]) -> tuple[list[AttackMapping], list[AttackMapping]]:
        """Validate all proposals. Returns (accepted, rejected), accepted deduplicated by ID."""
        accepted: dict[str, AttackMapping] = {}
        rejected: list[AttackMapping] = []
        rank = {"high": 3, "medium": 2, "low": 1}
        for p in proposed:
            m = self.validate(p)
            if not m.validated:
                rejected.append(m)
                continue
            existing = accepted.get(m.technique_id)
            if existing is None:
                accepted[m.technique_id] = m
            else:
                # Merge: keep highest confidence, prefer "observed", combine behaviours
                if rank[m.confidence] > rank[existing.confidence]:
                    existing.confidence = m.confidence
                if m.basis == "observed":
                    existing.basis = "observed"
                if m.behaviour and m.behaviour not in existing.behaviour:
                    existing.behaviour = f"{existing.behaviour}; {m.behaviour}"
        return sorted(accepted.values(), key=lambda m: m.technique_id), rejected


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _names_match(a: str, b: str) -> bool:
    na, nb = _norm(a), _norm(b)
    return na == nb or na in nb or nb in na


@lru_cache(maxsize=1)
def load_kb(path: str | None = None) -> AttackKB:
    return AttackKB.from_stix(path or ATTACK_BUNDLE)
