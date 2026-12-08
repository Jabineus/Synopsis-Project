"""LLM-based extraction of behaviours, tools, malware, actors, IOCs and TTPs."""

from __future__ import annotations

from .ingest import IngestedInput
from .llm_client import ClaudeClient
from .models import LLMExtraction, Usage
from .prompts import system_blocks, user_message


def extract_with_llm(
    client: ClaudeClient,
    doc: IngestedInput,
    *,
    model: str,
    effort: str,
    catalogue: str | None,
    max_tokens: int = 32000,
) -> tuple[LLMExtraction, Usage]:
    return client.structured(
        model=model,
        system=system_blocks(doc.input_type, catalogue),
        user=user_message(doc.text, doc.input_type, doc.source_name),
        output_model=LLMExtraction,
        effort=effort,
        max_tokens=max_tokens,
    )
