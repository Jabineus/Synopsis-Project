"""Ingestion of threat-intel reports (txt/md/pdf/html) and analyst hypotheses."""

from __future__ import annotations

import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

MAX_CHARS = 400_000  # ~100k tokens; well inside the context window. Larger inputs are rejected, not truncated.


@dataclass
class IngestedInput:
    text: str
    input_type: Literal["report", "hypothesis"]
    source_name: str


def _normalise(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _strip_html(html: str) -> str:
    html = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"[ \t]+", " ", html)


def _pdf_to_text(data: bytes) -> str:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    return "\n\n".join((page.extract_text() or "") for page in reader.pages)


def load_bytes(data: bytes, filename: str) -> IngestedInput:
    """Load an uploaded report from raw bytes (used by the Streamlit uploader)."""
    suffix = Path(filename).suffix.lower()
    if suffix == ".pdf":
        text = _pdf_to_text(data)
    else:
        text = data.decode("utf-8", errors="replace")
        if suffix in {".html", ".htm"}:
            text = _strip_html(text)
    return _finish(text, "report", filename)


def load_file(path: str | Path) -> IngestedInput:
    path = Path(path)
    return load_bytes(path.read_bytes(), path.name)


def from_hypothesis(text: str, name: str = "analyst hypothesis") -> IngestedInput:
    return _finish(text, "hypothesis", name)


def from_text(text: str, name: str = "pasted report") -> IngestedInput:
    return _finish(text, "report", name)


def _finish(text: str, input_type, name: str) -> IngestedInput:
    text = _normalise(text)
    if not text:
        raise ValueError(f"No text could be extracted from {name!r}.")
    if len(text) > MAX_CHARS:
        raise ValueError(
            f"{name!r} is {len(text):,} characters; the limit is {MAX_CHARS:,}. "
            "Split the report into sections and analyse them separately."
        )
    return IngestedInput(text=text, input_type=input_type, source_name=name)
