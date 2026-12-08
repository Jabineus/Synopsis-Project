"""Configuration loaded from environment / .env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
ATTACK_DIR = DATA_DIR / "attack"
ATTACK_BUNDLE = ATTACK_DIR / "enterprise-attack.json"
RESULTS_DIR = PROJECT_ROOT / "results"

load_dotenv(PROJECT_ROOT / ".env")

# Models offered in the UI / benchmark. Prices are USD per 1M tokens (input, output).
MODELS: dict[str, dict] = {
    "claude-opus-5-5": {"label": "Claude Opus 5.5", "price": (4.00, 20.00), "server_fallback": True},
    "claude-sonnet-5-5": {"label": "Claude Sonnet 5.5", "price": (2.00, 10.00), "server_fallback": True},
    "claude-haiku-5-5": {"label": "Claude Haiku 5.5", "price": (0.10, 0.50), "server_fallback": False},
}
EFFORT_LEVELS = ["low", "medium", "high", "xhigh", "max"]


@dataclass
class Settings:
    model: str = os.getenv("TH_MODEL", "claude-sonnet-5-5")
    effort: str = os.getenv("TH_EFFORT", "medium")
    max_tokens: int = int(os.getenv("TH_MAX_TOKENS", "32000"))


def get_settings() -> Settings:
    return Settings()


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    price_in, price_out = MODELS.get(model, {"price": (0.0, 0.0)})["price"]
    return (input_tokens * price_in + output_tokens * price_out) / 1_000_000
