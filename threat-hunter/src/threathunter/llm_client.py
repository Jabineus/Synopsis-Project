"""Thin wrapper around the Anthropic SDK.

- Structured output: the Pydantic schema is sent as `output_config.format`
  (JSON schema), and the response is validated back into the Pydantic model.
- Streaming is used so large `max_tokens` values never hit HTTP timeouts.
- Adaptive thinking with explicit effort.
- Refusals: threat-intel text can trigger the cyber safety classifiers, so
  server-side fallbacks are enabled where the model supports them, and a
  remaining refusal is raised as a clear `RefusalError`.
"""

from __future__ import annotations

import copy
import time
from typing import Any, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from .config import MODELS, estimate_cost
from .models import Usage

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class LLMError(RuntimeError):
    pass


class RefusalError(LLMError):
    pass


def strict_json_schema(model: type[BaseModel]) -> dict:
    """Convert a Pydantic model's JSON schema into the strict form structured outputs expects:
    every object has `additionalProperties: false` and lists all properties as required."""
    schema = copy.deepcopy(model.model_json_schema())

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            node.pop("default", None)
            if node.get("type") == "object" and "properties" in node:
                node["additionalProperties"] = False
                node["required"] = list(node["properties"].keys())
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(schema)
    return schema


class ClaudeClient:
    def __init__(self, api_key: str | None = None, max_retries: int = 3, timeout: float = 600.0):
        try:
            self.client = anthropic.Anthropic(api_key=api_key, max_retries=max_retries, timeout=timeout) \
                if api_key else anthropic.Anthropic(max_retries=max_retries, timeout=timeout)
        except Exception as exc:  # missing credentials etc.
            raise LLMError(
                "Could not create the Anthropic client. Set ANTHROPIC_API_KEY in your .env file."
            ) from exc

    def structured(
        self,
        *,
        model: str,
        system: list[dict],
        user: str,
        output_model: type[T],
        effort: str = "medium",
        max_tokens: int = 32000,
    ) -> tuple[T, Usage]:
        """Run one request and return (validated output, usage)."""
        params: dict[str, Any] = dict(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            thinking={"type": "adaptive"},
            output_config={
                "effort": effort,
                "format": {"type": "json_schema", "schema": strict_json_schema(output_model)},
            },
        )
        use_fallback = MODELS.get(model, {}).get("server_fallback", False)
        if use_fallback:
            params["betas"] = [FALLBACK_BETA]
            params["fallbacks"] = "default"

        start = time.perf_counter()
        try:
            api = self.client.beta.messages if use_fallback else self.client.messages
            with api.stream(**params) as stream:
                response = stream.get_final_message()
        except anthropic.AuthenticationError as exc:
            raise LLMError("Authentication failed - check ANTHROPIC_API_KEY.") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Model '{model}' not found or not available to this API key.") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Rate limited by the Claude API - wait a moment and retry.") from exc
        except anthropic.BadRequestError as exc:
            raise LLMError(f"Claude API rejected the request: {exc.message}") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Claude API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not connect to the Claude API - check your network.") from exc
        latency = time.perf_counter() - start

        u = response.usage
        input_tokens = (u.input_tokens or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0) \
            + (getattr(u, "cache_read_input_tokens", 0) or 0)
        usage = Usage(
            model=model,
            served_by=response.model,
            input_tokens=input_tokens,
            output_tokens=u.output_tokens or 0,
            cost_usd=round(estimate_cost(model, u.input_tokens or 0, u.output_tokens or 0)
                           + _cache_cost(model, u), 6),
            latency_s=round(latency, 2),
        )

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            raise RefusalError(
                f"The model declined this request (category: {category or 'unspecified'}). "
                "Try rephrasing the input, removing operational exploit detail, or a different model."
            )
        if response.stop_reason == "max_tokens":
            raise LLMError(f"Response was cut off at max_tokens={max_tokens}. Increase TH_MAX_TOKENS.")

        text = "".join(b.text for b in response.content if getattr(b, "type", None) == "text")
        try:
            return output_model.model_validate_json(text), usage
        except ValidationError as exc:
            raise LLMError(f"Model output did not match the expected schema: {exc}") from exc


def _cache_cost(model: str, u: Any) -> float:
    """Cache writes cost 1.25x input, cache reads 0.1x input (5-minute TTL)."""
    price_in = MODELS.get(model, {"price": (0.0, 0.0)})["price"][0]
    write = getattr(u, "cache_creation_input_tokens", 0) or 0
    read = getattr(u, "cache_read_input_tokens", 0) or 0
    return (write * price_in * 1.25 + read * price_in * 0.1) / 1_000_000
