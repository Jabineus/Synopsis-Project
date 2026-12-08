# Architecture: Milestone 1

## Data flow

```mermaid
flowchart TD
    A[TI report: txt/md/pdf/html] --> I[ingest.py<br/>normalise, size check]
    H[Analyst hypothesis] --> I
    I --> R[ioc_extractor.py<br/>regex + refang]
    I --> L[llm_extractor.py<br/>Claude structured output]
    K[(enterprise-attack.json<br/>MITRE STIX)] --> C[attack_mapper.py<br/>ATT&CK knowledge base]
    C -- compact technique catalogue<br/>prompt-cached --> L
    R --> M[pipeline.merge_iocs<br/>dedupe + hallucination guard]
    L --> M
    L -- candidate techniques --> V[attack_mapper.validate<br/>reject / correct / enrich]
    C --> V
    M --> O[AnalysisResult]
    V --> O
    O --> UI[Streamlit app.py]
    O --> CLI[cli.py → JSON/Markdown]
    O -. Milestone 2 .-> HP[hunt_plan.py]
    O -. Milestone 2 .-> SG[sigma.py]
```

## Components

| Module | Responsibility |
|---|---|
| `config.py` | `.env` settings, model list and prices, paths |
| `models.py` | Pydantic schemas: `LLMExtraction` (the schema Claude must return) and `AnalysisResult` (pipeline output) |
| `ingest.py` | Reads files and text, extracts PDF text with pypdf, strips HTML, enforces the size limit |
| `ioc_extractor.py` | Deterministic IOC regexes, refanging, false-positive filters |
| `prompts.py` | Report and hypothesis mode prompts. The stable prefix (rules + ATT&CK catalogue) is marked for prompt caching |
| `llm_client.py` | Anthropic SDK wrapper: streaming, JSON-schema structured output, adaptive thinking + effort, refusal fallback, typed error handling, usage/cost |
| `attack_mapper.py` | Parses the STIX bundle and validates technique IDs: unknown, malformed, deprecated, or revoked (auto-replaced via `revoked-by`); falls back to a name match |
| `pipeline.py` | Orchestrates the stages and exports Markdown |

## Key design decisions

1. **Hybrid extraction.** Regex handles atomic IOCs, which are cheap, deterministic and testable.
   Claude handles the parts that need judgement: behaviours, TTPs and entities.
   In testing, the regex extractor hit 100% precision and recall on the core IOCs in all six mock reports.
2. **Grounding against official ATT&CK.** ATT&CK changes often. The 2026 release, for example, split
   Defense Evasion into *Stealth* and *Defense Impairment* and revoked T1562 in favour of T1685.
   A model's built-in knowledge can lag behind, so the current catalogue goes in the prompt and every
   proposed ID is checked against the STIX data afterwards.
3. **Structured outputs.** The Pydantic schema is converted to a strict JSON schema
   (`output_config.format`), so responses always parse.
4. **Hypothesis mode.** The model infers the behaviours a hunter should expect to find. These are
   marked `basis="inferred"`, and the model doesn't invent IOCs.
5. **Refusals.** Threat-intel text can trigger safety classifiers. Opus and Sonnet requests use
   server-side fallbacks (`fallbacks: "default"`). A refusal that remains is surfaced to the user as a clear error.

## Model selection

Candidates are Claude Opus 5.5, Sonnet 5.5 and Haiku 5.5.
`scripts/benchmark_models.py` scores each one on the gold-labelled mock reports.
Results (6 reports, medium effort, one run each; full detail in `results/model_comparison.md`):

| Model | Quality | Technique P / R / F1 | LLM IOC F1 | Entity recall | Latency | Cost/report |
|---|---|---|---|---|---|---|
| **Claude Sonnet 5.5** | **97%** | 94% / 96% / 95% | 100% | 100% | 22 s | $0.059 |
| Claude Opus 5.5 | 96% | 90% / 97% / 93% | 100% | 100% | 38 s | $0.176 |
| Claude Haiku 5.5 | 96% | 95% / 91% / 93% | 100% | 98% | 48 s* | $0.004 |

\*Haiku's latency varied a lot between runs (6-128 s).

**Decision: Claude Sonnet 5.5 is the default.** It scored highest overall, matched Opus on recall, and
was ~3x cheaper and ~1.7x faster than Opus. Opus had the best raw technique recall but proposed more
extra techniques. Haiku costs ~13x less than Sonnet but missed more techniques on the harder cloud
report (4 misses vs Sonnet's 2). That makes Haiku a good option for high-volume or bulk processing.
None of the models produced an invalid ATT&CK ID after validation.

Caveats: the dataset is small, each model ran once, and the gold labels are self-authored.
Differences of 1-2 points are within noise.
