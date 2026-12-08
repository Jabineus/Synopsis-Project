# AI-Assisted Threat Hunting Tool: Milestone 1

Turns threat-intelligence reports and analyst hypotheses into structured hunting data:
**IOCs, attacker behaviours, malware, tools, threat actors and MITRE ATT&CK techniques**.

Milestone 1 delivers the core pipeline: ingestion, extraction, ATT&CK mapping, a Streamlit UI and a CLI,
plus a benchmark for choosing the Claude model.
Hunt plans and Sigma queries arrive in Milestone 2. The `AnalysisResult` model already has slots for them.

## Quick start

```bash
cd threat-hunter
python3 -m venv ~/.venvs/threat-hunter            # venv in the Linux home dir (fast); see WSL note below
source ~/.venvs/threat-hunter/bin/activate        # run this in every new terminal
pip install -r requirements.txt && pip install -e .
cp .env.example .env              # then put your ANTHROPIC_API_KEY in .env
python scripts/download_attack.py # one-off: fetch MITRE ATT&CK Enterprise data (~45 MB)

streamlit run app.py              # web UI at http://localhost:8501
```

> **WSL note:** keep the virtual environment on the Linux filesystem (`~/...`), not inside the project on
> `/mnt/c/...`. WSL reads Windows-drive files very slowly, and the Anthropic SDK is thousands of small files:
> with the venv on `/mnt/c` the app took 1-4 minutes to show anything; from `~/.venvs` it starts in seconds.
> The `gio: ... Operation not supported` message is harmless (WSL just can't auto-open a browser);
> open the Local URL yourself.

CLI:

```bash
# Full analysis of a report file: IOCs, malware, tools, behaviours and ATT&CK mapping (uses the Claude API)
python -m threathunter.cli analyze data/mock_reports/01_ransomware_nightvault.md

# Analyse a typed hypothesis instead of a file; Claude infers the behaviours/techniques to hunt for
python -m threathunter.cli analyze --hypothesis "APT29 may be abusing OAuth apps in our M365 tenant"

# Same as the first, but pick the model and how hard it thinks (low | medium | high | xhigh | max)
python -m threathunter.cli analyze data/mock_reports/02_apt_phishing_coppermantis.pdf --model claude-sonnet-5-5 --effort high

# IOC extraction only (regex), printed as JSON; free and offline, no Claude API call
python -m threathunter.cli iocs data/mock_reports/04_infostealer_lumapeek.txt
```

`analyze` prints a summary and saves the results as JSON and Markdown in `results/`.
Add `--out <path>` to choose the file name. `report.pdf` and `report.txt` are placeholders for your own files.

## Tests

```bash
pytest            # offline tests: IOC regex, ATT&CK validation, pipeline (mocked LLM), Streamlit UI
pytest -m live    # one real Claude API call to confirm the connection
```

## Model selection

```bash
python scripts/benchmark_models.py                  # Opus 5.5 vs Sonnet 5.5 vs Haiku 5.5 on all mock reports
python scripts/benchmark_models.py --rescore results/benchmark_raw.json   # re-score without API calls
```

This writes `results/model_comparison.md` with precision, recall and F1 for ATT&CK techniques and IOCs,
entity recall, latency and cost per report, plus a recommendation.

## How it works

```
report / hypothesis
   │
   ▼
ingest (txt, md, pdf, html, pasted text)
   │
   ├─► regex IOC extractor (refangs hxxp / [.]; deterministic, free)
   │
   ├─► Claude (structured JSON output, adaptive thinking, ATT&CK catalogue in cached system prompt)
   │      → summary, actors, malware, tools, IOCs, behaviours, candidate techniques
   │
   ├─► IOC merge + hallucination guard (LLM IOCs not in the source text are dropped)
   │
   └─► ATT&CK validator (official STIX bundle): rejects unknown or deprecated IDs,
          auto-corrects revoked IDs, fills in official names, tactics and links
   │
   ▼
AnalysisResult → UI / CLI / JSON / Markdown  (→ Milestone 2: hunt plan, Sigma)
```

See `docs/architecture.md` and `docs/requirements.md` for details.

## Project layout

| Path | Purpose |
|---|---|
| `src/threathunter/` | pipeline package (ingest, ioc_extractor, llm_client, attack_mapper, pipeline, cli) |
| `app.py` | Streamlit UI |
| `scripts/` | ATT&CK download, model benchmark |
| `data/mock_reports/` | 6 fictional TI reports (ransomware, APT phishing, cloud, infostealer, LOLBins, supply chain) |
| `data/hypotheses/` | sample analyst hypotheses |
| `data/gold/` | hand-labelled expected IOCs, techniques and entities for scoring |
| `tests/` | pytest suite |

All mock data is fictional. IPs use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
