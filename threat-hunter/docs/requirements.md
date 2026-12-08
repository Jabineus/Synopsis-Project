# Requirements: Milestone 1

## Functional requirements

| ID | Requirement | Status |
|---|---|---|
| FR1 | Accept threat-intel reports as file upload (.txt, .md, .pdf, .html) or pasted text | Done |
| FR2 | Accept a natural-language analyst threat-hunting hypothesis | Done |
| FR3 | Extract atomic IOCs (IPv4/6, domains, URLs, MD5/SHA1/SHA256, emails, CVEs, file paths/names, registry keys), including defanged forms | Done (regex + LLM) |
| FR4 | Extract attacker behaviours with supporting evidence quotes | Done |
| FR5 | Extract malware families, tools and threat actors | Done |
| FR6 | Map behaviours to MITRE ATT&CK Enterprise techniques/sub-techniques with tactic, confidence and observed/inferred basis | Done |
| FR7 | Validate ATT&CK IDs against official MITRE data; reject invalid/deprecated, correct revoked | Done |
| FR8 | Present results in a UI and export JSON/Markdown | Done |
| FR9 | Allow model and reasoning-effort selection | Done |
| FR10 | Benchmark candidate models on labelled data to choose the best | Done (script) |

## Non-functional requirements

- **Accuracy and grounding:** LLM IOCs must appear in the source text. Technique IDs must exist in ATT&CK.
- **Transparency:** every behaviour and technique carries an evidence quote, a confidence and a basis.
- **Cost awareness:** token usage and estimated cost are shown per analysis. The ATT&CK catalogue is prompt-cached.
- **Robustness:** clear errors for missing credentials, rate limits, refusals and oversized inputs. Inputs are never silently truncated.
- **Ease of use:** one `pip install` plus `streamlit run app.py`. No database or servers.
- **Testability:** the core logic is testable offline. The LLM is mocked in unit tests.
- **Extensibility:** later stages (hunt plan, Sigma, detection opportunities) consume `AnalysisResult`.

## Out of scope for Milestone 1

Hunt-plan generation, Sigma rule generation, detection-opportunity analysis, SIEM integration,
user accounts and persistence.

## Mock data

Six fictional reports covering different threat types, three hypotheses, and gold labels in `data/gold/`.
Each gold label lists the required techniques, acceptable extra techniques (e.g. reasonable parent or
related techniques), the expected IOCs, and the malware, tools and actors.
