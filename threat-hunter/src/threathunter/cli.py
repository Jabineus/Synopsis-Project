"""Command-line interface.

Examples:
    python -m threathunter.cli analyze data/mock_reports/01_ransomware_lockbit.md
    python -m threathunter.cli analyze --hypothesis "APT29 may be abusing OAuth apps in our M365 tenant"
    python -m threathunter.cli analyze report.pdf --model claude-sonnet-5-5 --effort high
    python -m threathunter.cli iocs report.txt          # regex-only, no API call
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime

from .config import EFFORT_LEVELS, MODELS, RESULTS_DIR
from .ingest import from_hypothesis, load_file
from .ioc_extractor import extract_iocs
from .llm_client import LLMError
from .pipeline import group_by_tactic, run_pipeline, to_markdown


def _print_summary(result) -> None:
    print(f"\n=== {result.source_name} ({result.input_type}) ===")
    if result.summary:
        print(f"\n{result.summary}\n")
    for title, items in (("Actors", result.threat_actors), ("Malware", result.malware), ("Tools", result.tools)):
        if items:
            print(f"{title}: {', '.join(e.name for e in items)}")
    print(f"\nIOCs ({len(result.iocs)}):")
    for i in result.iocs:
        print(f"  {i.type.value:<13} {i.value:<60} {'+'.join(i.sources)}")
    print(f"\nATT&CK techniques ({len(result.attack_mappings)}):")
    for tactic, maps in group_by_tactic(result).items():
        print(f"  [{tactic}]")
        for m in maps:
            print(f"    {m.technique_id:<10} {m.technique_name}  ({m.confidence}/{m.basis})")
    if result.warnings:
        print("\nWarnings:")
        for w in result.warnings:
            print(f"  - {w}")
    u = result.usage
    if u.model:
        print(f"\nModel: {u.served_by or u.model} | tokens in/out: {u.input_tokens}/{u.output_tokens} "
              f"| est. cost ${u.cost_usd:.4f} | {u.latency_s}s")


def cmd_analyze(args) -> int:
    if args.hypothesis:
        doc = from_hypothesis(args.hypothesis)
    elif args.file:
        doc = load_file(args.file)
    else:
        print("Provide a file or --hypothesis", file=sys.stderr)
        return 2
    try:
        result = run_pipeline(doc, model=args.model, effort=args.effort,
                              progress=lambda m: print(f"... {m}", file=sys.stderr))
    except LLMError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    _print_summary(result)

    RESULTS_DIR.mkdir(exist_ok=True)
    stem = re.sub(r"[^\w-]+", "_", doc.source_name)[:50]
    out = args.out or RESULTS_DIR / f"{datetime.now():%Y%m%d_%H%M%S}_{stem}"
    json_path, md_path = f"{out}.json", f"{out}.md"
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(result.model_dump_json(indent=2))
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(to_markdown(result))
    print(f"\nSaved {json_path} and {md_path}")
    return 0


def cmd_iocs(args) -> int:
    doc = load_file(args.file)
    iocs = extract_iocs(doc.text)
    print(json.dumps([i.model_dump(mode="json") for i in iocs], indent=2))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="threathunter", description="AI-assisted threat hunting - Milestone 1")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="Analyse a report file or a hypothesis")
    a.add_argument("file", nargs="?", help="Report file (.txt, .md, .pdf, .html)")
    a.add_argument("--hypothesis", "-H", help="Natural-language threat-hunting hypothesis")
    a.add_argument("--model", choices=list(MODELS), help="Claude model (default from .env)")
    a.add_argument("--effort", choices=EFFORT_LEVELS, help="Reasoning effort (default from .env)")
    a.add_argument("--out", help="Output path prefix (without extension)")
    a.set_defaults(func=cmd_analyze)

    i = sub.add_parser("iocs", help="Regex-only IOC extraction (no API call)")
    i.add_argument("file")
    i.set_defaults(func=cmd_iocs)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
