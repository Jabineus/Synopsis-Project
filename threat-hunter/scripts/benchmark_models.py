"""Benchmark Claude models on the gold-labelled mock reports.

Scores each model on:
  - ATT&CK technique precision / recall / F1 (after ATT&CK validation)
  - IOC precision / recall / F1 for the model's own IOC output (before regex merge)
  - IOC recall of the merged (regex + LLM) pipeline output
  - Malware / tool / actor recall
  - latency and estimated cost

Usage:
    python scripts/benchmark_models.py                         # all models, all reports
    python scripts/benchmark_models.py --models claude-haiku-5-5 claude-sonnet-5-5
    python scripts/benchmark_models.py --reports 01 03 --effort high
    python scripts/benchmark_models.py --rescore results/benchmark_raw.json   # no API calls

Outputs results/model_comparison.md, results/model_comparison.csv and results/benchmark_raw.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from threathunter.attack_mapper import load_kb  # noqa: E402
from threathunter.config import DATA_DIR, MODELS, RESULTS_DIR  # noqa: E402
from threathunter.ingest import load_file  # noqa: E402
from threathunter.ioc_extractor import extract_iocs, refang  # noqa: E402
from threathunter.llm_client import ClaudeClient, LLMError  # noqa: E402
from threathunter.llm_extractor import extract_with_llm  # noqa: E402
from threathunter.pipeline import merge_iocs  # noqa: E402

CORE_IOC_TYPES = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve"}


# ---------------------------------------------------------------- scoring helpers
def score_techniques(pred: set[str], gold: dict) -> dict:
    required = [set(g.split("|")) for g in gold["techniques"]]
    acceptable = set(gold.get("acceptable_techniques", [])) | set().union(*required)

    def family(tid: str) -> str:
        return tid.split(".")[0]

    # Strict: exact ID match
    matched = sum(1 for alts in required if alts & pred)
    good_pred = sum(1 for t in pred if t in acceptable)
    p = good_pred / len(pred) if pred else 0.0
    r = matched / len(required) if required else 1.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0

    # Lenient: parent/sub-technique of a required technique counts for recall
    pred_fam = {family(t) for t in pred}
    matched_len = sum(1 for alts in required if alts & pred or {family(a) for a in alts} & pred_fam)
    r_len = matched_len / len(required) if required else 1.0
    missed = sorted("|".join(sorted(alts)) for alts in required if not alts & pred)
    extra = sorted(t for t in pred if t not in acceptable)
    return {"tech_p": p, "tech_r": r, "tech_f1": f, "tech_r_lenient": r_len, "tech_missed": missed, "tech_extra": extra}


def _norm_ioc(t: str, v: str) -> tuple[str, str]:
    v = refang(v).strip().rstrip("/").lower()
    return (t, v)


def score_iocs(pred: list[tuple[str, str]], gold: dict, prefix: str) -> dict:
    gold_set = {_norm_ioc(t, v) for t, v in gold["iocs"]}
    ok_set = gold_set | {_norm_ioc(t, v) for t, v in gold.get("acceptable_iocs", [])}
    pred_set = {_norm_ioc(t, v) for t, v in pred if t in CORE_IOC_TYPES}
    tp = len(pred_set & gold_set)
    good = len(pred_set & ok_set)
    p = good / len(pred_set) if pred_set else 0.0
    r = tp / len(gold_set) if gold_set else 1.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return {f"{prefix}_p": p, f"{prefix}_r": r, f"{prefix}_f1": f,
            f"{prefix}_missed": sorted(f"{t}:{v}" for t, v in gold_set - pred_set),
            f"{prefix}_extra": sorted(f"{t}:{v}" for t, v in pred_set - ok_set)}


def score_entities(pred_names: list[str], gold_names: list[str]) -> float:
    if not gold_names:
        return 1.0
    pred_l = [n.lower() for n in pred_names]
    hits = sum(1 for g in gold_names if any(g.lower() in p or p in g.lower() for p in pred_l))
    return hits / len(gold_names)


def score_run(raw: dict, gold: dict, kb) -> dict:
    from threathunter.models import LLMExtraction

    ext = LLMExtraction.model_validate(raw["extraction"])
    accepted, rejected = kb.map_all(ext.techniques)
    s = {"model": raw["model"], "report": raw["report"], "latency_s": raw["usage"]["latency_s"],
         "cost_usd": raw["usage"]["cost_usd"], "output_tokens": raw["usage"]["output_tokens"],
         "n_techniques": len(accepted), "n_rejected": len(rejected)}
    s.update(score_techniques({m.technique_id for m in accepted}, gold))
    s.update(score_iocs([(i.type.value, i.value) for i in ext.iocs], gold, "llm_ioc"))
    merged, _ = merge_iocs(extract_iocs(raw["text"]), ext, raw["text"])
    s.update(score_iocs([(i.type.value, i.value) for i in merged], gold, "merged_ioc"))
    names = [e.name for e in ext.malware + ext.tools + ext.threat_actors]
    s["entity_r"] = score_entities(names, gold["malware"] + gold["tools"] + gold["actors"])
    # Overall quality: weighted towards ATT&CK mapping (the hardest, most valuable part)
    s["quality"] = 0.5 * s["tech_f1"] + 0.25 * s["llm_ioc_f1"] + 0.25 * s["entity_r"]
    return s


# ---------------------------------------------------------------- running
def run_one(client, kb, model, effort, path: Path) -> dict:
    doc = load_file(path)
    ext, usage = extract_with_llm(client, doc, model=model, effort=effort, catalogue=kb.compact_catalogue())
    return {"model": model, "effort": effort, "report": path.name, "text": doc.text,
            "usage": usage.model_dump(), "extraction": ext.model_dump(mode="json")}


def summarise(scores: list[dict]) -> list[dict]:
    rows = []
    for model in dict.fromkeys(s["model"] for s in scores):
        ms = [s for s in scores if s["model"] == model]
        mean = lambda k: statistics.mean(s[k] for s in ms)  # noqa: E731
        rows.append({
            "model": model, "runs": len(ms),
            "quality": mean("quality"), "tech_p": mean("tech_p"), "tech_r": mean("tech_r"),
            "tech_f1": mean("tech_f1"), "tech_r_lenient": mean("tech_r_lenient"),
            "llm_ioc_f1": mean("llm_ioc_f1"), "merged_ioc_r": mean("merged_ioc_r"),
            "entity_r": mean("entity_r"), "rejected_ids": sum(s["n_rejected"] for s in ms),
            "latency_s": mean("latency_s"), "cost_usd": mean("cost_usd"),
        })
    return sorted(rows, key=lambda r: -r["quality"])


def write_reports(summary: list[dict], scores: list[dict], effort: str) -> Path:
    RESULTS_DIR.mkdir(exist_ok=True)
    with open(RESULTS_DIR / "model_comparison.csv", "w", newline="") as f:
        cols = [k for k in scores[0] if not isinstance(scores[0][k], list)]
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(scores)

    pct = lambda x: f"{x * 100:.0f}%"  # noqa: E731
    md = ["# Model comparison", "", f"Effort: `{effort}`. Reports: {len({s['report'] for s in scores})}. "
          "Scores are means across reports. Quality = 0.5×technique F1 + 0.25×LLM IOC F1 + 0.25×entity recall.", "",
          "| Model | Quality | Tech P | Tech R | Tech F1 | Tech R (lenient) | LLM IOC F1 | Merged IOC R | Entity R | Invalid IDs | Latency (s) | Cost/report |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in summary:
        md.append(f"| {MODELS.get(r['model'], {}).get('label', r['model'])} | **{pct(r['quality'])}** | {pct(r['tech_p'])} | "
                  f"{pct(r['tech_r'])} | {pct(r['tech_f1'])} | {pct(r['tech_r_lenient'])} | {pct(r['llm_ioc_f1'])} | "
                  f"{pct(r['merged_ioc_r'])} | {pct(r['entity_r'])} | {r['rejected_ids']} | {r['latency_s']:.1f} | ${r['cost_usd']:.4f} |")

    best_q = summary[0]
    cheapest_good = min((r for r in summary if r["quality"] >= best_q["quality"] - 0.03), key=lambda r: r["cost_usd"])
    md += ["", "## Recommendation", "",
           f"- Highest quality: **{best_q['model']}** ({pct(best_q['quality'])}).",
           f"- Best value (within 3 points of the best quality, lowest cost): **{cheapest_good['model']}** "
           f"(${cheapest_good['cost_usd']:.4f}/report).", ""]

    md += ["## Per-report detail", ""]
    for s in scores:
        md += [f"### {s['model']} - {s['report']}",
               f"Tech P/R/F1 {pct(s['tech_p'])}/{pct(s['tech_r'])}/{pct(s['tech_f1'])}; "
               f"LLM IOC F1 {pct(s['llm_ioc_f1'])}; entity R {pct(s['entity_r'])}; {s['latency_s']}s; ${s['cost_usd']:.4f}",
               f"- Missed techniques: {', '.join(s['tech_missed']) or 'none'}",
               f"- Unexpected techniques: {', '.join(s['tech_extra']) or 'none'}",
               f"- Missed IOCs (LLM): {', '.join(s['llm_ioc_missed']) or 'none'}",
               f"- Extra IOCs (LLM): {', '.join(s['llm_ioc_extra']) or 'none'}", ""]
    out = RESULTS_DIR / "model_comparison.md"
    out.write_text("\n".join(md), encoding="utf-8")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+", default=list(MODELS))
    ap.add_argument("--reports", nargs="+", help="Report filename prefixes, e.g. 01 03")
    ap.add_argument("--effort", default="medium")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--rescore", help="Re-score a saved benchmark_raw.json without calling the API")
    args = ap.parse_args()

    kb = load_kb()
    gold_dir = DATA_DIR / "gold"

    if args.rescore:
        raws = json.loads(Path(args.rescore).read_text(encoding="utf-8"))
    else:
        reports = sorted((DATA_DIR / "mock_reports").glob("*"))
        if args.reports:
            reports = [r for r in reports if any(r.name.startswith(p) for p in args.reports)]
        jobs = [(m, r) for m in args.models for r in reports]
        print(f"Running {len(jobs)} analyses ({len(args.models)} models x {len(reports)} reports)...")
        client = ClaudeClient()
        raws = []
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = {pool.submit(run_one, client, kb, m, args.effort, r): (m, r.name) for m, r in jobs}
            for fut in as_completed(futs):
                m, name = futs[fut]
                try:
                    raw = fut.result()
                    raws.append(raw)
                    print(f"  ok   {m:<20} {name}  {raw['usage']['latency_s']}s  ${raw['usage']['cost_usd']:.4f}")
                except LLMError as exc:
                    print(f"  FAIL {m:<20} {name}: {exc}")
        RESULTS_DIR.mkdir(exist_ok=True)
        (RESULTS_DIR / "benchmark_raw.json").write_text(json.dumps(raws, indent=2), encoding="utf-8")

    if not raws:
        print("No successful runs.")
        return 1
    scores = []
    for raw in sorted(raws, key=lambda r: (r["model"], r["report"])):
        gold_path = gold_dir / (Path(raw["report"]).stem + ".json")
        if gold_path.exists():
            scores.append(score_run(raw, json.loads(gold_path.read_text()), kb))
    summary = summarise(scores)
    out = write_reports(summary, scores, args.effort if not args.rescore else raws[0].get("effort", "?"))
    print()
    for r in summary:
        print(f"{r['model']:<20} quality {r['quality']:.2f}  techF1 {r['tech_f1']:.2f}  iocF1 {r['llm_ioc_f1']:.2f}  "
              f"entR {r['entity_r']:.2f}  {r['latency_s']:.1f}s  ${r['cost_usd']:.4f}")
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
