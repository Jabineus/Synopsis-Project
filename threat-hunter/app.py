"""Streamlit UI for the AI-Assisted Threat Hunting Tool (Milestone 1).

Run:  streamlit run app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

# Draw the page header before the heavy imports below, so the page is never blank while loading
# (importing the Anthropic SDK can take a minute or more when the venv lives on a slow /mnt/c drive).
st.set_page_config(page_title="AI Threat Hunting Assistant", page_icon="🛡️", layout="wide")
st.title("🛡️ AI-Assisted Threat Hunting")
st.caption("Milestone 1: threat-intel ingestion, IOC/TTP extraction and MITRE ATT&CK mapping")

with st.spinner("Loading libraries... (first start can be slow on WSL /mnt/c drives)"):
    from threathunter.attack_mapper import load_kb  # noqa: E402
    from threathunter.config import DATA_DIR, EFFORT_LEVELS, MODELS, get_settings  # noqa: E402
    from threathunter.ingest import from_hypothesis, from_text, load_bytes  # noqa: E402
    from threathunter.llm_client import LLMError, RefusalError  # noqa: E402
    from threathunter.pipeline import group_by_tactic, run_pipeline, to_markdown  # noqa: E402

settings = get_settings()


@st.cache_resource(show_spinner="Loading MITRE ATT&CK knowledge base...")
def get_kb():
    try:
        return load_kb()
    except FileNotFoundError:
        return None


kb = get_kb()

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("Settings")
    model_ids = list(MODELS)
    model = st.selectbox("Claude model", model_ids,
                         index=model_ids.index(settings.model) if settings.model in model_ids else 0,
                         format_func=lambda m: f"{MODELS[m]['label']} ({m})")
    effort = st.select_slider("Reasoning effort", EFFORT_LEVELS,
                              value=settings.effort if settings.effort in EFFORT_LEVELS else "medium")
    use_llm = st.toggle("Use Claude (off = regex IOCs only)", value=True)
    st.divider()
    if kb:
        st.success(f"ATT&CK ({kb.version}) loaded ({len(kb.active_techniques())} techniques)")
    else:
        st.warning("ATT&CK data missing. Run `python scripts/download_attack.py` to enable validation.")

# ---------------------------------------------------------------- input
mode = st.radio("Input", ["Upload report", "Paste report text", "Analyst hypothesis", "Sample data"],
                horizontal=True)
doc = None
try:
    if mode == "Upload report":
        up = st.file_uploader("Threat intelligence report", type=["txt", "md", "pdf", "html", "htm"])
        if up:
            doc = load_bytes(up.getvalue(), up.name)
    elif mode == "Paste report text":
        txt = st.text_area("Report text", height=250)
        if txt.strip():
            doc = from_text(txt)
    elif mode == "Analyst hypothesis":
        txt = st.text_area(
            "Hypothesis", height=120,
            placeholder="e.g. A financially motivated actor may be using malicious OAuth apps to "
                        "access mailboxes in our Microsoft 365 tenant and exfiltrate invoices.")
        if txt.strip():
            doc = from_hypothesis(txt)
    else:
        samples = sorted((DATA_DIR / "mock_reports").glob("*")) + sorted((DATA_DIR / "hypotheses").glob("*"))
        choice = st.selectbox("Sample", samples, format_func=lambda p: f"{p.parent.name}/{p.name}")
        if choice:
            text = choice.read_text(encoding="utf-8")
            doc = from_hypothesis(text, choice.name) if choice.parent.name == "hypotheses" \
                else from_text(text, choice.name)
            with st.expander("Preview"):
                st.text(text[:5000])
except ValueError as exc:
    st.error(str(exc))

if st.button("Analyse", type="primary", disabled=doc is None):
    status = st.status("Running pipeline...", expanded=True)
    try:
        result = run_pipeline(doc, model=model, effort=effort, kb=kb, use_llm=use_llm,
                              progress=status.write)
        status.update(label="Analysis complete", state="complete", expanded=False)
        st.session_state["result"] = result
    except RefusalError as exc:
        status.update(label="Model declined", state="error")
        st.error(str(exc))
    except LLMError as exc:
        status.update(label="Claude API error", state="error")
        st.error(str(exc))

# ---------------------------------------------------------------- results
result = st.session_state.get("result")
if result:
    st.divider()
    st.subheader(f"Results: {result.source_name}")
    c = st.columns(5)
    c[0].metric("IOCs", len(result.iocs))
    c[1].metric("ATT&CK techniques", len(result.attack_mappings))
    c[2].metric("Behaviours", len(result.behaviours))
    c[3].metric("Malware / Tools", f"{len(result.malware)} / {len(result.tools)}")
    c[4].metric("Est. cost", f"${result.usage.cost_usd:.4f}")
    if result.summary:
        st.info(result.summary)
    for w in result.warnings:
        st.warning(w)

    tabs = st.tabs(["ATT&CK mapping", "IOCs", "Behaviours", "Actors / Malware / Tools", "Export", "Raw JSON"])

    with tabs[0]:
        if not result.attack_mappings:
            st.write("No techniques mapped.")
        for tactic, maps in group_by_tactic(result).items():
            st.markdown(f"#### {tactic}")
            st.dataframe(
                [{"ID": m.technique_id, "Technique": m.technique_name, "Confidence": m.confidence,
                  "Basis": m.basis, "Behaviour": m.behaviour, "Evidence": m.evidence,
                  "Note": m.note, "Link": m.url} for m in maps],
                column_config={"Link": st.column_config.LinkColumn("Link", display_text="ATT&CK")},
                width="stretch", hide_index=True)
        if result.rejected_mappings:
            with st.expander(f"Rejected mappings ({len(result.rejected_mappings)})"):
                st.dataframe([{"ID": m.technique_id, "Name": m.technique_name, "Reason": m.note}
                              for m in result.rejected_mappings], hide_index=True)

    with tabs[1]:
        st.dataframe([{"Type": i.type.value, "Value": i.value, "Context": i.context,
                       "Found by": ", ".join(i.sources)} for i in result.iocs],
                     width="stretch", hide_index=True)

    with tabs[2]:
        st.dataframe([b.model_dump() for b in result.behaviours], width="stretch", hide_index=True)

    with tabs[3]:
        for title, items in (("Threat actors", result.threat_actors), ("Malware", result.malware),
                             ("Tools", result.tools)):
            st.markdown(f"**{title}**")
            st.write("\n".join(f"- **{e.name}**: {e.description}" for e in items) or "None identified")
        if result.targeted_sectors:
            st.markdown("**Targeted sectors:** " + ", ".join(result.targeted_sectors))
        if result.targeted_platforms:
            st.markdown("**Targeted platforms:** " + ", ".join(result.targeted_platforms))

    with tabs[4]:
        stem = Path(result.source_name).stem or "analysis"
        st.download_button("Download JSON", result.model_dump_json(indent=2), f"{stem}.json", "application/json")
        md = to_markdown(result)
        st.download_button("Download Markdown report", md, f"{stem}.md", "text/markdown")
        st.markdown(md)

    with tabs[5]:
        st.json(result.model_dump(mode="json"))
        st.caption(f"Model: {result.usage.served_by or result.usage.model} | "
                   f"tokens in/out {result.usage.input_tokens}/{result.usage.output_tokens} | "
                   f"{result.usage.latency_s}s")
