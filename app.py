"""PathGuard's lightweight Streamlit review interface."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import streamlit as st

from pathguard.analysis import compare_paths, find_paths
from pathguard.ai import explain_paths
from pathguard.graph import build_graph
from pathguard.plan import PlanError, load_plan
from pathguard.report import markdown, report_data
from pathguard.scanners import attach_image_findings, load_findings
from pathguard.verifier import verify_paths

st.set_page_config(page_title="PathGuard", page_icon="🛡️", layout="wide")
st.title("🛡️ PathGuard")
st.caption("Review Terraform changes as attack paths, not isolated findings.")

with st.sidebar:
    st.header("Analysis settings")
    differential = st.checkbox("Compare against a base plan", value=True)
    fail_on = st.selectbox("Gate threshold", ["critical", "high", "never"], index=0)
    max_length = st.slider("Maximum path length", min_value=2, max_value=12, value=8)
    config_text = st.text_area("PathGuard configuration (JSON)", value='{"entry_points": [], "crown_jewels": [], "sensitivity": {}}', height=150,
                               help="Use Terraform resource addresses or Name tag values.")
    verify_localstack = st.checkbox("Replay supported S3 paths in LocalStack", value=False,
                                    help="Requires LocalStack on localhost:4566 and the optional boto3 dependency.")
    ai_explanations = st.checkbox("Add AI explanation", value=False,
                                  help="Supports Gemini or OpenAI keys set in the environment. Only detected paths and related metadata are sent; the full Terraform plan is not sent.")
    if not any(os.environ.get(name) for name in ("GEMINI_API_KEY", "PATHGUARD_GEMINI_API_KEY", "PATHGUARD_OPENAI_API_KEY", "OPENAI_API_KEY")):
        st.caption("AI is optional. Set GEMINI_API_KEY or PATHGUARD_OPENAI_API_KEY in the terminal before starting the app.")
    st.caption("S3, RDS, DynamoDB, and Secrets Manager resources are crown jewels by default.")

col_base, col_pr = st.columns(2)
with col_base:
    base_file = st.file_uploader("Base branch plan (Terraform JSON)", type=["json"], disabled=not differential)
with col_pr:
    pr_file = st.file_uploader("Pull request plan (Terraform JSON)", type=["json"])

st.subheader("Optional scanner reports")
scan_cols = st.columns(3)
with scan_cols[0]:
    checkov_file = st.file_uploader("Checkov JSON", type=["json"], key="checkov")
with scan_cols[1]:
    trivy_file = st.file_uploader("Trivy JSON", type=["json"], key="trivy")
with scan_cols[2]:
    grype_file = st.file_uploader("Grype JSON", type=["json"], key="grype")

run = st.button("Analyze pull request", type="primary", width="stretch")
if run:
    demo = st.session_state.get("demo_mode", False)
    if not pr_file and not demo:
        st.error("Upload a pull request Terraform plan first.")
        st.stop()
    if differential and not base_file and not demo:
        st.error("Upload the base branch plan, or turn off base comparison.")
        st.stop()
    try:
        config: dict[str, Any] = json.loads(config_text or "{}")
        if demo:
            examples = Path(__file__).parent / "examples"
            pr_plan = json.loads((examples / "pr-plan.json").read_text(encoding="utf-8"))
            base_plan = json.loads((examples / "base-plan.json").read_text(encoding="utf-8"))
        else:
            pr_plan = json.loads(pr_file.getvalue())
            base_plan = json.loads(base_file.getvalue()) if differential else None
        pr_graph = build_graph(load_plan(pr_plan), config)
        findings = []
        for name, uploaded in (("checkov", checkov_file), ("trivy", trivy_file), ("grype", grype_file)):
            if uploaded:
                findings.extend(load_findings(json.loads(uploaded.getvalue()), name))
        linked_findings = attach_image_findings(pr_graph, findings, config.get("image_workloads", {}))
        candidates = find_paths(pr_graph, max_length=max_length)
        if differential:
            base_graph = build_graph(load_plan(base_plan), config)
            attach_image_findings(base_graph, findings, config.get("image_workloads", {}))
            paths = compare_paths(find_paths(base_graph, max_length=max_length), candidates)
        else:
            paths = candidates
        data = report_data(pr_graph, paths, findings)
        data["linked_image_findings"] = linked_findings
        data["verification"] = verify_paths(pr_graph, paths) if verify_localstack else []
        data["ai_analysis"] = None
        data["ai_analysis_error"] = None
        if ai_explanations:
            try:
                data["ai_analysis"] = explain_paths(paths, pr_graph, data["ranked_fixes"])
            except RuntimeError as exc:
                data["ai_analysis_error"] = str(exc)
        st.session_state["pathguard_data"] = data
        st.session_state["pathguard_report"] = markdown(data)
        st.session_state["pathguard_gate"] = fail_on
    except (json.JSONDecodeError, PlanError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        st.error(f"Could not analyze these inputs: {exc}")

st.session_state["demo_mode"] = st.checkbox("Try the included vulnerable demo", value=st.session_state.get("demo_mode", False))

data = st.session_state.get("pathguard_data")
if data:
    summary = data["summary"]
    paths = data["paths"]
    threshold = st.session_state.get("pathguard_gate", fail_on)
    failed = (threshold == "critical" and summary["critical"] > 0) or (threshold == "high" and summary["critical"] + summary["high"] > 0)
    status_col, count_col, critical_col, findings_col = st.columns(4)
    status_col.metric("Gate", "FAIL" if failed else "PASS")
    count_col.metric("New attack paths", summary["paths"])
    critical_col.metric("Critical paths", summary["critical"])
    findings_col.metric("Scanner findings", len(data["scanner_findings"]))
    catalog = data.get("attack_catalog", {})
    if catalog.get("source_commit"):
        st.caption(f"MITRE ATT&CK cloud/container catalog: {catalog['techniques']} techniques · source commit {catalog['source_commit']}")
    if paths:
        st.subheader("New attack paths" if differential else "Attack paths")
        for idx, path in enumerate(paths, start=1):
            with st.expander(f"{path['severity'].upper()} · {path['asset_label']} · {len(path['edges'])} steps", expanded=idx == 1):
                st.markdown("#### Attack route")
                route_cols = st.columns([3 if i % 2 == 0 else 0.55 for i in range(len(path["nodes"]) * 2 - 1)])
                for pos, node_id in enumerate(path["nodes"]):
                    node = data["graph"]["nodes"]
                    node_info = next((n for n in node if n["id"] == node_id), {})
                    label = "Internet" if node_id == "internet" else node_info.get("label", node_id)
                    kind = "External entry point" if node_id == "internet" else node_info.get("kind", "Resource").replace("aws_", "").replace("_", " ").title()
                    with route_cols[pos * 2]:
                        st.markdown(f"**{label}**")
                        st.caption(kind)
                    if pos < len(path["nodes"]) - 1:
                        with route_cols[pos * 2 + 1]:
                            st.markdown("### →")
                st.markdown("**What the configuration says**")
                for pos, reason in enumerate(path["reasons"], start=1):
                    st.markdown(f"**Step {pos}.** {reason}")
                explanation = path.get("explanation", {})
                if explanation:
                    st.markdown("#### How an attacker could use this route")
                    st.write(explanation["mechanism"])
                    st.markdown("#### What could be at risk")
                    st.write(explanation["impact"])
                    fix_col, validate_col = st.columns(2)
                    with fix_col:
                        st.markdown("#### Recommended mitigations")
                        st.caption("Rule-based recommendations from the detected path")
                        for item in explanation["fixes"]:
                            st.markdown(f"- {item}")
                    with validate_col:
                        st.markdown("#### Developer review checklist")
                        for item in explanation["validate"]:
                            st.markdown(f"- {item}")
                    ai = data.get("ai_analysis") or {}
                    edge_keys = set(path.get("edges", []))
                    ai_fixes = [item for item in ai.get("fix_suggestions", []) if item.get("edge_key") in edge_keys]
                    with st.container(border=True):
                        st.markdown("#### AI-assisted mitigation ideas")
                        if ai_fixes:
                            for item in ai_fixes:
                                st.markdown(f"**Route step:** `{item['edge_key']}`")
                                st.write(item["suggestion"])
                            st.caption("AI-generated suggestions. Review the Terraform diff and validate service behavior before applying.")
                        else:
                            st.caption("Enable **Add AI explanation** before analysis to request path-specific mitigation ideas. The deterministic recommendations above remain available without AI.")
                    st.info("This is a static Terraform-plan finding. It identifies a modeled route, not proof that an attacker connected or gained access.")
                with st.container(border=True):
                    st.markdown("**Technical evidence**")
                    st.write(f"**Terraform target:** `{path['asset']}`")
                    if path["mitre"]:
                        st.markdown("**Candidate MITRE ATT&CK mappings**")
                        for technique in path["mitre"]:
                            st.markdown(f"[{technique['id']} · {technique['name']}]({technique['url']}) · {technique['mapping_confidence']} mapping")
                            if technique.get("description"):
                                st.caption(technique["description"][:500])
    else:
        st.success("No new entry-to-crown-jewel paths found in this change.")

    if data.get("ai_analysis"):
        ai = data["ai_analysis"]
        st.subheader("AI explanation (suggestions for review)")
        st.write(ai.get("summary", ""))
        for item in ai.get("path_explanations", []):
            st.markdown(f"**Path {item['path_index'] + 1}:** {item['explanation']}")
        if ai.get("technique_reviews"):
            st.markdown("**Technique mapping suggestions**")
            for item in ai["technique_reviews"]:
                st.markdown(f"- `{item['technique_id']}` — {item['reason']}")
        if ai.get("fix_suggestions"):
            st.markdown("**Fix suggestions**")
            for item in ai["fix_suggestions"]:
                st.markdown(f"- `{item['edge_key']}` — {item['suggestion']}")
        st.caption(ai.get("notice", "AI output requires human review."))
    elif data.get("ai_analysis_error"):
        st.warning(f"Path analysis completed, but the optional AI explanation failed: {data['ai_analysis_error']}")

    left, right = st.columns([1, 1])
    with left:
        st.subheader("Ranked fixes")
        if data["ranked_fixes"]:
            st.dataframe(data["ranked_fixes"], hide_index=True, width="stretch")
        else:
            st.info("No path-breaking fixes to rank.")
    with right:
        st.subheader("Scanner findings")
        if data["scanner_findings"]:
            st.dataframe(data["scanner_findings"], hide_index=True, width="stretch")
            st.caption("Critical image vulnerabilities are candidates; automatic image-to-workload path linkage is not implemented yet.")
        else:
            st.info("No scanner reports uploaded.")

    report_text = st.session_state["pathguard_report"]
    st.download_button("Download Markdown report", report_text, file_name="pathguard-report.md", mime="text/markdown")
    st.download_button("Download JSON report", json.dumps(data, indent=2), file_name="pathguard-report.json", mime="application/json")
