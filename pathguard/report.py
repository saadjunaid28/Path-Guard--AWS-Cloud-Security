"""Markdown and JSON report rendering."""
from __future__ import annotations
import json
from pathlib import Path
from .analysis import rank_fixes
from .attack import catalog_info
from .model import SecurityGraph

def explain_path(path: dict, graph: SecurityGraph) -> dict[str, str | list[str]]:
    """Create deterministic, developer-readable context from modeled path evidence."""
    nodes = path.get("nodes", [])
    kinds = [graph.nodes[n].kind for n in nodes if n in graph.nodes]
    edge_reasons = path.get("reasons", [])
    asset = graph.nodes.get(path.get("asset", ""))
    title = asset.kind.replace("aws_", "").replace("_", " ").upper() if asset else "CLOUD ASSET"
    if "aws_db_instance" in kinds or "aws_rds_cluster" in kinds:
        mechanism = "The database endpoint is configured as publicly accessible, and its attached security group allows inbound traffic from the public internet on the database port. An external client can therefore attempt to connect directly; if the database accepts a reachable account or has a vulnerable service, the attacker may try to access or exploit it."
        impact = "A successful compromise could expose, alter, or delete database records. The exact impact depends on authentication, database permissions, network behavior, and the data stored there; this Terraform path alone does not prove that login or exploitation would succeed."
        fixes = ["Set the database endpoint to private unless public access is a documented requirement.", "Restrict the database security-group rule to the application security group or approved private CIDR; remove 0.0.0.0/0 and ::/0.", "Require strong authentication, least-privilege database accounts, encryption, backups, and monitoring."]
        validate = ["Confirm the database port and attached security groups in the plan.", "Check whether the database is intended to be reachable from the internet.", "Review database authentication and data sensitivity outside this static plan analysis."]
    elif "aws_instance" in kinds and "aws_iam_role" in kinds and "aws_s3_bucket" in kinds:
        mechanism = "An internet-reachable compute workload uses an IAM role that has permission to read objects from an S3 bucket. If an attacker can exploit the application or obtain code execution on that workload, the workload identity may let them request objects using the role's permissions."
        impact = "An attacker could potentially read sensitive objects accessible to the role. The modeled route does not prove an application vulnerability, credential theft, or successful access; those depend on runtime controls and effective AWS policy."
        fixes = ["Remove public reachability where it is unnecessary; otherwise restrict ingress to required ports and trusted sources.", "Limit S3 permissions to required actions and specific bucket/object ARNs; avoid Resource * and broad s3:* grants.", "Keep sensitive buckets private and enable logging, encryption, and monitoring."]
        validate = ["Confirm the workload is intentionally public and inspect its application exposure.", "Evaluate the effective IAM policy, including conditions and boundaries.", "Verify the target bucket contains sensitive data and review bucket policy controls."]
    elif "aws_s3_bucket" in kinds and any("public" in reason.lower() for reason in edge_reasons):
        mechanism = "The bucket ACL or bucket policy grants anonymous public read access. A person on the internet who knows or discovers an object URL may be able to retrieve objects without an AWS identity."
        impact = "Publicly readable objects may disclose personal, business, or operational data. This finding does not establish which objects exist or whether their URLs are discoverable."
        fixes = ["Remove public-read ACLs and wildcard-principal read grants.", "Enable S3 Block Public Access at the account and bucket level where compatible.", "Review object contents and access logs; rotate or remove exposed data if needed."]
        validate = ["Inspect bucket ACL, bucket policy, access point policy, and account-level Block Public Access.", "Determine which objects were accessible and for how long."]
    else:
        mechanism = "The modeled relationships indicate a possible route from an entry point to a sensitive asset. Follow each route step and reason below to see which configuration creates the connection."
        impact = "If each modeled relationship is effective and the entry point is reachable, an attacker may be able to reach or affect the target asset. Validate the relevant permissions and runtime controls before treating this as confirmed exposure."
        fixes = ["Review the exposure or entry-point relationship first.", "Reduce permissions along the route to the minimum required.", "Re-run PathGuard after changing the plan and confirm the path is removed."]
        validate = ["Check each resource and relationship against the plan and deployed configuration.", "Confirm policy conditions, network controls, and runtime protections that may not be represented."]
    return {"asset_type": title, "mechanism": mechanism, "impact": impact, "fixes": fixes, "validate": validate}

def report_data(graph: SecurityGraph, paths: list[dict], findings: list[dict] | None = None) -> dict:
    for path in paths:
        path["explanation"] = explain_path(path, graph)
    return {"summary": {"paths": len(paths), "critical": sum(p["severity"] == "critical" for p in paths),
                        "high": sum(p["severity"] == "high" for p in paths), "nodes": len(graph.nodes), "edges": len(graph.edges)},
            "paths": paths, "ranked_fixes": rank_fixes(graph, paths), "scanner_findings": findings or [],
            "linked_image_findings": [], "verification": [], "ai_analysis": None,
            "attack_catalog": catalog_info(), "graph": graph.to_dict()}

def markdown(data: dict) -> str:
    s = data["summary"]
    lines = ["# PathGuard security report", "", f"**{s['paths']} attack path(s)** · {s['critical']} critical · {s['high']} high", ""]
    if not data["paths"]: lines += ["No entry-to-crown-jewel paths were found.", ""]
    for i, p in enumerate(data["paths"], 1):
        lines += [f"## {i}. {p['severity'].upper()}: {' → '.join(p['nodes'])}", "",
                  f"Target: **{p['asset_label']}**", ""]
        lines += [f"- {r}" for r in p["reasons"]]
        explanation = p.get("explanation", {})
        if explanation:
            lines += ["", "### How the attack could work", "", explanation["mechanism"], "",
                      "### Potential impact", "", explanation["impact"], "",
                      "### Recommended developer actions", ""]
            lines += [f"- {x}" for x in explanation["fixes"]]
            lines += ["", "### Validate before closing", ""]
            lines += [f"- {x}" for x in explanation["validate"]]
        if p["mitre"]:
            lines += ["- Candidate MITRE ATT&CK mappings:"]
            lines += [f"  - [{x['id']} {x['name']}]({x['url']}) · {x['mapping_confidence']} mapping" for x in p["mitre"]]
            for x in p["mitre"]:
                if x.get("description"):
                    description = " ".join(x["description"].split())
                    suffix = "…" if len(description) > 260 else ""
                    lines += [f"    - {description[:260]}{suffix}"]
        lines.append("")
    lines += ["## Ranked fixes", ""]
    if data["ranked_fixes"]:
        if all(f.get("minimum_cut") for f in data["ranked_fixes"]):
            lines += ["These changes form a minimum-cardinality cut across the reported paths.", "", "| Priority | Change | Reported paths affected | Rationale |", "|---:|---|---:|---|"]
        else:
            lines += ["| Priority | Change to consider | Reported paths affected | Rationale |", "|---:|---|---:|---|"]
        for i, f in enumerate(data["ranked_fixes"], 1): lines.append(f"| {i} | `{f['change']}` | {f['paths_broken']} | {f['reason']} |")
    else: lines.append("No path-breaking changes to rank.")
    lines += ["", "## Scanner findings", "", f"Imported findings: **{len(data['scanner_findings'])}**. Critical image findings are flagged as potential workload entry points and require an exposed-workload match to form a path.", ""]
    if data.get("linked_image_findings"):
        lines += [f"Linked critical image findings: **{len(data['linked_image_findings'])}**.", ""]
    if data.get("verification"):
        lines += ["## LocalStack replay", ""]
        lines += [f"- **{v['status']}**: {v['detail']}" for v in data["verification"]]
        lines.append("")
    catalog = data.get("attack_catalog", {})
    if catalog.get("source_commit"):
        lines += [f"MITRE ATT&CK catalog: {catalog['techniques']} cloud/container techniques from commit `{catalog['source_commit']}`.", ""]
    ai = data.get("ai_analysis")
    if ai:
        lines += ["## Optional AI explanation", "", ai.get("summary", ""), ""]
        for item in ai.get("path_explanations", []):
            lines += [f"- **Path {item['path_index'] + 1}:** {item['explanation']}"]
        if ai.get("technique_reviews"):
            lines += ["", "AI technique review:"]
            lines += [f"- {item['technique_id']}: {item['reason']}" for item in ai["technique_reviews"]]
        if ai.get("fix_suggestions"):
            lines += ["", "AI fix notes:"]
            lines += [f"- `{item['edge_key']}`: {item['suggestion']}" for item in ai["fix_suggestions"]]
        lines += ["", f"_{ai.get('notice', 'AI output requires human review.')}_", ""]
    return "\n".join(lines)

def write_report(data: dict, output: str | Path, fmt: str) -> None:
    path = Path(output); path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) if fmt == "json" else markdown(data), encoding="utf-8")
