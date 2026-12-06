"""Adapters for optional Checkov, Trivy, and Grype JSON output."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

def load_findings(source: str | Path | dict[str, Any], scanner: str) -> list[dict[str, Any]]:
    data = source if isinstance(source, dict) else json.loads(Path(source).read_text(encoding="utf-8"))
    findings = []
    if scanner.lower() == "checkov":
        for item in data.get("results", {}).get("failed_checks", []):
            findings.append({"scanner": "checkov", "id": item.get("check_id"), "severity": item.get("severity", "MEDIUM"),
                             "resource": item.get("resource"), "title": item.get("check_name"), "entry_point": False})
    elif scanner.lower() == "trivy":
        for result in data.get("Results", []):
            target = result.get("Target", "image")
            for vuln in result.get("Vulnerabilities", []) or []:
                findings.append({"scanner": "trivy", "id": vuln.get("VulnerabilityID"), "severity": vuln.get("Severity", "UNKNOWN"),
                                 "resource": target, "image": target, "title": vuln.get("Title"), "entry_point": vuln.get("Severity") == "CRITICAL",
                                 "fixed_version": vuln.get("FixedVersion")})
    elif scanner.lower() == "grype":
        source = data.get("source", {})
        source_target = source.get("target", {}) if isinstance(source, dict) else {}
        image_name = source_target.get("userInput") or source_target.get("imageID") if isinstance(source_target, dict) else None
        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            severity = vuln.get("severity", "Unknown")
            artifact = match.get("artifact", {})
            findings.append({"scanner": "grype", "id": vuln.get("id"), "severity": severity,
                             "resource": artifact.get("name"), "image": image_name or artifact.get("name"), "title": vuln.get("description"),
                             "entry_point": severity.upper() == "CRITICAL"})
    else:
        raise ValueError("scanner must be checkov, trivy, or grype")
    return findings

def attach_image_findings(graph, findings: list[dict[str, Any]], image_workloads: dict[str, str]) -> list[dict[str, Any]]:
    """Link critical scanner findings to explicitly mapped, internet-exposed workloads."""
    from .model import Edge, Node
    public_workloads = {e.target for e in graph.edges.values() if e.relation == "internet_reachable"}
    linked = []
    for finding in findings:
        if str(finding.get("severity", "")).upper() != "CRITICAL":
            continue
        workload_id = image_workloads.get(str(finding.get("image") or finding.get("resource") or ""))
        if workload_id not in public_workloads or workload_id not in graph.nodes:
            continue
        cve_id = finding.get("id") or "critical-cve"
        node_id = f"cve:{finding.get('scanner')}:{cve_id}:{workload_id}"
        graph.add_node(Node(node_id, "container_vulnerability", str(cve_id), finding, entry=True, sensitivity=2))
        graph.add_edge(Edge(node_id, workload_id, "vulnerable_image", "Critical image vulnerability on internet-exposed workload", str(cve_id)))
        linked.append({**finding, "workload": workload_id, "linked": True})
    return linked
