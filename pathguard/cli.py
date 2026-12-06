"""PathGuard command line interface."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .analysis import compare_paths, find_paths
from .ai import explain_paths
from .graph import build_graph
from .plan import PlanError, load_plan
from .report import markdown, report_data, write_report
from .scanners import attach_image_findings, load_findings
from .verifier import verify_paths

def _read_config(path: str | None) -> dict:
    if not path: return {}
    try: return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc: raise ValueError(f"Cannot read config: {exc}") from exc

def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pathguard", description="Differential attack-path analysis for Terraform plans")
    p.add_argument("--plan", required=True, help="Terraform show -json plan for pull request")
    p.add_argument("--base", help="Terraform show -json plan for base branch")
    p.add_argument("--config", help="PathGuard JSON configuration")
    p.add_argument("--checkov", help="Checkov JSON output")
    p.add_argument("--trivy", help="Trivy JSON output")
    p.add_argument("--grype", help="Grype JSON output")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p.add_argument("--output", default="pathguard-report.md", help="Report output path")
    p.add_argument("--max-path-length", type=int, default=8)
    p.add_argument("--fail-on", choices=("critical", "high", "never"), default="critical")
    p.add_argument("--github-output", help="Append GitHub Actions outputs (new_paths, verdict)")
    p.add_argument("--verify-localstack", action="store_true", help="Replay supported public-S3 paths in a disposable LocalStack bucket")
    p.add_argument("--localstack-endpoint", default="http://localhost:4566")
    p.add_argument("--ai-explain", action="store_true", help="Add an optional OpenAI explanation for detected paths (requires API key environment variable)")
    p.add_argument("--ai-model", help="OpenAI model override; default comes from PATHGUARD_AI_MODEL")
    return p

def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = parser().parse_args(argv)
    try:
        config = _read_config(args.config)
        pr_graph = build_graph(load_plan(args.plan), config)
        findings = []
        for scanner in ("checkov", "trivy", "grype"):
            source = getattr(args, scanner)
            if source: findings.extend(load_findings(source, scanner))
        linked_findings = attach_image_findings(pr_graph, findings, config.get("image_workloads", {}))
        pr_paths = find_paths(pr_graph, args.max_path_length)
        if args.base:
            base_graph = build_graph(load_plan(args.base), config)
            # Hold scanner evidence constant across both graph snapshots so this
            # differential gate isolates infrastructure reachability changes.
            attach_image_findings(base_graph, findings, config.get("image_workloads", {}))
            paths = compare_paths(find_paths(base_graph, args.max_path_length), pr_paths)
        else:
            paths = pr_paths
        data = report_data(pr_graph, paths, findings)
        data["linked_image_findings"] = linked_findings
        data["verification"] = verify_paths(pr_graph, paths, args.localstack_endpoint) if args.verify_localstack else []
        if args.ai_explain:
            data["ai_analysis"] = explain_paths(paths, pr_graph, data["ranked_fixes"], model=args.ai_model)
        write_report(data, args.output, args.format)
        print(markdown(data))
        critical = any(p["severity"] == "critical" for p in paths)
        high = any(p["severity"] in ("critical", "high") for p in paths)
        failed = critical if args.fail_on == "critical" else high if args.fail_on == "high" else False
        verdict = "failure" if failed else "success"
        if args.github_output:
            with Path(args.github_output).open("a", encoding="utf-8") as f:
                f.write(f"new_paths={len(paths)}\nverdict={verdict}\n")
        return 1 if failed else 0
    except (PlanError, ValueError, OSError, RuntimeError) as exc:
        print(f"pathguard: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
