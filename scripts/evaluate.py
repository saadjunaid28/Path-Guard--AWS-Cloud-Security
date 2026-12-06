"""Evaluate PathGuard against a JSON file of manually labeled path sequences."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pathguard.analysis import compare_paths, find_paths
from pathguard.graph import build_graph
from pathguard.plan import load_plan


def evaluate(dataset_path: Path) -> dict:
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = dataset.get("cases", [])
    results, tp, fp, fn = [], 0, 0, 0
    for case in cases:
        started = time.perf_counter()
        base_file = (dataset_path.parent / case["base_plan"]).resolve()
        pr_file = (dataset_path.parent / case["pr_plan"]).resolve()
        base_paths = find_paths(build_graph(load_plan(base_file)))
        pr_paths = find_paths(build_graph(load_plan(pr_file)))
        predicted = {tuple(p["nodes"]) for p in compare_paths(base_paths, pr_paths)}
        expected = {tuple(x) for x in case.get("expected_new_paths", [])}
        elapsed = time.perf_counter() - started
        case_tp, case_fp, case_fn = len(predicted & expected), len(predicted - expected), len(expected - predicted)
        tp += case_tp; fp += case_fp; fn += case_fn
        results.append({"name": case["name"], "expected": [list(x) for x in sorted(expected)],
                        "predicted": [list(x) for x in sorted(predicted)], "true_positive": case_tp,
                        "false_positive": case_fp, "false_negative": case_fn, "seconds": round(elapsed, 6),
                        "checkov_findings": case.get("checkov_findings"),
                        "prowler_findings": case.get("prowler_findings")})
    precision = tp / (tp + fp) if tp + fp else (1.0 if not fn else 0.0)
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {"dataset": dataset.get("description"), "cases": len(cases), "metrics": {
                "true_positive": tp, "false_positive": fp, "false_negative": fn,
                "precision": precision, "recall": recall,
                "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
                "false_discovery_rate": fp / (fp + tp) if fp + tp else 0.0,
                "runtime_seconds": sum(x["seconds"] for x in results)}, "results": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", nargs="?", default="evaluation/known_paths.json")
    parser.add_argument("--output", default="evaluation/results.json")
    args = parser.parse_args()
    report = evaluate(Path(args.dataset))
    output = Path(args.output); output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
