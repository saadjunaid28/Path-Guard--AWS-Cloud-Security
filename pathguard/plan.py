"""Terraform plan JSON loading and normalized resource extraction."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

class PlanError(ValueError):
    pass

def load_plan(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source
    try:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanError(f"Cannot read Terraform plan JSON: {exc}") from exc
    if not isinstance(data, dict) or "planned_values" not in data:
        raise PlanError("Input is not Terraform show -json output (planned_values missing)")
    return data

def resources(plan: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    def walk(module: dict[str, Any]) -> None:
        result.extend(module.get("resources", []))
        for child in module.get("child_modules", []):
            walk(child)
    walk(plan.get("planned_values", {}).get("root_module", {}))
    return result

def actions(plan: dict[str, Any]) -> dict[str, list[str]]:
    return {x.get("address", ""): x.get("change", {}).get("actions", []) for x in plan.get("resource_changes", [])}
