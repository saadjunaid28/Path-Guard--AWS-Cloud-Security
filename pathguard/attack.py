"""Local MITRE ATT&CK catalog and conservative graph-relation annotations."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).parent / "data" / "attack_cloud.json"

# These are analyst-selected candidate relationships, not claims that a technique
# occurred. The reported path itself always comes from Terraform graph analysis.
RELATION_TECHNIQUES = {
    "internet_reachable": [("T1190", "contextual")],
    "can_access": [("T1530", "contextual")],
    "public_data": [("T1530", "strong")],
    "can_assume": [("T1078.004", "contextual")],
    "can_pass_role": [("T1548.005", "contextual")],
    "vulnerable_image": [("T1190", "contextual")],
}

RELATION_SEARCH_TERMS = {
    "internet_reachable": "internet public facing remotely exposed application initial access",
    "can_access": "cloud storage object data access collection sensitive bucket read",
    "public_data": "public anonymous cloud storage object data exposure collection",
    "can_assume": "cloud account valid accounts assume role identity privileges",
    "can_pass_role": "temporary elevated cloud access pass role service privilege escalation",
    "vulnerable_image": "container image software vulnerability exploit public facing application",
}


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    try:
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        return {t["id"]: t for t in data.get("techniques", [])}
    except (OSError, json.JSONDecodeError):
        return {}


def techniques_for_relations(relations: list[str]) -> list[dict[str, Any]]:
    catalog = load_catalog()
    result = []
    seen = set()
    for relation in relations:
        for technique_id, confidence in RELATION_TECHNIQUES.get(relation, []):
            if technique_id in seen:
                continue
            seen.add(technique_id)
            info = catalog.get(technique_id, {})
            result.append({
                "id": technique_id,
                "name": info.get("name", technique_id),
                "description": info.get("description", ""),
                "url": info.get("url", f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"),
                "platforms": info.get("platforms", []),
                "tactics": info.get("tactics", []),
                "mapping_confidence": confidence,
                "mapping_note": "Candidate mapping for this graph relationship; it does not prove the adversary technique occurred.",
            })
    return result


def candidate_techniques(relations: list[str], context: str = "", limit: int = 5) -> list[dict[str, Any]]:
    """Retrieve ATT&CK entries by simple local keyword similarity for AI review."""
    catalog = load_catalog()
    candidates = techniques_for_relations(relations)
    selected = {item["id"] for item in candidates}
    query = " ".join([context] + [RELATION_SEARCH_TERMS.get(r, "") for r in relations])
    tokens = {x for x in re.findall(r"[a-z0-9]+", query.lower()) if len(x) > 2}
    ranked = []
    for technique_id, item in catalog.items():
        if technique_id in selected:
            continue
        name_tokens = set(re.findall(r"[a-z0-9]+", item.get("name", "").lower()))
        description_tokens = set(re.findall(r"[a-z0-9]+", item.get("description", "").lower()))
        score = 3 * len(tokens & name_tokens) + len(tokens & description_tokens)
        if score:
            ranked.append((score, technique_id, item))
    ranked.sort(key=lambda x: (-x[0], x[1]))
    for _, technique_id, item in ranked[:max(0, limit - len(candidates))]:
        selected.add(technique_id)
        candidates.append({"id": technique_id, "name": item.get("name", technique_id),
                           "description": item.get("description", ""), "url": item.get("url", ""),
                           "platforms": item.get("platforms", []), "tactics": item.get("tactics", []),
                           "mapping_confidence": "AI candidate", 
                           "mapping_note": "Retrieved by keyword similarity for optional AI review; requires human review."})
    return candidates


def catalog_info() -> dict[str, Any]:
    try:
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        return {"source": data.get("source"), "source_commit": data.get("source_commit"),
                "techniques": len(data.get("techniques", [])), "platform_filter": data.get("platform_filter", [])}
    except (OSError, json.JSONDecodeError):
        return {"source": "unavailable", "source_commit": None, "techniques": 0, "platform_filter": []}
