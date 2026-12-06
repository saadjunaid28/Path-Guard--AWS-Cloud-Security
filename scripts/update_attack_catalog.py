"""Download MITRE's official STIX data and save a compact cloud technique catalog."""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

DEFAULT_COMMIT = "a8db2f52eb933c9c99060c123e088b3326d3a607"
REPOSITORY = "https://github.com/mitre-attack/attack-stix-data"
PLATFORMS = {"IaaS", "Containers", "Identity Provider", "SaaS", "Office Suite"}


def build_catalog(bundle: dict) -> dict:
    techniques = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        platforms = sorted(set(obj.get("x_mitre_platforms", [])) & PLATFORMS)
        if not platforms:
            continue
        ref = next((r for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id", "").startswith("T")), None)
        if not ref:
            continue
        techniques.append({
            "id": ref["external_id"],
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "url": ref.get("url") or f"https://attack.mitre.org/techniques/{ref['external_id'].replace('.', '/')}/",
            "platforms": platforms,
            "tactics": sorted({phase.get("phase_name", "").replace("-", " ").title()
                               for phase in obj.get("kill_chain_phases", [])
                               if phase.get("kill_chain_name") == "mitre-attack"}),
            "version": obj.get("x_mitre_version"),
            "modified": obj.get("modified"),
        })
    techniques.sort(key=lambda t: t["id"])
    return {"source": REPOSITORY, "source_commit": bundle.get("_pathguard_commit"),
            "source_license": "MITRE ATT&CK STIX data; see MITRE ATT&CK Terms of Use",
            "platform_filter": sorted(PLATFORMS), "techniques": techniques}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", default=DEFAULT_COMMIT, help="Pinned attack-stix-data Git commit SHA")
    parser.add_argument("--output", default="pathguard/data/attack_cloud.json")
    args = parser.parse_args()
    url = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{args.commit}/enterprise-attack/enterprise-attack.json"
    request = urllib.request.Request(url, headers={"User-Agent": "PathGuard-ATTACK-catalog"})
    with urllib.request.urlopen(request, timeout=60) as response:
        bundle = json.load(response)
    bundle["_pathguard_commit"] = args.commit
    catalog = build_catalog(bundle)
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(catalog['techniques'])} cloud/container ATT&CK techniques to {target} ({args.commit})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
