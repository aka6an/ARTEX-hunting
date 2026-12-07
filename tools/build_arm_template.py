#!/usr/bin/env python3
"""build_arm_template.py - generate deploy/artex-sentinel-content.json from manifest.json.

The template adds to a Microsoft Sentinel workspace:
  * every Sentinel hunt as a saved Hunting Query
  * every Defender XDR hunt marked "sentinelPortable" as a Hunting Query, converted Timestamp -> TimeGenerated
    (works when Defender XDR data is streamed to the workspace) and re-checked with kqlcheck
  * every Sentinel detection as a Scheduled analytics rule, DISABLED unless enableRules=true

Usage:
  python tools/build_arm_template.py           # write the template
  python tools/build_arm_template.py --check   # exit 1 if the committed template is out of date

Ported from repo C's build-arm-template.js. The template has not been deployed by this tool: run
`az deployment group what-if` against your own resource group first.
"""
from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import kqlcheck  # noqa: E402

OUT = ROOT / "deploy" / "artex-sentinel-content.json"
NAMESPACE = uuid.UUID("3c0d7a52-4b0e-4f6e-9a77-0e5c1d2b8a10")
TACTICS = {"Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
           "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "CommandAndControl",
           "Exfiltration", "Impact"}
SEVERITIES = {"Informational", "Low", "Medium", "High"}


def minutes(iso: str) -> int:
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", iso)
    if not m or iso in ("P", "PT"):
        raise ValueError(f"not an ISO 8601 duration: {iso}")
    return int(m.group(1) or 0) * 1440 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)


def arm_string(s: str) -> str:
    return "[" + s if s.startswith("[") and s.endswith("]") else s


def build() -> tuple[dict, list[str]]:
    problems: list[str] = []
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    schemas = kqlcheck.load_schemas()
    resources = []
    for h in manifest["hunts"]:
        if h["platform"] == "defender-xdr" and not h.get("sentinelPortable"):
            continue
        q = (ROOT / h["file"]).read_text(encoding="utf-8")
        if h["platform"] == "defender-xdr":
            q = re.sub(r"\bTimestamp\b", "TimeGenerated", q)
            q = re.sub(r"^// Platform : .*$", "// Platform : Microsoft Sentinel (converted from the Defender XDR hunt: Timestamp -> TimeGenerated)", q, count=1, flags=re.M)
            res = kqlcheck.check_text(q, "sentinel", schemas, "converted/" + h["file"])
            errs = [f for f in res["findings"] if f["code"].startswith("E-")]
            if errs:
                problems.append(f"{h['id']}: converted query fails kqlcheck: {errs[0]['message']}")
        resources.append({
            "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
            "apiVersion": "2020-08-01",
            "name": f"[concat(parameters('workspace'), '/{uuid.uuid5(NAMESPACE, 'hunt:' + h['id'])}')]",
            "properties": {
                "category": "Hunting Queries",
                "displayName": arm_string(h["title"]),
                "query": arm_string(q),
                "version": 2,
                "tags": [
                    {"name": "description", "value": arm_string(h["title"])},
                    {"name": "tactics", "value": ",".join(h["tactics"])},
                    {"name": "techniques", "value": ",".join(h["techniques"])},
                ],
            },
        })
    for d in manifest["detections"]:
        if d["platform"] != "sentinel":
            continue
        for t in d["tactics"]:
            if t not in TACTICS:
                problems.append(f"{d['id']}: unknown tactic {t}")
        for t in d["techniques"]:
            if not re.fullmatch(r"T\d{4}", t):
                problems.append(f"{d['id']}: technique {t} must be a parent ID")
        if d["severity"] not in SEVERITIES:
            problems.append(f"{d['id']}: bad severity")
        freq, period = minutes(d["queryFrequency"]), minutes(d["queryPeriod"])
        if not (5 <= freq <= 20160) or not (5 <= period <= 20160) or period < freq:
            problems.append(f"{d['id']}: frequency/period outside Sentinel limits")
        q = (ROOT / d["file"]).read_text(encoding="utf-8")
        resources.append({
            "type": "Microsoft.SecurityInsights/alertRules",
            "apiVersion": "2024-03-01",
            "scope": "[format('Microsoft.OperationalInsights/workspaces/{0}', parameters('workspace'))]",
            "name": str(uuid.uuid5(NAMESPACE, "rule:" + d["id"])),
            "kind": "Scheduled",
            "properties": {
                "displayName": arm_string(d["name"]),
                "description": arm_string(d["description"]),
                "severity": d["severity"],
                "enabled": "[parameters('enableRules')]",
                "query": arm_string(q),
                "queryFrequency": d["queryFrequency"],
                "queryPeriod": d["queryPeriod"],
                "triggerOperator": "GreaterThan",
                "triggerThreshold": 0,
                "suppressionEnabled": False,
                "suppressionDuration": "PT5H",
                "tactics": d["tactics"],
                "techniques": d["techniques"],
                "entityMappings": d["entityMappings"],
                "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
                "incidentConfiguration": {
                    "createIncident": True,
                    "groupingConfiguration": {
                        "enabled": False, "reopenClosedIncident": False, "lookbackDuration": "PT5H",
                        "matchingMethod": "AllEntities", "groupByEntities": [], "groupByAlertDetails": [],
                        "groupByCustomDetails": []},
                },
            },
        })
    names = [r["name"] for r in resources]
    if len(names) != len(set(names)):
        problems.append("duplicate resource names")
    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "2.0.0.0",
        "metadata": {"description": "ARTEX consolidated hunting pack: Sentinel hunting queries and analytics rules (rules disabled by default). Generated by tools/build_arm_template.py - do not edit by hand."},
        "parameters": {
            "workspace": {"type": "string", "metadata": {"description": "Log Analytics workspace name with Microsoft Sentinel enabled"}},
            "enableRules": {"type": "bool", "defaultValue": False, "metadata": {"description": "Create the analytics rules enabled. Leave false until each rule is tuned."}},
        },
        "resources": resources,
    }
    return template, problems


def main(argv: list[str]) -> int:
    template, problems = build()
    text = json.dumps(template, indent=2, ensure_ascii=False) + "\n"
    if len(text.encode()) > 4 * 1024 * 1024:
        problems.append("template exceeds the 4 MB ARM limit")
    for p in problems:
        print("ERROR ", p)
    if problems:
        return 1
    hunts = sum(1 for r in template["resources"] if r["type"].endswith("savedSearches"))
    rules = len(template["resources"]) - hunts
    if "--check" in argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("deploy/artex-sentinel-content.json is out of date: run python tools/build_arm_template.py")
            return 1
        print(f"Template up to date: {hunts} hunting queries, {rules} analytics rules")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)}: {hunts} hunting queries, {rules} analytics rules (disabled by default)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
