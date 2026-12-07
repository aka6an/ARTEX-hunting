#!/usr/bin/env python3
"""run_sentinel_smoke.py - explicit, read-only execution check of Sentinel hunts through Azure CLI.

Runs selected Sentinel hunts from manifest.json against ONE Log Analytics workspace and prints only a
status and a row count per hunt - never the rows. Use it to prove a hunt compiles and runs in your
workspace; it says nothing about detection quality.

  az login --tenant <TENANT_ID> && az account set --subscription <SUBSCRIPTION_ID>
  python tools/run_sentinel_smoke.py --workspace <WORKSPACE_CUSTOMER_GUID> --ids 0A 2A 4B
  python tools/run_sentinel_smoke.py --workspace <GUID> --all --timespan P14D

Safety: no shell=True, no state-changing CLI commands, Defender XDR hunts refused, explicit selection required,
a timeout or CLI error is reported as FAIL (never as "no matches"). Each query is wrapped as
`<query> | take 1` so output stays small; aggregations can still scan a lot of data and incur cost.

Ported from repo B's scripts/validate_sentinel.py. Repo A's run_live_hunt.sh is not used: it joined each
file onto one line, so a trailing // comment silently commented out the rest of the query.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def select(items, ids=None, all_queries=False):
    sentinel = {x["id"]: x for x in items if x["platform"] == "sentinel"}
    if all_queries:
        return list(sentinel.values())
    if not ids or any(i not in sentinel for i in ids):
        raise ValueError("Select existing Sentinel hunt IDs only (see manifest.json); Defender XDR hunts run in the portal.")
    return [sentinel[i] for i in dict.fromkeys(ids)]


def run_query(workspace, query, timespan, timeout=300):
    cmd = ["az", "monitor", "log-analytics", "query", "--workspace", workspace,
           "--analytics-query", query.rstrip().rstrip(";") + "\n| take 1", "--timespan", timespan, "--output", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode:
            return "FAIL", "CLI returned a nonzero status; open the query in the portal to see the error."
        if result.stderr.strip():
            return "REVIEW", "CLI printed diagnostics (partial results or warnings); check in the portal."
        parsed = json.loads(result.stdout)
        if not isinstance(parsed, list):
            return "REVIEW", "Unexpected response shape; check in the portal."
        return "PASS_EXECUTION_ONLY", f"{len(parsed)} sample row(s); detection quality not assessed"
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return "FAIL", "CLI unavailable, timed out, or returned invalid JSON."


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--workspace", required=True, type=lambda x: str(uuid.UUID(x)),
                   help="Log Analytics workspace customer ID (a GUID, not the ARM resource ID)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--ids", nargs="+")
    g.add_argument("--all", action="store_true")
    p.add_argument("--timespan", default="P14D", help="ISO 8601 duration passed to the API (default P14D)")
    args = p.parse_args(argv)
    if not re.fullmatch(r"P(?:[1-9][0-9]*D|T[1-9][0-9]*H)", args.timespan):
        p.error("Use a positive ISO 8601 day or hour duration, for example P14D or PT24H.")
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    try:
        selected = select(manifest["hunts"], args.ids, args.all)
    except ValueError as exc:
        p.error(str(exc))
    failed = False
    for item in selected:
        status, detail = run_query(args.workspace, (ROOT / item["file"]).read_text(encoding="utf-8"), args.timespan)
        print(f"{item['id']:<8} {status}: {detail}")
        failed |= status != "PASS_EXECUTION_ONLY"
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
