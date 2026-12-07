"""Offline tests for the consolidated ARTEX hunting repository. Standard library only.

Run:  python -m unittest discover -s tests -v
These tests never contact Azure. They prove structure, static query checks, the generated template and the
runner's safety behaviour - not detection quality, which needs your own data.
"""
import csv
import ipaddress
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import kqlcheck  # noqa: E402
import run_sentinel_smoke  # noqa: E402

SCHEMAS = kqlcheck.load_schemas()
MANIFEST = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))


def read_iocs():
    with (ROOT / "intel" / "iocs.csv").open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def codes(text, platform="sentinel", rel=""):
    return {f["code"] for f in kqlcheck.check_text(text, platform, SCHEMAS, rel)["findings"]}


class TestCheckerCatchesDefects(unittest.TestCase):
    """A checker that never fails is worthless: each case has exactly one known defect."""

    MUST_FAIL = [
        ("unknown column", "sentinel", 'SigninLogs | where NoSuchColumn == "x"', "E-COLUMN"),
        ("unknown table (AKVAuditLogs typo found in repo C's first draft)", "sentinel", "AKVAuditLogs | take 1", "E-TABLE"),
        ("Timestamp in a Sentinel query", "sentinel", "DeviceProcessEvents | where Timestamp > ago(1d)", "E-TIME"),
        ("XDR-only table in Sentinel", "sentinel", "EntraIdSpnSignInEvents | take 1", "E-TABLE"),
        ("string column compared with a number", "sentinel", "SigninLogs | where ResultType == 0", "E-TYPE"),
        ("int column compared with a string", "defender-xdr", 'EntraIdSpnSignInEvents | where ErrorCode == "0"', "E-TYPE"),
        ("summarize item without an aggregate (repo A hunt 07 defect)", "defender-xdr",
         "DeviceProcessEvents | summarize n = count(), Flag = false by DeviceId", "E-AGG"),
        ("prev() without sort", "sentinel", "SigninLogs | extend p = prev(TimeGenerated)", "E-SERIAL"),
        ("unclosed parenthesis", "sentinel", "SigninLogs | summarize count( by IPAddress", "E-SYNTAX"),
        ("unterminated string", "sentinel", 'SigninLogs | where UserAgent has "curl', "E-SYNTAX"),
    ]
    MUST_WARN = [
        ("coalesce over a typed AzureDiagnostics column (repo A hunt 06)", "sentinel",
         'AzureDiagnostics | extend P = coalesce(column_ifexists("identity_claim_upn_s", ""), column_ifexists("identity_claim_appid_g", ""))',
         "W-COALESCE"),
        ("trailing comment that breaks line-joining runners (repo A run_live_hunt.sh)", "sentinel",
         'let x = dynamic(["a"]); // replace me\nSigninLogs | take 1', "W-INLINE"),
        ("term operator with punctuation-edged literal (repo A '[200~')", "defender-xdr",
         'DeviceProcessEvents | where ProcessCommandLine has_any ("[200~")', "W-TERM"),
    ]
    MUST_PASS = [
        ("filter and summarize", "sentinel",
         'SigninLogs | where ResultType == "0" | summarize count() by IPAddress, bin(TimeGenerated, 1h)'),
        ("arg_max tuple in XDR", "defender-xdr",
         "DeviceProcessEvents | summarize (Timestamp, ReportId) = arg_max(Timestamp, ReportId) by DeviceId"),
        ("XDR-only table in XDR", "defender-xdr", "EntraIdSpnSignInEvents | where ErrorCode in (7000215, 7000222) | take 10"),
        ("fuzzy union with dynamic paths", "sentinel",
         "union isfuzzy=true (AuditLogs | project A = tostring(InitiatedBy.user.userPrincipalName)), (SigninLogs | project A = UserPrincipalName) | take 1"),
        ("sorted prev()", "sentinel", "SigninLogs | sort by TimeGenerated asc | extend p = prev(TimeGenerated)"),
        ("withsource name", "sentinel", "union isfuzzy=true withsource=Src AuditLogs, SigninLogs | summarize count() by Src"),
    ]

    def test_must_fail(self):
        for name, platform, query, code in self.MUST_FAIL:
            with self.subTest(name):
                self.assertIn(code, codes(query, platform))

    def test_must_warn(self):
        for name, platform, query, code in self.MUST_WARN:
            with self.subTest(name):
                self.assertIn(code, codes(query, platform))

    def test_must_pass(self):
        for name, platform, query in self.MUST_PASS:
            with self.subTest(name):
                self.assertFalse({c for c in codes(query, platform) if c.startswith("E-")})


class TestQueries(unittest.TestCase):
    FILES = sorted(p for d in ("queries", "detections") for p in (ROOT / d).rglob("*.kql"))

    def test_every_query_passes_static_checks(self):
        for f in self.FILES:
            rel = f.relative_to(ROOT).as_posix()
            res = kqlcheck.check_text(f.read_text(encoding="utf-8"), kqlcheck.platform_of(rel), SCHEMAS, rel)
            bad = [x for x in res["findings"] if x["code"].startswith(("E-", "W-"))]
            with self.subTest(rel):
                self.assertEqual(bad, [])

    def test_headers_and_declared_tables(self):
        for f in self.FILES:
            rel = f.relative_to(ROOT).as_posix()
            text = f.read_text(encoding="utf-8")
            header = []
            for line in text.splitlines():
                if not line.startswith("//"):
                    break
                header.append(line)
            with self.subTest(rel):
                self.assertRegex(header[0], r"^// (ARTEX (hunt|detection) |Snippet: )")
                self.assertTrue(any("Origin" in h for h in header), "header must say where the query came from")
                if rel.startswith("queries/") and "/snippets/" not in rel:
                    for label in ("Platform", "Tables", "ATT&CK", "Basis", "Docs"):
                        self.assertTrue(any(re.match(rf"^//\s*{re.escape(label)}\s*:", h) for h in header), label)
                    start = next(i for i, h in enumerate(header) if re.match(r"^//\s*Tables\s*:", h))
                    block = header[start]
                    for h in header[start + 1:]:
                        if re.match(r"^//\s*[A-Za-z&]+\s*:", h):
                            break
                        block += " " + h
                    declared = sorted(t for t in SCHEMAS[kqlcheck.platform_of(rel)] if re.search(rf"\b{t}\b", block))
                    used = kqlcheck.check_text(text, kqlcheck.platform_of(rel), SCHEMAS, rel)["tables"]
                    self.assertEqual(declared, used)

    def test_manifest_matches_files(self):
        listed = [x["file"] for x in MANIFEST["hunts"] + MANIFEST["detections"]]
        ids = [x["id"] for x in MANIFEST["hunts"] + MANIFEST["detections"]]
        self.assertEqual(len(ids), len(set(ids)), "IDs must be unique")
        actual = {f.relative_to(ROOT).as_posix() for f in self.FILES if "/snippets/" not in f.as_posix()}
        self.assertEqual(set(listed), actual)
        for item in MANIFEST["hunts"]:
            self.assertIn(item["basis"], ("Reported", "Judgment"), item["id"])

    def test_every_hunt_is_in_the_runbook(self):
        runbook = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
        for item in MANIFEST["hunts"] + MANIFEST["detections"]:
            with self.subTest(item["id"]):
                self.assertIn(Path(item["file"]).name, runbook)

    def test_xdr_custom_detections_return_required_columns(self):
        for f in (ROOT / "detections" / "defender-xdr").glob("*.kql"):
            body = "\n".join(l for l in f.read_text().splitlines() if not l.startswith("//"))
            for col in ("Timestamp", "DeviceId", "ReportId"):
                self.assertRegex(body, rf"\b{col}\b", f.name)
            self.assertNotRegex(body, r"Timestamp\s*>=?\s*ago\(", f.name)


class TestTemplate(unittest.TestCase):
    def test_template_is_current_and_rules_disabled(self):
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "build_arm_template.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        t = json.loads((ROOT / "deploy" / "artex-sentinel-content.json").read_text(encoding="utf-8"))
        self.assertFalse(t["parameters"]["enableRules"]["defaultValue"])
        for r in t["resources"]:
            if r["type"].endswith("alertRules"):
                self.assertEqual(r["properties"]["enabled"], "[parameters('enableRules')]")


class TestRunner(unittest.TestCase):
    items = [{"id": "0A", "platform": "sentinel"}, {"id": "6A", "platform": "defender-xdr"}]

    def test_selection_refuses_xdr_and_unknown(self):
        self.assertEqual(run_sentinel_smoke.select(self.items, ["0A", "0A"]), [self.items[0]])
        with self.assertRaises(ValueError):
            run_sentinel_smoke.select(self.items, ["6A"])
        with self.assertRaises(ValueError):
            run_sentinel_smoke.select(self.items, [])

    @patch("run_sentinel_smoke.subprocess.run")
    def test_success_prints_no_rows(self, m):
        m.return_value = CompletedProcess([], 0, '[{"secret":"not printed"}]', "")
        status, detail = run_sentinel_smoke.run_query("w", "T | take 3", "P1D")
        self.assertEqual(status, "PASS_EXECUTION_ONLY")
        self.assertNotIn("secret", detail)
        self.assertEqual(m.call_args.args[0][:4], ["az", "monitor", "log-analytics", "query"])
        self.assertIn("T | take 3\n| take 1", m.call_args.args[0])

    @patch("run_sentinel_smoke.subprocess.run")
    def test_failures_are_not_reported_as_no_match(self, m):
        m.return_value = CompletedProcess([], 1, "", "error")
        self.assertEqual(run_sentinel_smoke.run_query("w", "T", "P1D")[0], "FAIL")
        m.return_value = CompletedProcess([], 0, "[]", "warning")
        self.assertEqual(run_sentinel_smoke.run_query("w", "T", "P1D")[0], "REVIEW")
        m.return_value = CompletedProcess([], 0, "not json", "")
        self.assertEqual(run_sentinel_smoke.run_query("w", "T", "P1D")[0], "FAIL")
        m.side_effect = TimeoutExpired("az", 300)
        self.assertEqual(run_sentinel_smoke.run_query("w", "T", "P1D")[0], "FAIL")

    def test_query_with_trailing_comment_survives(self):
        # Regression for repo A's runner: line-joining turned a trailing comment into a query-killer.
        q = 'let x = 1;\n// comment\nSigninLogs | take 1'
        with patch("run_sentinel_smoke.subprocess.run") as m:
            m.return_value = CompletedProcess([], 0, "[]", "")
            run_sentinel_smoke.run_query("w", q, "P1D")
            sent = m.call_args.args[0][m.call_args.args[0].index("--analytics-query") + 1]
            self.assertIn("\nSigninLogs | take 1", sent)


class TestDocsAndIntel(unittest.TestCase):
    def test_relative_links_and_images_resolve(self):
        for md in ROOT.rglob("*.md"):
            if "node_modules" in md.parts:
                continue
            for link in re.findall(r"\]\(([^)\s]+)\)", md.read_text(encoding="utf-8")):
                if link.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                target = (md.parent / link.split("#")[0]).resolve()
                with self.subTest(f"{md.relative_to(ROOT)} -> {link}"):
                    self.assertTrue(target.exists())

    def test_iocs_are_well_formed_and_sourced(self):
        rows = read_iocs()
        self.assertGreater(len(rows), 20)
        for r in rows:
            with self.subTest(r["indicator"]):
                self.assertTrue(r["source"].strip())
                if r["type"] == "ipv4":
                    ipaddress.IPv4Address(r["indicator"])

    def test_endpoint_sweep_uses_the_csv_addresses(self):
        rows = read_iocs()
        want = {r["indicator"] for r in rows if r["type"] == "ipv4" and r["confidence"] == "high"}
        text = "\n".join(l for l in (ROOT / "queries" / "defender-xdr" / "1E-published-ip-endpoint-sweep.kql").read_text().splitlines()
                         if not l.lstrip().startswith("//"))
        have = set(re.findall(r'"(\d+\.\d+\.\d+\.\d+)"', text))
        self.assertEqual(want, have)


if __name__ == "__main__":
    unittest.main()
