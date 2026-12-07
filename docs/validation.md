# What the validation covers

![Validation pipeline](../images/08-validation-pipeline.png)

## Checks that ran when this edition was built (6 December 2026)

| Check | Tool | Result |
|---|---|---|
| Tables, columns, types, aggregates, serialization, time column, custom-detection columns for all 47 `.kql` files (39 hunts, 2 snippets, 6 detections) | `tools/kqlcheck.py` | 0 errors, 0 warnings (2 informational notes: placeholder IPs in pivot queries 1B and 3C, 1 in D1's comment) |
| The checker catches known defects | `tests/` - 10 must-fail, 3 must-warn, 6 must-pass fixtures, including repo A's real defects | All pass |
| Every hunt and detection is listed in `manifest.json`, has a full header, and its `Tables` line matches the tables it uses | `tests/` | All pass |
| Every hunt and detection is linked from the runbook; every relative link and image resolves | `tests/` | All pass |
| Defender custom detections return `Timestamp`, `DeviceId`, `ReportId` and do not filter on `Timestamp` | `tests/`, kqlcheck `E-RULE` | Pass |
| ARM template is current, converted XDR hunts re-checked against the Sentinel schema, rule settings inside Sentinel limits, rules disabled by default | `tools/build_arm_template.py --check`, `tests/` | Pass (32 hunting queries, 4 rules) |
| Runner never prints rows, refuses XDR hunts, reports CLI errors and timeouts as FAIL, keeps comment lines intact | `tests/` (mocked Azure CLI) | Pass |
| Second-reviewer read of every query for operator syntax, columns dropped by project/summarize, join keys and types (what kqlcheck cannot see) | Manual review | No compile-blocking problems; one misleading label in 1C fixed |
| Indicator CSV is well formed and sourced; 1E uses exactly the high-confidence IPs in the CSV | `tests/` | Pass |

Run them yourself: `python tools/kqlcheck.py && python tools/build_arm_template.py --check && python -m unittest discover -s tests -v`.

## Check that runs in CI but not in the build environment

`npm ci && npm test` runs `tools/validate-kql.js` and `tools/test-validator.js`, which use Microsoft's own
Kusto.Language parser (`@kusto/language-service-next`, ported from repo C). The package could not be installed
where this edition was built, so this check has **not** been run on the consolidated queries yet. It runs in the
`kusto-parser` CI job; treat its first result as part of release gate 1.

## What kqlcheck is and is not

kqlcheck is a dependency-free static checker written for this edition. It tokenises KQL and checks every identifier
against the columns of the tables the query references plus the names the query defines, and it runs targeted
checks for mistakes found in the source repositories (non-aggregate summarize items, `prev()` without sort,
string-vs-number comparisons, typed `column_ifexists` in `coalesce`, term operators on punctuation, trailing
comments). It is not a full KQL parser: it does not track which columns survive each `project`, and it trusts that
operators are used with the right arguments. That is why the Kusto.Language job exists.

## Not checked - only your tenant can answer these

| Not checked | Why it matters | What to do |
|---|---|---|
| Execution and results | A valid query can return nothing useful | `tools/run_sentinel_smoke.py`, then run each hunt over 24 hours |
| Thresholds | 200 failures or 20 denials may be wrong for your size | Compare with a normal week |
| Cost and performance | 2A sorts every failed sign-in; indicator sweeps scan from 1 Aug 2026 | Shorten `lookback` and step back in slices |
| Dynamic field paths | `InitiatedBy.app.servicePrincipalId`, `AdditionalFields.ThreatName` have no published schema | Inspect one real row |
| Literal values | Operation names, `ActionType` values, alert titles | See [fact-check](fact-check.md) |
| Workspace-specific columns | `AzureDiagnostics` adds columns per resource type | Queries use `column_ifexists`; snippets say how to confirm names |
| Defender-only tables | `schemas/extra-tables.json` is partial and hand-kept | The Kusto.Language job and a portal run confirm them |
| ARM deployment | Template generated, not deployed | `az deployment group what-if` |
| Sovereign clouds | Table availability in GCC High and Azure Government | Run step 0 there |
