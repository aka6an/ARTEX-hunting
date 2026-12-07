# Review of the three source repositories

Reviewed 5-6 December 2026. Every query was run through `tools/kqlcheck.py`; every script was executed where the
environment allowed, otherwise reviewed line by line. Facts were checked against the sources in
[sources.md](sources.md); the claim-by-claim results are in [fact-check.md](fact-check.md).

| Label | Repository | Contents |
|---|---|---|
| A | `artex-detection-and-hunting` | 8 KQL hunts, 2 Sentinel YAML rules, Python validator, PowerShell deployer, Bash runner, 6 PNG/SVG images |
| B | `ARTEX-Detection-and-Hunting-GitHub` | 35 KQL hunts, IOC CSV, Python checker, read-only Azure CLI runner with unit tests, 4 Graphviz diagrams |
| C | `artex-kql-hunting` | 24 hunts, 6 detections, ARM template generator, Kusto.Language validator, 12 step guides, 7 SVG diagrams |

## Scorecard

![Scorecard](../images/09-repository-scorecard.png)

| Criterion (weight) | What earns points | A | B | C |
|---|---|---:|---:|---:|
| Factual accuracy (25) | Claims match primary sources; uncertainty labelled | 11 | 21 | 22 |
| Query correctness (25) | Compiles, right columns and types, sound logic, low false-positive design | 13 | 19 | 22 |
| Hunt coverage (15) | Stages, platforms and campaign specifics covered | 9 | 13 | 11 |
| Operational guidance (15) | Runbook, triage, containment, safety, governance | 9 | 14 | 13 |
| Scripts and tooling (10) | Scripts work, are safe, and are tested | 3 | 7 | 9 |
| Docs and visuals (10) | Clear, navigable, diagrams that teach and are accurate | 7 | 6 | 9 |
| **Total (100)** | | **52** | **80** | **86** |

**Verdict.** C is the strongest base: parser-validated queries, honest Reported/Judgment labels, a generated
deployment template and the clearest runbook. B is the most careful about what evidence means and has the widest
coverage (campaign IOCs, token correlation, data access, governance). A has a few valuable signals no one else
has, but its facts and scripts need correction before use.

## Repository A - artex-detection-and-hunting (52/100)

**Strengths:** the only repo to hunt the `norma/0.4` zero-static-asset page reader, the bracketed-paste leak and
Front Door logs; Key Vault list-then-get logic that correctly excludes `VaultGet`; a practical containment
checklist (disable the service principal before deleting credentials); attractive diagrams.

**Defects found**

| Severity | Where | Finding | Evidence |
|---|---|---|---|
| High | `kql/defender-xdr/07` | Does not compile: `summarize ... HasBracketedPasteLeak = false` is not an aggregation | kqlcheck `E-AGG` |
| High | `scripts/run_live_hunt.sh` | Strips full-line comments then joins lines, so the trailing `// Replace with ...` comments in hunts 02 and 04 comment out the rest of each query | Reproduced: the CLI receives `...dynamic([...]); // Replace with ... union isfuzzy=true ...` on one line |
| High | README, docs 01/04 | 151,000 failures attributed to service principal 7000215/7000222 sign-ins across 2,250+ tenants; Storm-3358 credited with Cognito/CloudWatch/DeepSeek activity | Microsoft 21 Oct and 6 Nov 2026 (see fact-check) |
| Medium | `kql/sentinel/06` | `coalesce()` mixes `identity_claim_appid_g` (guid) with string columns - a type error wherever that column exists | kqlcheck `W-COALESCE` |
| Medium | `kql/sentinel/01`, `02` | Front Door rows read `httpStatus_d`, an Application Gateway column; Front Door uses `httpStatusCode_s`, so 4xx counts are always 0 for Front Door | Column naming; corrected in `snippets/frontdoor-azurediagnostics-leg.kql` |
| Medium | `scripts/deploy_sentinel_rules.ps1` | Hard-codes 1-hour frequency and period for every rule (the SPN rule's YAML says 15 minutes) and drops tactics, techniques and entity mappings | Lines 41-42; PowerShell not available here, reviewed statically |
| Medium | `analytics-rules/sentinel-artex-spn-spray.yaml` | Any IP with one secret error and one success in an hour alerts - routine for apps mid-rotation | Logic review |
| Medium | `kql/sentinel/03` | "PostSprayCompromise" joins any successful user from the same IP, not a sprayed user | Logic review |
| Low | `kql/defender-xdr/07`, `08` | `has`/`has_any` with `[200~`, `.env`, `/etc/shadow` match whole terms, not substrings; 08 omits `id_ecdsa` and `.my.cnf` from Microsoft's list | kqlcheck `W-TERM`; Microsoft 25 Nov |
| Low | `scripts/validate_repo.py` | Passes all files but only checks brackets, headers and the presence of any known table name; README calls the queries "schema-safe" and "production-grade" | Ran: `SUCCESS` despite the compile error above |

## Repository B - ARTEX-Detection-and-Hunting-GitHub (80/100)

**Strengths:** the most careful evidence language (attempts vs compromise; suspected/corroborated/confirmed);
campaign-specific hunts for the ConnectWise apps and IPs with the VPN validity window; Graph token correlation
(`SignInActivityId` to `UniqueTokenIdentifier`); data-access hunts (blob, M365); IOC CSV with validity dates;
release gates; federated operating model; a read-only runner with mocked unit tests (8/8 pass).

**Defects found**

| Severity | Where | Finding | Evidence |
|---|---|---|---|
| Medium | `queries/sentinel/15` | Counts only 50126; lockouts (50053) were ~98% of the Storm-0940 spray, so the hunt sees ~2% of it | Microsoft 21 Oct |
| Medium | whole repo | No parser validation; the checker tests brackets and table-name presence only (as it honestly says) | `scripts/check_repository.py` |
| Low | `queries/sentinel/26` | `CallerIpAddress` includes the client port, so one client splits into many groups | StorageBlobLogs schema |
| Low | `docs/query-catalog.md` | Generated descriptions are thin ("Check observed telemetry"); thresholds are unlabelled hypotheses | Read-through |
| Low | `docs/assets` | Simple diagrams; no attack-flow or evidence-durability visuals | Visual review |

kqlcheck reported no errors on B's 35 queries.

## Repository C - artex-kql-hunting (86/100)

**Strengths:** every query parsed and type-checked with Microsoft's Kusto.Language against generated schemas
(claimed; the npm package was not installable in this review environment, so the claim was re-checked with
kqlcheck - 0 errors, 0 warnings across 31 files); validator self-tests; Reported/Judgment labels in every header;
ARM template with rules disabled by default (verified: all 27 template queries match their source files apart
from the converted header); step-by-step guides; a fact-check log that records its own corrections.

**Defects found**

| Severity | Where | Finding | Evidence |
|---|---|---|---|
| Medium | coverage | No Storm-0940 IOC or ConnectWise app sweep (only a pivot with placeholder IPs); no token correlation; no blob, M365 or WAF hunts | Compared with B and Microsoft's hunts |
| Medium | most hunts | Fixed `datetime(2026-08-01)` lookback on high-volume tables (sign-ins, Graph, web) makes every run a four-month scan | Query headers |
| Low | `5A`, fact-check | Key Vault threshold labelled ThreatDefence's "generic starting point"; Microsoft publishes the same threshold | Microsoft 21 Oct |
| Low | `6D` | webhook callbacks mapped to T1567.004; Microsoft maps to T1102.002 | Microsoft 25 Nov |
| Low | `4B`, `D4` | `ActorIP` reads only the user IP, so service-principal actors have no IP entity | Logic review |
| Low | tooling | Validation needs `npm ci`; nothing runs without Node.js and network access | package.json |

## Script validation summary

| Script | Repo | Result |
|---|---|---|
| `scripts/validate_repo.py` | A | Runs; passes, but misses A's own compile error |
| `scripts/run_live_hunt.sh` | A | `bash -n` passes; **functionally broken** for hunts 02 and 04 (comment joins) |
| `scripts/deploy_sentinel_rules.ps1` | A | Not executable here; ignores YAML schedule, tactics and entities |
| `analytics-rules/*.yaml` | A | Parse as YAML; embedded queries pass kqlcheck; SPN rule too noisy to enable as-is |
| `scripts/check_repository.py` | B | Runs; PASS (35 files) |
| `scripts/validate_sentinel.py` + `tests/test_offline.py` | B | 8/8 tests pass; safe design (no shell, no rows printed, refuses XDR) |
| `tools/check-docs.js` | C | Runs; 17 files, 76 links, 0 problems |
| `tools/validate-kql.js`, `test-validator.js`, `build-arm-template.js` | C | Need the `@kusto/language-service-next` package, which could not be installed here; template content verified independently |

## What the consolidated edition takes from each

| From | Taken | Changed |
|---|---|---|
| C | Repository structure, step runbook, header format, all 24 hunts, 6 detections, schemas, ARM generator design, Kusto.Language validator | Relative lookbacks; Microsoft-aligned SPN sweep; Key Vault success filter and attribution; T1102.002; ActorIP from app IP |
| B | 12 hunts: 0B, 1C, 1E, 3D, 4D, 4E, 4F, 4G, 5C, 5D, 5E, 6G; IOC CSV format, evidence states, release gates, runner and tests, governance model | Lockout codes; port stripped from blob caller IP; Storm-3358 indicators added |
| A | norma page-reader signal (3A), bracketed paste (6F), Front Door support (snippet), list-then-get and VaultGet note (5A), "disable before delete" | Rewritten to compile and use correct columns; facts corrected |
| Microsoft | ConnectWise app inventory (1D), CloudKeyVaultEvents hunt (5A-xdr), alert-title lists (7A, 7C), user-agent clause in 4A | Layout only |
| New | `kqlcheck.py` (dependency-free static checker with defect self-tests), unified manifest, Python ARM builder with converted-query re-check, matplotlib diagrams with sourced numbers | - |
