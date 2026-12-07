# ARTEX hunting pack for Microsoft Sentinel and Defender XDR - consolidated edition

KQL hunts, detections and a step-by-step runbook for finding ARTEX-driven intrusions. This repository merges the
best parts of three earlier ARTEX hunting repositories after a fact-check and validation pass. The review and the
scores are in [docs/review.md](docs/review.md).

![How ARTEX works](images/01-artex-architecture.png)

| | |
|---|---|
| **Hunts** | 39: 24 for Sentinel, 15 for Defender XDR, plus 2 snippets for AzureDiagnostics-mode gateways |
| **Detections** | 6: 4 Sentinel scheduled rules (deployed disabled), 2 Defender XDR custom detections |
| **Intelligence** | [intel/iocs.csv](intel/iocs.csv): 33 sourced indicators with confidence, validity window and intended use |
| **Validated** | Every query passes static table, column, type and common-mistake checks against Microsoft's published schemas. Not run against a live tenant. See [validation](docs/validation.md) |
| **Fact-checked** | 5 December 2026 against Microsoft, FBI, CrowdStrike and ThreatDefence. See [fact-check log](docs/fact-check.md) |

## What you need to know about ARTEX

- **It is a tool, not malware on your hosts.** ARTEX is an open-source, multi-agent AI penetration-testing
  framework. It runs on the operator's server and attacks over the network. You hunt its effects.
- **It brings no new techniques.** Microsoft: ARTEX "does not introduce new attack techniques; it uses common,
  pre-existing penetration testing tools and techniques." What changes is tempo.
- **Behaviour is the durable signal.** Operators "can and do vary" source IPs and user agents. Bursts, retries
  and fast stage-to-stage movement are what survive.
- **Speed compresses your response window.** One AI agent went from searching GitHub for client secrets to taking
  data from Azure Key Vault in five minutes; several Storm-0940 intrusions reached privileged access in under
  three hours.
- **Shared tooling, not attribution.** Microsoft names Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal
  Typhoon and Salt Typhoon; CrowdStrike adds VAPOR PANDA. A match is not attribution, and your own red team may
  run ARTEX.

![Verified tempo numbers](images/04-tempo-numbers.png)

More in the [threat brief](docs/threat-brief.md).

## The runbook

Run the steps in order. Each moves from cheap, high-confidence checks to behavioural hunts that need tuning.

![Hunt workflow](images/03-hunt-workflow.png)

| Step | What you hunt | Hunts |
|---|---|---|
| 0 | Missing or stale logs - an empty result is not a clean result | `0A` `0B` |
| 1 | ARTEX user agents, the Storm-0940 ConnectWise campaign, published infrastructure | `1A`-`1E` |
| 2 | Password spray at a machine rhythm, and what it unlocked | `2A`-`2C` |
| 3 | Web application mapping, probing and WAF rule bursts | `3A`-`3D` |
| 4 | Guessed app secrets, credential-plus-role changes, Graph enumeration, token-to-change correlation | `4A`-`4G` |
| 5 | Bulk Key Vault reads, Azure control-plane probing, bulk blob and M365 downloads | `5A`-`5E` |
| 6 | Shells, web shells, secret files, callbacks and ARTEX-named artifacts on servers | `6A`-`6G` |
| 7 | Microsoft alerts mapped to ARTEX, the ArtexAI antivirus detection, alert clusters | `7A`-`7C` |
| 8 | Triage states, scoring, containment, promotion to detections | [guide](docs/triage-and-response.md) |

Full instructions: [docs/runbook.md](docs/runbook.md).

![Attack chain coverage](images/02-attack-chain-coverage.png)

## Quick start

**Run a hunt by hand.** Paste a file from `queries/sentinel/` into **Microsoft Sentinel > Logs**, or from
`queries/defender-xdr/` into **Microsoft Defender portal > Hunting > Advanced hunting**. Start with `0A` and `0B`.
Every file runs on its own; thresholds are `let` statements at the top.

**Install the Sentinel content** (hunting queries plus four analytics rules, created disabled):

```bash
az deployment group what-if --resource-group <rg> --template-file deploy/artex-sentinel-content.json --parameters workspace=<workspace-name>
az deployment group create  --resource-group <rg> --template-file deploy/artex-sentinel-content.json --parameters workspace=<workspace-name>
```

**Check that hunts execute in your workspace** (read-only; prints status and a row count, never rows):

```bash
python tools/run_sentinel_smoke.py --workspace <workspace-customer-guid> --ids 0A 2A 4B
```

**Run the offline checks** (Python 3.10+, no packages):

```bash
python tools/kqlcheck.py
python tools/build_arm_template.py --check
python -m unittest discover -s tests -v
```

**Run Microsoft's KQL parser** (optional, needs Node.js 18+): `npm ci && npm test`.

## Repository layout

```text
.
├── queries/sentinel/          24 Sentinel hunts + snippets/ for AzureDiagnostics-mode gateways
├── queries/defender-xdr/      15 Defender XDR advanced hunting queries
├── detections/                4 Sentinel rule queries, 2 Defender custom detections
├── manifest.json              title, tactics, techniques, basis and origin of every hunt and detection
├── intel/iocs.csv             sourced indicators with confidence and validity windows
├── deploy/                    generated ARM template (hunting queries + disabled rules)
├── docs/                      runbook, threat brief, triage, deployment, validation, fact-check, review
├── images/                    diagrams (PNG + SVG), drawn by tools/render_diagrams.py
├── schemas/                   table schemas used by the checkers
├── tools/                     kqlcheck.py, build_arm_template.py, run_sentinel_smoke.py, Kusto.Language validator
├── tests/                     offline unit tests (standard library only)
└── .github/workflows/         CI: Python checks and the Kusto.Language parser
```

## How to read a query header

Every query starts with the same header: `Platform`, `Tables`, `ATT&CK`, `Basis`, `Origin`, `Notes`, `Docs`.

- **Basis: Reported** - the pattern or threshold comes from Microsoft, the FBI or a named vendor report.
- **Basis: Judgment** - the author set it. Tune it before you rely on it.
- **Origin** - which source repository the logic came from and what was changed.

## Limits

- **Not run against a tenant.** Static checks prove tables, columns and types; only your data proves results,
  thresholds and noise. Run each hunt over 24 hours before widening the window.
- **Behaviour, not attribution.** Most hunts catch fast automated intrusion of any kind. Only `1A`, `3A`, `6E`
  and `7B` look for ARTEX-specific strings, and operators change those.
- **Dual use.** Check the authorised testing schedule before escalating a hit.
- **Coverage gaps.** No AWS, Okta, network-sensor or raw domain-controller hunts; the Active Directory stage
  surfaces only through Defender for Identity alerts in `7A`.
- **Sovereign clouds.** Table availability in GCC High and Azure Government has not been checked table by table.
- **Licence.** None chosen. Add one before publishing.

## Sources

Primary sources and what each was used for: [docs/sources.md](docs/sources.md).
