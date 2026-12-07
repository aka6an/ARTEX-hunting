# Changelog

## 2.0.0 - 2026-12-06 - consolidated edition

Merged from three ARTEX hunting repositories after a fact-check and validation review ([docs/review.md](docs/review.md)).

### Added

- 39 hunts (24 Sentinel, 15 Defender XDR) and 6 detections under one `manifest.json`, each with an `Origin` header.
- Campaign hunts: Storm-0940 ConnectWise sweep (1C), ConnectWise app inventory (1D), published-infrastructure
  endpoint sweep including Storm-3358 (1E).
- Identity correlation: new service principal source address (4D), token-to-Graph changes (4E), multi-stage
  actor-and-IP (4F), consent and app-role grants (4G).
- Data access: CloudKeyVaultEvents (5A-xdr), sensitive ARM operations (5C), blob (5D) and M365 (5E) bulk downloads.
- Server: bracketed-paste leak (6F), shell-to-network correlation (6G). Web: WAF rule bursts (3D), Front Door snippet.
- `intel/iocs.csv` with confidence, validity window and intended use.
- `tools/kqlcheck.py`: dependency-free static checker; `tools/build_arm_template.py`; `tools/run_sentinel_smoke.py`.
- Nine diagrams in `images/` drawn by `tools/render_diagrams.py`, with sourced numbers.

### Fixed (relative to the source repositories)

- Password-spray hunts count lockouts (50053) - ~98% of the Storm-0940 spray.
- Front Door status column (`httpStatusCode_s`, not `httpStatus_d`).
- Key Vault hunts count only successful `SecretGet`; threshold attributed to Microsoft.
- `coalesce()` over a typed AzureDiagnostics column; non-aggregate `summarize` item; term operators on punctuation.
- ActorIP in 4B/D4 reads the app IP as well as the user IP.
- webhook callback technique mapped to T1102.002, as Microsoft does.
- Factual corrections listed in [docs/fact-check.md](docs/fact-check.md).

### Changed

- Behavioural hunts default to a 14-day relative lookback; indicator sweeps keep the 1 August 2026 start.
- 4A and 4A-xdr follow Microsoft's hunt, including the artex/norma user-agent clause.
- 7A and 7C use the full alert-title lists from Microsoft's ARTEX and ConnectWise posts.
