# Sources

Read on 5-6 December 2026. "Used for" says what each source supports in this repository.

## Threat intelligence

| Source | Used for |
|---|---|
| Microsoft Threat Intelligence, [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), 25 Nov 2026 | Architecture, tools, actors, user agents artex-enrich/* and norma/*, endpoint behaviours, hunting thresholds (10 commands/5 min, 3 secret types/10 min, 3 SPNs/hour, 100 paths + 50 errors/min), detection list incl. Behavior:Win64/ArtexAI, ATT&CK mapping, 5-minute GitHub-to-Key-Vault case |
| Microsoft Security Research and Threat Intelligence, [Storm-0940 / ConnectWise](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/), 21 Oct 2026 | Spray statistics (151,000+, 2,900/min, ~98% lockouts, no success), 2,250+ tenants attempted, IPs, app IDs, VPN window, Key Vault hunt thresholds, containment advice |
| Microsoft Threat Intelligence, [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/), 6 Nov 2026 | Storm-3358 profile, RATs, IOCs (and the 178.15/178.16 typo in Microsoft's sample query) |
| Microsoft, [Threat actors use agentic AI tooling to find and abuse exposed secrets](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-AI-tooling-to-find-and-abuse-exposed-secrets/), 5 Nov 2026 | Listed by repo B; workload credential abuse context (not separately re-read for this edition) |
| FBI, [FLASH-20261113-001 Threat Overview of ARTEX](https://www.ic3.gov/CSA/2026/261113.pdf), 13 Nov 2026 | Malicious use since August 2026, 8 Oct take-down, 1,600+ exposed consoles, TTP table, IOC table, "vet before blocking" |
| CrowdStrike, [VAPOR PANDA uses ARTEX to scale a global campaign](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), 29 Oct 2026 | 200+ organisations, 14+ countries, 9 confirmed, BLOODALCHEMY, operator instructions in Chinese |
| CyberScoop, [China-backed threat group used agentic AI pentesting tool](https://cyberscoop.com/china-vapor-panda-agentic-ai-artex-campaign-crowdstrike/), 30 Oct 2026 | 40 vs 1,500 commands an hour (Adam Meyers) |
| ThreatDefence, [ARTEX Agentic Attack Framework: Detection and Hunting](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) | Release details, forks, spray rhythm, canary path, unsigned JWT, artifact names, indicator context, Key Vault and ARM hunts |
| ThreatDefence, [ARTEX Deep Hunting](https://threatdefence.com/article/artex-source-code-signals-deep-hunting) and [source-code-signals.md](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/source-code-signals.md) | norma/0.4 refuses assets, Go-http-client/1.1 enrichment, 3 workers, ~3 retries, no Entra/Graph module, bracketed-paste signal |
| ThreatDefence, [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) | Indicator strings cross-checked by repo C |

## Microsoft platform documentation

- [Azure Monitor table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables-index) - source of `schemas/tables.json`
- [Defender XDR advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables), [EntraIdSpnSignInEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table), [OAuthAppInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-oauthappinfo-table)
- [Custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Graph activity logs](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview) - SignInActivityId to UniqueTokenIdentifier correlation
- [Entra authentication error codes](https://learn.microsoft.com/entra/identity-platform/reference-error-codes), [audit activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities), [built-in roles](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)
- [Sentinel scheduled rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview) and [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [MITRE ATT&CK](https://attack.mitre.org/)
