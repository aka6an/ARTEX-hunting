# Fact-check log

Checked 5-6 December 2026 against the sources in [sources.md](sources.md). Each row names the repository that made
the claim (A = artex-detection-and-hunting, B = ARTEX-Detection-and-Hunting-GitHub, C = artex-kql-hunting).

**Verdicts:** Confirmed | Corrected (claim was wrong; this edition uses the corrected version) | Overstated (true
core, inflated wording) | Unverified (no public source found; not used as fact here).

## About ARTEX

| Claim | Repo | Verdict | What the sources say |
|---|---|---|---|
| Released July 2026 by GitHub user Autumn-27; Go backend, Next.js console, PostgreSQL | A B C | Confirmed | Microsoft 25 Nov; ThreatDefence gives 26 July and AGPL-3.0 |
| Original repository removed in October 2026 (8 Oct) | B C | Confirmed | FBI FLASH: "made the repository unavailable on October 8, 2026" |
| "Commercialized as ARTEX Pro by ThreatBook" | A | Overstated | Microsoft: ThreatBook "claimed ownership of ARTEX and began offering commercial access to 'ARTEX Pro'" in November |
| Forks AntiFox, ScopeWeaver, LUCK, Guanlan SEC | A | Confirmed | ThreatDefence citing ReversingLabs |
| ARTEX brings no new techniques and does not obfuscate by default | A B C | Confirmed | Microsoft 25 Nov |
| Operators vary IPs and user agents; behaviour is the durable signal | B C | Confirmed | Microsoft: "can and do vary ... the most reliable and durable signal of ARTEX activity is behavioral" |
| Malicious use since August 2026 | C | Confirmed | FBI FLASH: "Since at least August 2026" |
| Playwright workers authenticate against Entra ID / SPN sign-ins (architecture diagram) | A | Corrected | ThreatDefence's code review: no Entra ID, Graph, Okta or Azure module; spraying and OAuth abuse are operator choices using generic tools |

## Campaigns and numbers

| Claim | Repo | Verdict | What the sources say |
|---|---|---|---|
| 151,000+ failed sign-ins, peak 2,900/min, in a Storm-0940 campaign | A B C | Confirmed | Microsoft 21 Oct: from 144.172.64.99, 10-14 Oct, 327 accounts at eight organisations |
| The 151,000 failures were **service principal** sign-ins with 7000215/7000222 | A | Corrected | They were user sign-ins against Microsoft 365 and Exchange Online; ~98% were lockout responses; "no successful authentication ... was observed" |
| The spray spanned "2,250+ downstream tenants" / ConnectWise "impact across 2,250+ tenants" | A | Corrected | 2,250+ is the number of tenants Storm-0940 **attempted** to sign in to with stolen ConnectWise app credentials - a separate, later activity. Attempts are not compromises (B states this correctly) |
| Privileged access less than three hours after initial targeting | A B C | Confirmed | Microsoft 21 Oct and 25 Nov: "multiple instances"; FBI repeats |
| "< 3 hours to OAuth credential injection and self-assigned Global Administrator roles across multiple Storm-0940 breaches" | A | Overstated | Under three hours to privileged access in multiple intrusions; the self-assigned Global Administrator role is reported for one application |
| Five minutes from GitHub secret search to Key Vault data | A | Confirmed | Microsoft 25 Nov ("an AI agent") |
| "121 of 122 native detections are generic" | A | Unverified | Microsoft's list has exactly one ARTEX-named detection (Behavior:Win64/ArtexAI); the 122 total is the author's own count and does not appear in any source |
| Badge "11 tactics, 30 techniques" | A | Overstated | Repo A's eight queries map about 12 techniques |
| "Verified operational benchmarks", T+0m / T+5m / T+15m stage timings in banners | A | Unverified | No source gives stage offsets; the banners are illustrations presented as measurements |
| Storm-0940 overlaps UNC7228 | A | Confirmed with caveat | ThreatDefence: Google tracks the actor as UNC7228. Microsoft says Storm-0940 has "no known industry aliases" |
| Storm-3358 used DeepSeek reseller pools against broker portals, AWS Cognito and CloudWatch (`FilterLogEvents limit=1000`) | A | Corrected | Microsoft: Storm-3358 is Cambodia-based, uses file upload and SSRF flaws and WISP/vshell/AdaptixC2. Cognito and CloudWatch abuse is Datadog's observation of unattributed operators; the DeepSeek reseller was the South Korea campaign (CrowdStrike) |
| VAPOR PANDA: 200+ organisations, 14+ countries, Chinese operator prompts | A | Confirmed | CrowdStrike 29 Oct |
| Salt Typhoon and Crystal Typhoon adopted ARTEX "within weeks" for telecom and government reconnaissance; Onyx and Pearl Sleet for web probing and cloud secret harvesting | A | Unverified | Microsoft names the four actors only "integrating ARTEX into their tooling", with no campaign detail |
| Three ConnectWise application IDs | B | Confirmed, with a gap | Microsoft's queries list three; its text says "Inventory all four application IDs". The fourth is not published in the post |
| Six historical IPs; the 187.15.x.x VPN exits matter only 15-16 Oct with the affected apps | B | Confirmed | Microsoft 21 Oct |
| Storm-3358 IOC 178.15.54.129 | (Microsoft's sample query) | Corrected | Microsoft's IOC table and the FBI give 178.16.54.129; the sample Sentinel query has a typo. This edition uses 178.16.54.129 |

## Indicators and detection logic

| Claim | Repo | Verdict | What the sources say |
|---|---|---|---|
| User agents artex-enrich/* and norma/* | A B C | Confirmed | Microsoft 25 Nov |
| norma/0.4 reads pages without loading static assets | A | Confirmed | ThreatDefence code review: WebFetch "refuses .js, .css, image, font and media URLs" |
| Enrichment probe sends Go-http-client/1.1 | A | Confirmed with caveat | True for the public code; artex-enrich/1.0 was seen from a renamed build. Go-http-client/1.1 alone is too common to hunt on |
| Canary /zzz-nonexistent-*, unsigned JWT eyJhbGciOiJub25lIn0, notvalidb64 | A C | Confirmed | ThreatDefence citing Wiz |
| Bracketed-paste ESC[200~ leaks into command lines | A | Confirmed, single source | ThreatDefence lists "bracketed-paste bytes in shell input" among source-code signals; not in Microsoft's reporting |
| Agent-chosen strings (artex-pentest/1.0, artx5v, ArtexProbe, art18-) | A C | Confirmed with caveat | Observed in intrusions but chosen by agents at run time, not in the code - the next run may differ |
| Spray median gap of ~1 s; bursts of 20-60 min; new UA per burst | A C | Confirmed | ThreatDefence citing Wiz |
| Web burst: 100 paths and 50 client errors per minute | A B C | Confirmed | Microsoft's hunt |
| Shell burst: 10 distinct commands in 5 minutes; 3 secret-file types in 10 minutes | A C | Confirmed | Microsoft's hunts |
| Service principals: 3+ per IP per hour with failures and a success | B C | Confirmed | Microsoft's hunt (also flags artex/norma user agents) |
| Key Vault: 20 SecretGet across 3 vaults in 15 minutes is "ThreatDefence's generic starting point" | C | Corrected | Microsoft's own ConnectWise hunt uses exactly these thresholds on CloudKeyVaultEvents |
| Key Vault: ">= 10 gets or >= 5 secrets in 5 minutes" | A | Judgment | No source; kept only as the list-then-get flag in 5A |
| webhook.site callbacks map to T1567.004 | C | Corrected | Microsoft maps them to T1102.002 (Web Service: Bidirectional Communication) |
| VaultGet returns no secret value | A | Confirmed | Management-plane read |
| Global Administrator template ID 62e90394-69f5-4237-9190-012177145e10 | A C | Confirmed | Entra built-in roles reference |
| Password-spray hunt counting only 50126 | B | Corrected | ~98% of the Storm-0940 spray was lockout responses (50053). 2A counts 50126, 50053, 50034 and 50057 |
| Reset hybrid user passwords twice to invalidate cached tickets | A | Corrected | The double reset is the krbtgt procedure after domain compromise, not a user-account step |
| Disable the service principal before deleting credentials | A | Confirmed | Consistent with Microsoft: "Do not delete enterprise applications as the first response" |
| Enable automatic attack disruption | A B | Confirmed | Microsoft recommends it; B correctly adds that eligibility and impact must be checked |

## Not verified and therefore not used as fact

- The ArtexAI detection's exact `ActionType` and `AdditionalFields` layout (used in 7B) is documented only in the
  portal schema reference.
- Defender alert titles in 7A are partial-title matches from Microsoft's lists; Microsoft can rename alerts.
- Column lists in `schemas/extra-tables.json` for Defender-only tables are partial and hand-maintained.
