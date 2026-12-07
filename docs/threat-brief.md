# Threat brief: ARTEX

Verified against primary reporting on 5 December 2026. Every statement below names its source; anything a source
repository claimed that could not be verified is in the [fact-check log](fact-check.md), not here.

## What ARTEX is

| Fact | Detail | Source |
|---|---|---|
| Type | AI-driven penetration-testing platform: a Go backend coordinates multiple LLM agents from reconnaissance through exploitation, verification and reporting | Microsoft, 25 Nov 2026 |
| Origin | Published as open source in July 2026 by GitHub user Autumn-27 (ThreatDefence: 26 July 2026, AGPL-3.0) | Microsoft; ThreatDefence |
| Status | Repository made unavailable on 8 October 2026; forks, archives, renamed builds and a commercial "ARTEX PRO" continue | FBI FLASH-20261113-001; Microsoft |
| Commercial | In November 2026 ThreatBook claimed ownership and began selling "ARTEX Pro" | Microsoft, 25 Nov 2026 |
| Other names | ScopeWeaver, LUCK, Guanlan SEC, AntiFox (renamed builds and forks) | ThreatDefence citing ReversingLabs |
| Stack | Next.js console (default port 8787), PostgreSQL, any LLM with failover between providers | Microsoft; ThreatDefence |
| Malicious use | Since at least August 2026 | FBI FLASH-20261113-001 |

## How it works

The operator sets a scope and goal. A goals model breaks it into verifiable objectives, a planner issues short
"intents", worker agents carry them out with a real shell and stock tools, and results go back into a graph that
wakes the planner again. A reporter agent writes up each finding. Microsoft: ARTEX "does not take any measures to
obfuscate its malicious activity" by default.

```mermaid
flowchart LR
  op["Operator<br/>scope and goal"] --> console["Console :8787"]
  subgraph artex["ARTEX server (attacker-controlled)"]
    console --> planner["Goals + planner<br/>intents"]
    planner --> workers["Worker agents<br/>shell + tools, retry"]
    workers <--> graph[("Graph / PostgreSQL")]
    graph --> planner
    workers --> reporter["Reporter"]
  end
  llm["LLM pool<br/>failover"] -. prompts .- planner
  workers --> tools["nmap, curl, nuclei,<br/>ffuf, sqlmap, Playwright"]
  tools --> env["Your web apps, identities,<br/>cloud and servers"]
  env -- "results steer next step" --> workers
```

ThreatDefence's review of the public source code adds three details that matter to hunters: three worker agents by
default, a technique is tried about three times before it is dropped, and the code contains **no** Entra ID, Graph,
Okta or Azure module - password spraying and OAuth abuse are operator choices carried out with the generic tools.

## Who uses it

| Actor | What is reported | Source |
|---|---|---|
| Storm-0940 (China state-aligned) | From September 2026: hundreds of organisations. Password spray from 144.172.64.99 on 10-14 Oct (151,000+ failures, peak 2,900/min, ~98% lockout responses, **no** success observed). Then, with stolen ConnectWise app credentials, **attempted** sign-ins to 2,250+ tenants; in some tenants Graph reconnaissance, app credential changes and privileged role changes, including an app that assigned itself Global Administrator | Microsoft, 21 Oct and 25 Nov 2026 |
| Storm-3358 (financially motivated, Cambodia-based) | Financial sector, mainly South-East Asia; anonymous file upload and SSRF; WISP, vshell and AdaptixC2 RATs downloaded with netcat and curl | Microsoft, 6 Nov 2026 |
| VAPOR PANDA (China-nexus) | From 17 Oct 2026: 200+ organisations in 14+ countries from one ARTEX controller; post-exploitation confirmed at 9; BLOODALCHEMY backdoor; operator typed Chinese instructions at decision points | CrowdStrike, 29 Oct 2026 |
| Unattributed (South Korea) | Two financial institutions breached; personal data of about 67,000 people taken; DeepSeek model through a reseller | CrowdStrike / Zscaler via FBI FLASH |
| Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon | Named as having integrated ARTEX into their tooling. No campaign detail published | Microsoft, 25 Nov 2026 |

## What it leaves behind

![Signal durability](../images/06-signal-durability.png)

| Where | What you see | Hunts |
|---|---|---|
| Web and WAF logs | 100+ distinct paths and 50+ client errors from one client in a minute; source maps, `/env.js`, `/assets/config.json`, Swagger; canary `/zzz-nonexistent-*`; unsigned JWTs; `norma/0.4` page reads that never fetch assets | `1A` `3A` `3B` `3D` `D2` |
| Entra sign-ins | Failures about one second apart for 20-60 minutes, new user agent per burst; service-principal errors 7000215/7000222 across several apps from one IP | `2A` `2B` `2C` `4A` `D1` `D3` |
| Entra audit and Graph | App credential added and role assigned by the same actor within an hour; app assigns itself a role; Graph enumeration bursts | `4B` `4C` `4E` `4F` `4G` `D4` |
| Azure control plane | Bulk `SecretGet` across vaults; ARM `deployments/validate` sweeps; run-command and key listing | `5A` `5B` `5C` |
| Servers | Web process starting shells in bursts; script files written by web or database processes; reads of `/etc/shadow`, `.env`, keys; curl to rotating `webhook.site` URLs | `6A`-`6G` `D5` `D6` |
| Defender alerts | `Behavior:Win64/ArtexAI` is the only ARTEX-named detection; many generic alerts map to the stages | `7A` `7B` `7C` |

## Mitigations Microsoft prioritises

- Reduce internet exposure; WAF in prevention mode with rate limiting and bot protection.
- Conditional Access for every user **and workload identity**; phishing-resistant MFA for administrators; block
  legacy authentication; Password Protection and smart lockout.
- Keep secrets out of code; managed identities; restrict app registration and consent; PIM for roles.
- Defender for Endpoint (including Linux) on every internet-facing server; restrict outbound connections.
- Defender for Identity sensors on all domain controllers; automatic attack disruption.
- Deception: Microsoft reports that honeypots, tarpits and "fake wins" pulled agent traffic away from real assets.
