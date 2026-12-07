# Runbook

![Hunt workflow](../images/03-hunt-workflow.png)

**Before you start**

- Get written authorisation for every tenant you will query, especially customer tenants. Use read-only roles
  (Sentinel Reader or workspace query rights; Defender advanced hunting) for hunting.
- Record for every run: hunt ID, git commit, UTC window, environment alias, rows, warnings, disposition, case ID.
  Keep raw results in the case system, never in Git.
- Time windows. Behavioural hunts default to 14 days (`let lookback = ago(14d)`); indicator sweeps start
  1 August 2026, when the FBI dates malicious use; the ConnectWise sweep starts 10 October 2026. Defender XDR keeps
  30 days: for older endpoint data use the Sentinel copies installed by the [ARM template](deployment.md).
- Run each hunt over 24 hours first, then widen. A timeout or a partial-results warning is a failed run, not an
  empty one.

## Step 0 - Log coverage

| Hunt | File | Use |
|---|---|---|
| 0A | [0A-log-coverage.kql](../queries/sentinel/0A-log-coverage.kql) | Which tables each hunt needs are present, stale or missing in Sentinel |
| 0B | [0B-xdr-telemetry.kql](../queries/defender-xdr/0B-xdr-telemetry.kql) | Which Defender XDR tables returned data in the last day |

A MISSING row is a blind spot: write it down, enable the connector or diagnostic setting, and say in the case
notes that hunts relying on it could not run. New logging is not retroactive. Microsoft: "Service principal
sign-ins are recorded separately from interactive user sign-ins, so include them."

## Step 1 - Indicators and campaign sweep

| Hunt | File | Use |
|---|---|---|
| 1A | [1A-default-user-agents.kql](../queries/sentinel/1A-default-user-agents.kql) | ARTEX user agents in sign-in, Graph and web logs. High = strings ARTEX picks for itself |
| 1B | [1B-suspect-ip-pivot.kql](../queries/sentinel/1B-suspect-ip-pivot.kql) | Pivot: everything a suspect IP touched. Replace the placeholder addresses |
| 1C | [1C-storm0940-connectwise-sweep.kql](../queries/sentinel/1C-storm0940-connectwise-sweep.kql) | Storm-0940 ConnectWise apps and IPs in sign-ins and Graph from 10 Oct 2026 |
| 1D | [1D-connectwise-app-inventory.kql](../queries/defender-xdr/1D-connectwise-app-inventory.kql) | Are the ConnectWise apps present, and with which permissions |
| 1E | [1E-published-ip-endpoint-sweep.kql](../queries/defender-xdr/1E-published-ip-endpoint-sweep.kql) | Device connections to published Storm-0940 and Storm-3358 infrastructure |

Triage: an app ID match is exposure; a sign-in is authentication; neither proves data access. The 187.15.x.x VPN
addresses count only on 15-16 October and only with the ConnectWise apps. Microsoft: keep affected app connections
disabled, preserve evidence first, and "Do not delete enterprise applications as the first response."

## Step 2 - Password spray

| Hunt | File | Use |
|---|---|---|
| 2A | [2A-password-spray-rhythm.kql](../queries/sentinel/2A-password-spray-rhythm.kql) | 200+ failures against 20+ users from one IP in a day at a median gap of 2 s or less |
| 2B | [2B-sprayer-ip-successes.kql](../queries/sentinel/2B-sprayer-ip-successes.kql) | Successes, and passwords proven valid but stopped by MFA or CA, from a sprayer IP |
| 2C | [2C-distributed-spray-spikes.kql](../queries/sentinel/2C-distributed-spray-spikes.kql) | Tenant-wide failure spikes when the spray is spread over many addresses |

![Spray rhythm](../images/05-spray-rhythm.png)

Count lockouts. In the Storm-0940 spray, lockout responses (50053) were nearly 98% of all activity; a hunt that
counts only 50126 would have seen about 2%.

## Step 3 - Web reconnaissance

| Hunt | File | Use |
|---|---|---|
| 3A | [3A-web-request-markers.kql](../queries/sentinel/3A-web-request-markers.kql) | Canary 404 path, unsigned JWT, malformed OAuth callback, harvest paths, norma page reader that never loads assets |
| 3B | [3B-path-mapping-bursts.kql](../queries/sentinel/3B-path-mapping-bursts.kql) | 100+ distinct paths and 50+ client errors from one client in a minute (Microsoft's threshold) |
| 3C | [3C-suspect-client-timeline.kql](../queries/sentinel/3C-suspect-client-timeline.kql) | Pivot: hourly timeline of a suspect client; find the hour errors stop and 2xx writes begin |
| 3D | [3D-waf-rule-bursts.kql](../queries/sentinel/3D-waf-rule-bursts.kql) | One client triggering many WAF rules in five minutes |

Gateways that log to `AzureDiagnostics`: swap in
[appgw-azurediagnostics-leg.kql](../queries/sentinel/snippets/appgw-azurediagnostics-leg.kql) or
[frontdoor-azurediagnostics-leg.kql](../queries/sentinel/snippets/frontdoor-azurediagnostics-leg.kql).
Scanners and authorised testers match 3B and 3D: keep an allow list.

## Step 4 - Workload identity

| Hunt | File | Use |
|---|---|---|
| 4A | [4A-service-principal-sweep.kql](../queries/sentinel/4A-service-principal-sweep.kql) | One IP, 3+ service principals in an hour with failures; HIGH when one succeeded or ARTEX user agents appear |
| 4A-xdr | [4A-xdr-service-principal-sweep.kql](../queries/defender-xdr/4A-xdr-service-principal-sweep.kql) | The same on `EntraIdSpnSignInEvents` (Entra ID P2) |
| 4B | [4B-credential-plus-role-change.kql](../queries/sentinel/4B-credential-plus-role-change.kql) | Same actor adds an app credential and grants a role within 60 minutes; flags self-assignment and Global Administrator |
| 4C | [4C-graph-denial-bursts.kql](../queries/sentinel/4C-graph-denial-bursts.kql) | Graph enumeration with 20+ denials across 5+ resource types in an hour |
| 4D | [4D-new-service-principal-ip.kql](../queries/sentinel/4D-new-service-principal-ip.kql) | Service principal succeeding from an address unseen in 30 days |
| 4E | [4E-token-to-graph-changes.kql](../queries/sentinel/4E-token-to-graph-changes.kql) | Graph write calls (addPassword, role and grant changes) tied to the sign-in that issued the token |
| 4F | [4F-multi-stage-actor-ip.kql](../queries/sentinel/4F-multi-stage-actor-ip.kql) | Sign-in, Graph and directory change by the same principal and IP in 30 minutes |
| 4G | [4G-consent-and-app-role-grants.kql](../queries/sentinel/4G-consent-and-app-role-grants.kql) | Every consent and app-role grant, including GUID-only records |

A service principal whose secret worked after failures (4A HIGH) is compromised until proven otherwise. Note the
`ServicePrincipalCredentialKeyId` that succeeded: it tells you which secret to revoke.

## Step 5 - Cloud control plane and data

| Hunt | File | Use |
|---|---|---|
| 5A | [5A-key-vault-bulk-reads-azurediagnostics.kql](../queries/sentinel/5A-key-vault-bulk-reads-azurediagnostics.kql) | 20+ successful SecretGet across 3+ vaults in 15 minutes (AzureDiagnostics mode) |
| 5A-alt | [5A-alt-key-vault-bulk-reads-azkvauditlogs.kql](../queries/sentinel/5A-alt-key-vault-bulk-reads-azkvauditlogs.kql) | The same for resource-specific `AZKVAuditLogs` |
| 5A-xdr | [5A-xdr-key-vault-bulk-reads.kql](../queries/defender-xdr/5A-xdr-key-vault-bulk-reads.kql) | Microsoft's own version on `CloudKeyVaultEvents` |
| 5B | [5B-arm-capability-probing.kql](../queries/sentinel/5B-arm-capability-probing.kql) | ARM `deployments/validate` sweeps and failure bursts |
| 5C | [5C-sensitive-arm-operations.kql](../queries/sentinel/5C-sensitive-arm-operations.kql) | Role writes, key and credential listing, run command, publishing profiles |
| 5D | [5D-blob-bulk-downloads.kql](../queries/sentinel/5D-blob-bulk-downloads.kql) | Bulk blob reads by one caller |
| 5E | [5E-m365-bulk-downloads.kql](../queries/sentinel/5E-m365-bulk-downloads.kql) | Bulk SharePoint and OneDrive downloads |

Prioritise rows whose caller already appears in step 2 or 4. Bulk reads are not proof of exfiltration.

## Step 6 - Server post-exploitation (Defender XDR)

| Hunt | File | Use |
|---|---|---|
| 6A | [6A-web-process-shell-bursts.kql](../queries/defender-xdr/6A-web-process-shell-bursts.kql) | Web or app server starting 10+ distinct shell or download commands in 5 minutes |
| 6B | [6B-script-files-in-web-folders.kql](../queries/defender-xdr/6B-script-files-in-web-folders.kql) | Script files written by web or database processes; short numbered names |
| 6C | [6C-secret-file-reads.kql](../queries/defender-xdr/6C-secret-file-reads.kql) | 3+ kinds of secret file referenced on one device in 10 minutes |
| 6D | [6D-callback-services.kql](../queries/defender-xdr/6D-callback-services.kql) | Servers calling webhook.site or api.db-ip.com |
| 6E | [6E-artex-named-artifacts.kql](../queries/defender-xdr/6E-artex-named-artifacts.kql) | artex-probe files, artx5v folder, ArtexProbe accounts, BLOODALCHEMY file names |
| 6F | [6F-bracketed-paste-leak.kql](../queries/defender-xdr/6F-bracketed-paste-leak.kql) | Bracketed-paste bytes in command lines (single-source signal) |
| 6G | [6G-shell-to-network-correlation.kql](../queries/defender-xdr/6G-shell-to-network-correlation.kql) | Web-spawned shell that then connects to a public address |

Command lines can contain secrets: restrict who sees 6C results. Exclude build servers that run shells under Java
or Node.js, as Microsoft advises.

## Step 7 - Alert correlation

| Hunt | File | Use |
|---|---|---|
| 7A | [7A-mapped-alert-sweep.kql](../queries/defender-xdr/7A-mapped-alert-sweep.kql) | Alerts Microsoft maps to ARTEX activity, with devices, accounts, IPs and apps |
| 7B | [7B-artex-antivirus-detection.kql](../queries/defender-xdr/7B-artex-antivirus-detection.kql) | `Behavior:Win64/ArtexAI` |
| 7C | [7C-alert-clusters.kql](../queries/defender-xdr/7C-alert-clusters.kql) | One entity with 2+ different mapped alerts inside three hours |

## Step 8 - Triage, respond, promote

Go to [triage and response](triage-and-response.md). When a hunt is tuned, promote it with
[deployment](deployment.md). Detections shipped here:

| Detection | File | Derived from |
|---|---|---|
| D1 | [D1-spray-then-success.kql](../detections/sentinel/D1-spray-then-success.kql) | 2A + 2B |
| D2 | [D2-artex-web-markers.kql](../detections/sentinel/D2-artex-web-markers.kql) | 3A high-confidence markers |
| D3 | [D3-service-principal-secret-worked.kql](../detections/sentinel/D3-service-principal-secret-worked.kql) | 4A HIGH |
| D4 | [D4-app-credential-and-privileged-role.kql](../detections/sentinel/D4-app-credential-and-privileged-role.kql) | 4B CRITICAL and HIGH |
| D5 | [D5-web-process-shell-burst.kql](../detections/defender-xdr/D5-web-process-shell-burst.kql) | 6A |
| D6 | [D6-script-written-to-web-folder.kql](../detections/defender-xdr/D6-script-written-to-web-folder.kql) | 6B |
