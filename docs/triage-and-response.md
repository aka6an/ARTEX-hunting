# Triage and response

![Triage states](../images/07-triage-states.png)

## 1. Rule out authorised testing

ARTEX is a dual-use penetration-testing tool. A hit from an agreed source address during an agreed test window is a
finding for the test report, not an incident. Record it and allow-list the source.

## 2. Decide the evidence state

| State | Meaning | Action |
|---|---|---|
| Suspected | One behaviour or indicator (a spray in 2A, a user agent in 1A) | Keep as a lead; tune the hunt |
| Corroborated | Independent telemetry ties it to an identity or host | Open an incident |
| Confirmed | Unauthorised access, change or execution is established | Contain now |

Do not infer ARTEX attribution from behavioural similarity alone: other agentic frameworks and ordinary scanners
behave the same way (Microsoft says so explicitly).

## 3. Order the queue with the score

The points are the author's judgment (from repo C), not a measured model. They rank work; they do not replace the
state above. A confirmed privileged change or code execution escalates regardless of score, and correlated signals
should not be double-counted.

| Evidence on the entity | Hunts | Points |
|---|---|---|
| ARTEX user agent, named artifact or ArtexAI antivirus detection | `1A` High, `3A` high-confidence, `6E`, `7B` | 5 |
| Successful sign-in from an IP that sprayed the tenant | `2B` SUCCESS, `D1` | 5 |
| App secret worked after failures, or app changed its own access | `4A` HIGH, `4B` CRITICAL/HIGH, `4E`, `D3`, `D4` | 5 |
| Web process shell burst, or script written to a web folder by a database | `6A`, `6B`, `D5`, `D6` | 4 |
| Bulk Key Vault reads by an identity flagged elsewhere | `5A` | 4 |
| Secret-file harvesting or webhook callbacks from a server | `6C`, `6D` | 3 |
| Published campaign infrastructure in context (right app, right dates) | `1C`, `1E` | 3 |
| Valid password stopped by MFA or Conditional Access | `2B` | 2 |
| Spray without success, recon burst only, or one generic alert | `2A` `2C` `3B` `3D` `4C` `5B` `7A` | 1 |

**5-7 points: open an incident. 8 or more, or two evidence types on one entity within three hours: contain now.**
The three-hour window reflects Microsoft's observation that privileged access came less than three hours after
initial targeting.

## 4. Contain

Preserve first: export the matching sign-in, audit, Graph and endpoint rows before retention removes them, and keep
correlation IDs, token identifiers, target object IDs and process trees. Then act - machine-speed attacks leave
little time.

| Entity | Actions |
|---|---|
| Service principal or app | **Disable** the service principal (do not delete it first - Microsoft: "Do not delete enterprise applications as the first response"); remove credentials you did not add and note their `ServicePrincipalCredentialKeyId`; rotate the rest; remove unauthorised role assignments, app roles and grants; audit every other object the same actor changed (4B, 4G). Issued tokens can stay valid until they expire |
| User account | Revoke sessions, reset the password, review MFA methods, OAuth grants and role assignments added since the first hit |
| Server | Isolate in Defender for Endpoint where operationally safe; collect web shells and hashes; rotate every secret readable from the host; rebuild |
| Key Vault | Remove the caller's access, then rotate every secret, key and certificate it read |
| Source IP | Block only after checking it against your own telemetry (FBI: hosting addresses are reassigned); put the WAF in prevention mode with rate limiting |
| Customer tenant | Involve the customer's security owner and follow contractual notification terms; do not act in a customer environment without approval |

Repo A advised resetting compromised hybrid user passwords "twice to invalidate cached tickets". The double reset
is the documented procedure for the **krbtgt** account after domain compromise, not for ordinary users. For users,
revoke sessions and reset once; run a krbtgt double reset only through your directory team's procedure and only if
domain compromise (for example DCSync in `7A`) is confirmed.

## 5. Recover and learn

Watch for renewed attempts through new paths - Microsoft reports agents trying "renewed attempts through new paths
after containment". Feed tuned thresholds back into the hunts and promote stable ones to detections
([deployment](deployment.md)).

## Proposed planning targets

From repo B, as planning targets rather than service levels: detection to first review 0-5 minutes; triage 5-15;
containment decision 15-30; initial scope 30-60; eradication started within 1-4 hours.

## Operating model for multi-tenant and federated estates

From repo B: a central team owns the queries, versions and escalation path; each tenant or division approves local
deployment and containment; application owners supply baselines. Distribute the same code into Commercial, GCC and
GCC High boundaries, share only authorised findings and metrics, and do not centralise raw regulated telemetry
across accreditation boundaries.
