# Incident Report: Sentinel & Defender Triage – Case 1 (`NRT Security Event log cleared`)

**Date / Window:** Dec 29, 2026 (5:17 PM – 5:37 PM portal window; NRT generated 5:28:27 PM)  
**Severity:** Medium (Case ID `1` / Incident ID `1` – New, 1 alert, 2 assets, 2 activities)  
**Verdict:** True Positive – Escalate (Correlated Multi-Source Activity; Verify Lab Replay & Admin Authorization)  
**Tools & Telemetry:** Microsoft Sentinel, Microsoft Defender XDR (Advanced hunting / KQL), `SecurityEvent`, `CrowdStrikeAlerts`, `OktaV2_CL`  
**Environment:** `training1` workspace (Resource Group: `lab1`, connected to Microsoft Defender XDR)

---

## Executive Summary
A Microsoft Sentinel Near-Real-Time (NRT) rule (`NRT Security Event log cleared`) flagged Windows **Event ID 1102** (*The audit log was cleared*) for `PKWORK\mirage` on `win11a.pkwork.onmicrosoft.com`. Scoped KQL pivots in `training1` confirmed **2** `1102` records and correlated the incident with **56** `CrowdStrikeAlerts` hits (agent `cs-aid-win11a-0001`) and **12** `OktaV2_CL` identity records, including privilege grants, API token creation, and MFA resets/deactivations. No matching rows appeared in `sign_in_adelete_CL` or `AzureActivity_CL` during correlation.

> **Analyst Caveat:** Earlier `union` table counts showed 53 rows in `CrowdStrikeAlerts` versus 56 hits returned by `search`, and sampled `OktaV2_CL` records showed repeating `EventOriginalUid` values across adjacent timestamps. Treat exact counts as lab-feed snapshots and validate ingestion deduplication during escalation.

## Investigation Timeline
| Time / Window | Source / Host | Activity Observed | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `Dec 29, 2026 5:17 PM` | `OktaV2_CL` | Sampled events: `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update` | T1098 / Persistence |
| `Dec 29, 2026 5:20 PM` | `CrowdStrikeAlerts` | Sampled alerts tied to agent `cs-aid-win11a-0001` (`AggregateId: agg-????????`) | Execution / Defense |
| `Dec 29, 2026 5:22:27 PM` | Sentinel / Defender | Related `EventID 1102` entry (`1102 - The audit log was cleared.`) on `win11a.pkwork.onmicrosoft.com` (`PKWORK\mirage`) | T1070.001 |
| `Dec 29, 2026 5:28:27 PM` | Microsoft Sentinel (NRT) | Alert `snc20f37c2-a7c4-4909-9448-335c1938c451` generated (`Categories: Defense Evasion`, `Evidence: No related evidence was found`) | T1070.001 |
| `Dec 29, 2026 5:37 PM` | `OktaV2_CL` | Repeated `EventOriginalUid` entries (`user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`) observed in lab feed | Replay / Audit |

## Investigation & KQL Evidence

### 1. Workspace Onboarding & Scope
Connected `lab1` and `training1` in Defender XDR, confirmed Case 1 in the queue, set Advanced hunting scope to `training1`, and ran a `union` inventory across the 24-table dataset.

```kql
union withsource=TableName *
| summarize Rows = count() by TableName
| order by Rows desc
```

<img src="screenshots/00-workspaces-connected.png" alt="Workspaces connected in Defender XDR" width="700">
<img src="screenshots/01-case-1-overview.png" alt="Case 1 in Defender Cases queue" width="700">
<img src="screenshots/02-workspace-scope-training1.png" alt="Workspace scope set to training1" width="700">
<img src="screenshots/03-training1-table-inventory.png" alt="Training1 24-table union inventory" width="700">

### 2. Alert & Entity Triage
Pulled rule logic, alert ID (`snc20f37c2-a7c4-4909-9448-335c1938c451`), workspace (`training1`), and entities (`win11a` and `PKWORK\mirage`) from Case 1.

<img src="screenshots/04-case1-entities-and-1102.png" alt="Case 1 entities, rule details, and Event 1102" width="700">

### 3. Scoped Windows SecurityEvent Pivot
Filtered `SecurityEvent` to `win11a` and `mirage`, isolating **1** grouped result (`Count = 2` for `EventID 1102`) outside broader `4625` failed-logon noise on other hosts.

```kql
SecurityEvent
| where Computer has "win11a" or Account has "mirage"
| summarize Count = count() by EventID, Activity, Computer, Account
| order by Count desc
```

<img src="screenshots/05-win11a-scoped-events.png" alt="Scoped SecurityEvent pivot for win11a and mirage" width="700">

### 4. Cross-Source Correlation & Samples
Queried `CrowdStrikeAlerts`, `OktaV2_CL`, `sign_in_adelete_CL`, and `AzureActivity_CL`, then sampled the tables with matches.

```kql
search in (CrowdStrikeAlerts, OktaV2_CL, sign_in_adelete_CL, AzureActivity_CL) "mirage" or "win11a"
| summarize Rows = count() by $table
```

```kql
search in (CrowdStrikeAlerts) "mirage" or "win11a"
| take 10
```

```kql
search in (OktaV2_CL) "mirage" or "win11a"
| take 10
```

<img src="screenshots/06-edr-identity-correlation.png" alt="Cross-source correlation counts" width="700">
<img src="screenshots/07a-crowdstrike-win11a-samples.png" alt="CrowdStrikeAlerts sample rows for win11a" width="700">
<img src="screenshots/07b-okta-samples.png" alt="OktaV2_CL sample rows" width="700">

## Triage Decision & Escalation Rationale
Classified as **True Positive – Escalate** because defense evasion (`T1070.001`) overlapped with EDR detections on `cs-aid-win11a-0001` and privileged/MFA Okta activity. Escalating to Incident Response and Identity teams ensures containment, credential verification, and replay/deduplication checks happen before closure.

## Affected Entities & Indicators
- **Host / FQDN:** `win11a.pkwork.onmicrosoft.com`
- **EDR Agent ID:** `cs-aid-win11a-0001`
- **Account:** `PKWORK\mirage`
- **Windows Event ID:** `1102` (*The audit log was cleared*)
- **Sentinel Alert ID:** `snc20f37c2-a7c4-4909-9448-335c1938c451`
- **Okta Events Observed:** `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update`

## Recommended Next Steps
- Confirm with IT/admins whether `PKWORK\mirage` had an approved maintenance or log-rotation window on `win11a`.
- If unauthorized, isolate `win11a` / `cs-aid-win11a-0001`, revoke suspicious Okta API tokens, re-enroll MFA factors, and rotate credentials.
- Verify log forwarding and immutable retention so local log clearing cannot blind SIEM monitoring, and confirm whether duplicate `EventOriginalUid` rows are ingestion replays.
