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

## Key Highlights for Reviewers
- **Multi-source correlation:** Connected a Windows defense-evasion alert (`T1070.001`) to EDR agent telemetry and high-risk Okta identity changes instead of closing it as a standalone log clear.
- **Signal-over-noise scoping:** Filtered out heavy `4625` failed-logon noise on `SOC-FW-RDP` and `SHIR-Hive` before pivoting on `win11a` and `mirage`.
- **Workspace hygiene:** Verified Defender XDR workspace scoping to `training1` across a 24-table telemetry inventory prior to investigation.

## Investigation Timeline
| Time / Window | Source / Host | Activity Observed | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `Dec 29, 2026 5:17 PM` | `OktaV2_CL` | Sampled events: `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update` | T1098 / Persistence |
| `Dec 29, 2026 5:20 PM` | `CrowdStrikeAlerts` | Sampled alerts tied to agent `cs-aid-win11a-0001` (`AggregateId: agg-????????`) | Execution / Defense |
| `Dec 29, 2026 5:22:27 PM` | Sentinel / Defender | Related `EventID 1102` entry (`1102 - The audit log was cleared.`) on `win11a.pkwork.onmicrosoft.com` (`PKWORK\mirage`) | T1070.001 |
| `Dec 29, 2026 5:28:27 PM` | Microsoft Sentinel (NRT) | Alert `snc20f37c2-a7c4-4909-9448-335c1938c451` generated (`Categories: Defense Evasion`, `Evidence: No related evidence was found`) | T1070.001 |
| `Dec 29, 2026 5:37 PM` | `OktaV2_CL` | Repeated `EventOriginalUid` entries (`user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`) observed in lab feed | Replay / Audit |
| `Dec 29, 2026 5:41 PM` (broad pivot) | `SecurityEvent` | Background `4625` failed-logon noise on `SOC-FW-RDP` and `SHIR-Hive` (excluded from `win11a` scope) | T1110 (Noise)

## Investigation & KQL Evidence

### 1. Workspace Onboarding & Scope
Connected `lab1` and `training1` in Defender XDR and switched **Advanced hunting** scope to `training1` to query the 24-table dataset.

```kql
union withsource=TableName *
| summarize Rows = count() by TableName
| order by Rows desc
```

![Workspaces connected in Defender XDR](screenshots/00-workspaces-connected.png)
![Case 1 in Defender Cases queue](screenshots/01-case-1-overview.png)
![Workspace scope set to training1](screenshots/02-workspace-scope-training1.png)
![Training1 24-table union inventory](screenshots/03-training1-table-inventory.png)

### 2. Alert & Entity Triage
Confirmed `win11a.pkwork.onmicrosoft.com`, `PKWORK\mirage`, and `1102 - The audit log was cleared.` inside `snc20f37c2-a7c4-4909-9448-335c1938c451`.

![Case 1 entities, rule details, and Event 1102](screenshots/04-case1-entities-and-1102.jpg)

### 3. Scoped Windows SecurityEvent Pivot
Scoped directly to `win11a` and `mirage`, isolating **1** grouped result (`Count = 2` for `EventID 1102`).

```kql
SecurityEvent
| where Computer has "win11a" or Account has "mirage"
| summarize Count = count() by EventID, Activity, Computer, Account
| order by Count desc
```

![Scoped SecurityEvent pivot for win11a and mirage](screenshots/05-win11a-scoped-events.png)

### 4. Cross-Source Correlation & Samples
Queried `CrowdStrikeAlerts`, `OktaV2_CL`, `sign_in_adelete_CL`, and `AzureActivity_CL`, then sampled the two tables with matches.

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

![Cross-source correlation counts](screenshots/06-edr-identity-correlation.png)
![CrowdStrikeAlerts sample rows for win11a](screenshots/07a-crowdstrike-win11a-samples.png)
![OktaV2_CL sample rows](screenshots/07b-okta-samples.jpg)

## Triage Decision & Escalation Rationale
Classified as **True Positive – Escalate** because log clearing (`T1070.001`) overlapped with endpoint alerts on `cs-aid-win11a-0001` and privileged/MFA Okta activity. Escalating to Incident Response and Identity teams ensures containment, credential validation, and deduplication checks happen before closure.

## Affected Entities & Indicators
- **Host / FQDN:** `win11a.pkwork.onmicrosoft.com`
- **EDR Agent ID:** `cs-aid-win11a-0001`
- **Account:** `PKWORK\mirage`
- **Windows Event ID:** `1102` (*The audit log was cleared*)
- **Sentinel Alert ID:** `snc20f37c2-a7c4-4909-9448-335c1938c451`
- **Okta Events Observed:** `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update`

## Recommended Next Steps
- Verify with administrators whether `PKWORK\mirage` had an approved maintenance or log-rotation window.
- If unauthorized, isolate `win11a` / `cs-aid-win11a-0001`, revoke suspicious Okta API tokens, re-enroll MFA factors, and rotate credentials.
- Confirm log forwarding and immutable retention so local Security log clearing cannot blind detection, and check `EventOriginalUid` records for lab replay.
