# Incident Report: Sentinel & Defender Triage – Case 1 (`NRT Security Event log cleared`)

**Date / Window:** Dec 29, 2026 (5:17 PM – 5:37 PM portal window; NRT generated 5:28:27 PM)  
**Severity:** Medium (Case ID `1` / Incident ID `1` – New, 1 alert, 2 assets, 2 activities)  
**Verdict:** True Positive – Escalate (Correlated Multi-Source Activity; Verify Lab Replay & Admin Authorization)  
**Tools & Telemetry:** Microsoft Sentinel, Microsoft Defender XDR (Advanced hunting / KQL), `SecurityEvent`, `CrowdStrikeAlerts`, `OktaV2_CL`  
**Environment:** `training1` workspace (Resource Group: `lab1`, connected to Microsoft Defender XDR)[cite: 58, 60, 62, 63, 71, 73, 74, 75, 77, 78, 79, 80, 81, 82, 83, 84, 85]

---

## Executive Summary
A Microsoft Sentinel Near-Real-Time (NRT) rule (`NRT Security Event log cleared`) flagged Windows **Event ID 1102** (*The audit log was cleared*) for `PKWORK\mirage` on `win11a.pkwork.onmicrosoft.com`[cite: 54, 60, 71, 78, 81, 82]. Scoped KQL pivots in `training1` confirmed **2** `1102` records and correlated the incident with **56** `CrowdStrikeAlerts` hits (agent `cs-aid-win11a-0001`) and **12** `OktaV2_CL` identity records, including privilege grants, API token creation, and MFA resets/deactivations[cite: 63, 71, 73, 74, 75, 77, 80, 82, 83, 84]. No matching rows appeared in `sign_in_adelete_CL` or `AzureActivity_CL` during correlation[cite: 73, 83].

> **Analyst Caveat:** Earlier `union` table counts showed 53 rows in `CrowdStrikeAlerts` versus 56 hits returned by `search`, and sampled `OktaV2_CL` records showed repeating `EventOriginalUid` values across adjacent timestamps[cite: 63, 73, 75, 77, 80, 83]. Treat exact counts as lab-feed snapshots and validate ingestion deduplication during escalation[cite: 73, 75, 77, 83].

## Why This Triage Matters (Recruiter Summary)
* **Avoided premature closure:** A standalone Windows log-clear alert (`T1070.001`) can look like routine maintenance; pivoting into EDR and identity logs turned it into a corroborated escalation
* **Prevented workspace blind spots:** Confirmed both `lab1` and `training1` were connected, then switched Advanced hunting scope to `training1` so the investigation didn't run against an empty/baseline workspace
* **Cut through SIEM noise:** Narrowed broad `SecurityEvent` checks (which were heavy on `4625` failed logons on other hosts) down to `win11a` and `mirage`[cite: 58, 60, 61, 62, 63, 71, 73, 74, 75, 77, 79, 80, 81, 82, 83, 84, 85]

## Investigation Timeline
| Time / Window | Source / Host | Activity Observed | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `Dec 29, 2026 5:17 PM` | `OktaV2_CL` | Sampled events: `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update` | T1098 / Persistence |
| `Dec 29, 2026 5:20 PM` | `CrowdStrikeAlerts` | Sampled alerts tied to agent `cs-aid-win11a-0001` (`AggregateId: agg-????????`) | Execution / Defense |
| `Dec 29, 2026 5:22:27 PM` | Sentinel / Defender | Related `EventID 1102` entry (`1102 - The audit log was cleared.`) on `win11a.pkwork.onmicrosoft.com` (`PKWORK\mirage`) | T1070.001 |
| `Dec 29, 2026 5:28:27 PM` | Microsoft Sentinel (NRT) | Alert `snc20f37c2-a7c4-4909-9448-335c1938c451` generated (`Categories: Defense Evasion`, `Evidence: No related evidence was found`) | T1070.001 |
| `Dec 29, 2026 5:37 PM` | `OktaV2_CL` | Repeated `EventOriginalUid` entries (`user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`) observed in lab feed[cite: 60, 71, 74, 75, 77, 81, 82, 84]

## Investigation & KQL Evidence

### 1. Workspace Onboarding & Scope
Before hunting, I verified that `lab1` and `training1` were onboarded to Defender XDR, confirmed Case 1 in the queue, explicitly scoped Advanced hunting to `training1`, and ran a `union` inventory to see which log tables actually contained data[cite: 54, 58, 62, 63, 78, 79, 80, 85].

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
Opened the alert inside Case 1 to pull the authoritative rule logic, alert ID (`snc20f37c2-a7c4-4909-9448-335c1938c451`), workspace (`training1`), and affected entities (`win11a` and `PKWORK\mirage`)[cite: 60, 81].

<img src="screenshots/04-case1-entities-and-1102.png" alt="Case 1 entities, rule details, and Event 1102" width="700">

### 3. Scoped Windows SecurityEvent Pivot
Filtered `SecurityEvent` directly to `win11a` and `mirage` to verify whether the log clear was an isolated blip or part of a burst; the expanded row confirmed `Count = 2` for Event ID `1102`[cite: 71, 82].

```kql
SecurityEvent
| where Computer has "win11a" or Account has "mirage"
| summarize Count = count() by EventID, Activity, Computer, Account
| order by Count desc
```

<img src="screenshots/05-win11a-scoped-events.png" alt="Scoped SecurityEvent pivot for win11a and mirage" width="700">

### 4. Cross-Source Correlation & Samples
Ran a multi-table `search` across EDR, identity, and cloud tables to check for corroborating activity, then sampled `CrowdStrikeAlerts` and `OktaV2_CL` to inspect the specific agent ID and event types[cite: 73, 74, 75, 77, 83, 84].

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
Classified as **True Positive – Escalate** because defense evasion (`T1070.001`) overlapped with EDR detections on `cs-aid-win11a-0001` and high-impact Okta events (privilege grants, API token creation, and MFA resets/deactivations)[cite: 60, 71, 73, 74, 75, 77, 81, 82, 83, 84]. Escalating to Incident Response and Identity teams ensures containment, credential verification, and replay/deduplication checks happen before closure[cite: 60, 75, 77, 81].

## Affected Entities & Indicators
* **Host / FQDN:** `win11a.pkwork.onmicrosoft.com`
* **EDR Agent ID:** `cs-aid-win11a-0001`
* **Account:** `PKWORK\mirage`
* **Windows Event ID:** `1102` (*The audit log was cleared*)
* **Sentinel Alert ID:** `snc20f37c2-a7c4-4909-9448-335c1938c451`
* **Okta Events Observed:** `user.session.start`, `user.account.privilege.grant`, `system.api_token.create`, `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`, `user.mfa.factor.update`[cite: 60, 71, 74, 75, 77, 81, 82, 84]

## Recommended Next Steps
* Confirm with IT/admins whether `PKWORK\mirage` had an approved maintenance or log-rotation window on `win11a`
* If unauthorized, isolate `win11a` / `cs-aid-win11a-0001`, revoke suspicious Okta API tokens, re-enroll MFA factors, and rotate credentials
* Verify log forwarding and immutable retention so local log clearing cannot blind SIEM monitoring, and confirm whether duplicate `EventOriginalUid` rows are ingestion replays[cite: 60, 71, 74, 75, 77, 81, 82, 84]
