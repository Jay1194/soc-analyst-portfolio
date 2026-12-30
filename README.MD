# SOC Analyst Portfolio – Incident Investigations

Hands-on Tier 1 SOC investigations covering alert triage, SIEM querying (Splunk SPL and KQL), raw log forensics, EDR/identity correlation, threat intelligence enrichment, IOC extraction, and structured escalation reporting.

> **Scope Note:** Investigations are based on sanitized lab datasets (TryHackMe SOC Simulator, Hack The Box Sherlocks, and a deployed Microsoft Sentinel/Defender training workspace). All external indicators are defanged.

## Tools & Frameworks
- **SIEM, EDR & Log Analysis:** Splunk Enterprise, Microsoft Sentinel, Microsoft Defender XDR (Advanced hunting / KQL), Windows PowerShell (`Select-String`, .NET binary parsing)
- **Data Sources / Artifacts:** Firewall logs, email gateway logs, Linux system logs (`auth.log`, `wtmp`), Windows `SecurityEvent`, `CrowdStrikeAlerts`, `OktaV2_CL`, `AzureActivity_CL`, `AWSCloudTrail`
- **Threat Intelligence:** TryDetectThis
- **Frameworks:** MITRE ATT&CK

## Investigations

| # | Incident | Attack Type | MITRE | Tools Used | Verdict | Report |
| :- | :--- | :--- | :--- | :--- | :--- | :--- |
| 01 | **Alert #8816 – Spoofed Amazon Email & Blocked URL** | Phishing / Malicious Link | `T1566.002`, `T1204.001` | Splunk, TryDetectThis | True Positive – Escalated (Contained) | [View Report](./01-phishing-blocked-url-alert-8816/README.md) |
| 02 | **Brutus – Linux SSH Brute-Force & Post-Exploitation** | SSH Brute-Force / Persistence | `T1110.001`, `T1078`, `T1136.001` | PowerShell (`Select-String`, .NET) | True Positive – Escalated (Host Compromised) | [View Report](./02-linux-ssh-compromise-brutus/README.MD) |
| 03 | **Case 1 – NRT Security Event Log Cleared (`training1`)** | Defense Evasion / Multi-Source Correlation | `T1070.001` | Microsoft Sentinel, Defender XDR, KQL | True Positive – Escalate (Verify Replay/Auth) | [View Report](./03-sentinel-identity-edr-triage/README.md) |

**Status:** All three investigations (#01, #02, and #03) are documented; #03 adds Azure ARM/workspace scoping notes, KQL pivots across `SecurityEvent`, `CrowdStrikeAlerts`, and `OktaV2_CL`, and screenshot evidence.

## Contact
- **LinkedIn:** [LinkedIn](https://www.linkedin.com/in/jaydentaylordev/)
- **Email:** thomastaylor.dev@gmail.com
