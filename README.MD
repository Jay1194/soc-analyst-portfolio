# SOC Analyst Portfolio – Incident Investigations

Hands-on Tier 1 SOC investigations covering alert triage, SIEM querying (Splunk SPL), raw log forensics, threat intelligence enrichment, IOC extraction, and structured escalation reporting.

> **Scope Note:** Investigations are based on sanitized lab datasets (TryHackMe SOC Simulator and Hack The Box Sherlocks). All external indicators are defanged.

## Tools & Frameworks
- **SIEM & Log Analysis:** Splunk Enterprise, Windows PowerShell (`Select-String`, .NET binary parsing)
- **Data Sources / Artifacts:** Firewall logs, email gateway logs, Linux system logs (`auth.log`, `wtmp`)
- **Threat Intelligence:** TryDetectThis
- **Frameworks:** MITRE ATT&CK

## Investigations

| # | Incident | Attack Type | MITRE | Tools Used | Verdict | Report |
| :- | :--- | :--- | :--- | :--- | :--- | :--- |
| 01 | **Alert #8816 – Spoofed Amazon Email & Blocked URL** | Phishing / Malicious Link | `T1566.002`, `T1204.001` | Splunk, TryDetectThis | True Positive – Escalated (Contained) | [View Report](./01-phishing-blocked-url-alert-8816/README.md) |
| 02 | **Brutus – Linux SSH Brute-Force & Post-Exploitation** | SSH Brute-Force / Persistence | `T1110.001`, `T1078`, `T1136.001` | PowerShell (`Select-String`, .NET) | True Positive – Escalated (Host Compromised) | [View Report](./02-linux-ssh-compromise-brutus/README.MD) |

**Roadmap:** Evaluating a focused #03 investigation (cloud sign-in anomaly / KQL triage) once #01 and #02 are finalized.

## Contact
- **LinkedIn:** [LinkedIn](https://www.linkedin.com/in/jaydentaylordev/)
- **Email:** thomastaylor.dev@gmail.com
