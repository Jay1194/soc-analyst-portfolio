# SOC Analyst Portfolio – Incident Investigations

Hands-on Tier 1 SOC investigations demonstrating alert triage, SIEM querying (Splunk SPL), raw log forensics, threat intelligence enrichment, IOC extraction, and structured escalation reporting.

## Tools & Frameworks
- **SIEM & Log Analysis:** Splunk Enterprise, Windows PowerShell (`Select-String`, .NET Binary Parsing)
- **Data Sources / Artifacts:** Firewall Logs, Email Gateway Logs, Linux System Logs (`auth.log`, `wtmp`)
- **Threat Intelligence:** TryDetectThis
- **Frameworks:** MITRE ATT&CK

## Investigations

| # | Incident | Attack Type | Tools Used | Verdict | Report |
| :- | :--- | :--- | :--- | :--- | :--- |
| 01 | **Alert #8816 – Spoofed Amazon Email & Blocked URL** | Phishing / Malicious Link | Splunk, TryDetectThis | True Positive (Contained) | [View Report](./01-phishing-blocked-url-alert-8816/README.md) |
| 02 | **Brutus – Linux SSH Brute-Force & Post-Exploitation** | SSH Brute-Force / Persistence | PowerShell (`Select-String`, .NET) | True Positive (Escalated) | [View Report](./02-linux-ssh-compromise-brutus/README.MD) |
| 03 | *(Coming Soon – Microsoft Sentinel & Azure)* | — | — | — | — |

## Contact
- **LinkedIn:** [My Linkdn](https://www.linkedin.com/in/jaydentaylordev/)
- **Email:** thomastaylor.dev@gmail.com
