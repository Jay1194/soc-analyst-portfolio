# Incident Report: Alert #8816 – Phishing Email & Blocked Malicious URL

**Time of Activity:** `12/17/2026 22:17:59.042 UTC`  
**Severity:** High  
**Status / Verdict:** True Positive – Escalated (Contained by Firewall)  
**Tools Used:** Splunk Enterprise, TryDetectThis, MITRE ATT&CK  
**Lab Source:** TryHackMe (SOC Simulator)

---

## 1. Executive Summary
On December 17, 2026, High-severity Alert **#8816** (*Access to Blacklisted External URL Blocked by Firewall*) triggered after internal host `10.20.2.17` attempted to reach `hxxp://bit[.]ly/3sHkX3da12340`. Threat intelligence enrichment confirmed the URL is **MALICIOUS**, and Splunk correlation linked the request directly to a spoofed Amazon phishing email delivered 74 seconds earlier to `h.harris@thetrydaily.thm` from `urgents@amazon[.]biz`. Blast-radius scoping confirmed only one user received an email from `amazon[.]biz`, and the outbound click was blocked by the firewall.

## 2. Timeline of Events (UTC)
| Time (UTC) | Source / Host | Activity Observed | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `22:16:51.042` | `10.20.2.17` (Firewall) | Normal outbound Google search allowed (`Allow-Internet`) | — |
| `22:17:59.042` | Email Gateway (`inbound`) | Spoofed email from `urgents@amazon[.]biz` delivered to `h.harris@thetrydaily.thm` containing `hxxp://bit[.]ly/3sHkX3da12340` | T1566.002 (Spearphishing Link) |
| `22:19:13.042` | `10.20.2.17` (Firewall) | Outbound TCP/80 request to `hxxp://bit[.]ly/3sHkX3da12340` (`67[.]199[.]248[.]11`) **blocked** by rule `Blocked Websites` | T1204.001 (Malicious Link) |

## 3. Step-by-Step Investigation & Evidence

### Step 1: Alert Queue Triage
I reviewed the Alert Queue and prioritized High-severity Alert **#8816** alongside four neighboring phishing alerts (`#8814`, `#8815`, `#8817`, `#8818`) firing within minutes of each other. The alert showed internal host `10.20.2.17` attempting to access `hxxp://bit[.]ly/3sHkX3da12340`, which was blocked by the firewall (`Blocked Websites` rule).

![Alert Queue with #8816 assigned](screenshots/01-alert-queue.png)
![Alert #8816 firewall details](screenshots/02-alert-8816-details.png)

### Step 2: Threat Intelligence Enrichment
Without clicking or visiting the link directly, I submitted `hxxp://bit[.]ly/3sHkX3da12340` to **TryDetectThis** for safe URL analysis. The tool returned **`Status: MALICIOUS`**, confirming the link posed a real threat.

![TryDetectThis malicious verdict](screenshots/03-trydetectthis-malicious.png)

### Step 3: Host Activity Review (Splunk)
I pivoted into Splunk to check all firewall activity for internal host `10.20.2.17` and confirm whether any other outbound connections succeeded:

```spl
index=* "10.20.2.17"
| table _time, datasource, Action, DestinationIP, URL, Rule
```

This returned two events: a normal allowed Google search at `22:16:51.042 UTC` and the blocked request to `hxxp://bit[.]ly/3sHkX3da12340` at `22:19:13.042 UTC`.

![Splunk table for host 10.20.2.17](screenshots/04-splunk-host-timeline.png)

### Step 4: Email Correlation (Splunk)
To find out *how* the user encountered the malicious link, I searched across all indexes using just the shortened URL token:

```spl
index=* "3sHkX3da12340"
```

This returned **2 events**: the blocked firewall request and a spoofed inbound Amazon phishing email delivered to `h.harris@thetrydaily.thm` from `urgents@amazon[.]biz` exactly **74 seconds earlier** (`22:17:59.042 UTC`).

![Splunk URL correlation showing phishing email](screenshots/05-splunk-url-correlation.png)

### Step 5: Blast-Radius Scoping (Splunk)
Finally, I searched for the spoofed sender domain across all logs to check if other employees received the same phishing email:

```spl
index=* "amazon.biz"
```

This returned **1 of 1 event**, confirming the blast radius was limited to a single recipient (`h.harris@thetrydaily.thm`).

![Splunk sender domain scoping](screenshots/06-splunk-sender-scope.png)

---

## 4. List of Affected Entities
* **User:** `h.harris@thetrydaily.thm`
* **Internal Host IP:** `10.20.2.17`

## 5. Reason for Classifying as True Positive
At `12/17/2026 22:17:59.042 UTC`, user `h.harris@thetrydaily.thm` received a spoofed inbound email from `urgents@amazon[.]biz` with the subject *"Your Amazon Package Couldn't Be Delivered - Action Required"* containing the shortened URL `hxxp://bit[.]ly/3sHkX3da12340`. Threat intelligence enrichment via **TryDetectThis** confirmed the URL is **MALICIOUS**. Exactly 74 seconds later (`22:19:13.042 UTC`), internal host `10.20.2.17` attempted an outbound TCP/80 connection to the malicious URL, which was blocked by the firewall (`Blocked Websites` rule).

## 6. Reason for Escalating the Alert
Escalated for Tier 2 review and email gateway remediation to ensure the spoofed sender (`urgents@amazon[.]biz`) and domain are blocked across the organization, purge the phishing email from `h.harris@thetrydaily.thm`'s inbox, and verify whether the neighboring phishing alerts (`#8814`, `#8815`, `#8817`, `#8818`) are part of the same campaign. Blast-radius scoping in Splunk confirmed only one user received an email from `amazon[.]biz`, and the outbound click was blocked by the firewall.

## 7. Recommended Remediation Actions
* Block sender `urgents@amazon[.]biz` at the email security gateway.
* Purge the phishing email from `h.harris@thetrydaily.thm`'s mailbox.
* Keep `hxxp://bit[.]ly/3sHkX3da12340` blocked on the firewall/proxy.
* Confirm no additional connections or malware downloads occurred on `10.20.2.17`.
* Notify `h.harris@thetrydaily.thm` that the link was blocked and provide a phishing-awareness reminder regarding urgent package-delivery lures.

## 8. List of Attack Indicators (IOCs)
* **Malicious URL (Defanged):** `hxxp://bit[.]ly/3sHkX3da12340`
* **Destination IP / Port:** `67[.]199[.]248[.]11:80` (TCP)
* **Sender Email:** `urgents@amazon[.]biz`
* **Sender Domain:** `amazon[.]biz`
* **Email Subject:** `Your Amazon Package Couldn’t Be Delivered - Action Required`
