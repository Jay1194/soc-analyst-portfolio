## Case Report: Alert #8816

**Time of Activity:** `12/17/2026 22:17:59.042 UTC`

### List of Affected Entities
* **User:** `h.harris@thetrydaily.thm`
* **Internal Host IP:** `10.20.2.17`

### Reason for Classifying as True Positive
At `12/17/2026 22:17:59.042 UTC`, user `h.harris@thetrydaily.thm` received a spoofed inbound email from `urgents@amazon[.]biz` with the subject *"Your Amazon Package Couldn't Be Delivered - Action Required"* containing the shortened URL `hxxp://bit[.]ly/3sHkX3da12340`. Threat intelligence enrichment via **TryDetectThis** confirmed the URL is **MALICIOUS**. Exactly 74 seconds later (`22:19:13.042 UTC`), internal host `10.20.2.17` attempted an outbound TCP/80 connection to the malicious URL, which was blocked by the firewall (`Blocked Websites` rule).

### Reason for Escalating the Alert
Escalated for Tier 2 review and email gateway remediation to ensure the spoofed sender (`urgents@amazon[.]biz`) and domain are blocked across the organization, purge the phishing email from `h.harris@thetrydaily.thm`'s inbox, and verify whether the neighboring phishing alerts (`#8814`, `#8815`, `#8817`, `#8818`) are part of the same campaign. Blast-radius scoping in Splunk confirmed only one user received an email from `amazon[.]biz`, and the outbound click was blocked by the firewall.

### Recommended Remediation Actions
* Block sender `urgents@amazon[.]biz` at the email security gateway.
* Purge the phishing email from `h.harris@thetrydaily.thm`'s mailbox.
* Keep `hxxp://bit[.]ly/3sHkX3da12340` blocked on the firewall/proxy.
* Confirm no additional connections or malware downloads occurred on `10.20.2.17`.
* Notify `h.harris@thetrydaily.thm` that the link was blocked and provide a phishing-awareness reminder regarding urgent package-delivery lures.

### List of Attack Indicators (IOCs)
* **Malicious URL (Defanged):** `hxxp://bit[.]ly/3sHkX3da12340`
* **Destination IP / Port:** `67[.]199[.]248[.]11:80` (TCP)
* **Sender Email:** `urgents@amazon[.]biz`
* **Sender Domain:** `amazon[.]biz`
* **Email Subject:** `Your Amazon Package Couldn’t Be Delivered - Action Required`
