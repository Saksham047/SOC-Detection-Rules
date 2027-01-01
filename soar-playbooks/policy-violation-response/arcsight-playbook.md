# 🤖 SOAR Playbook – Policy Violation Response (ArcSight)

> Turning logs into detections and detections into defense.

Simulated example only. No client data. `.example` domains and documentation IP ranges throughout.

## 🚨 Correlation Rule Trigger
- Correlation rule fires on a proxy or firewall policy violation event (blocked or flagged category).
- Rule conditions check destination against suspicious country and suspicious IP active lists.
- Correlation event and case carry: source user, source device, destination IP, destination domain, category, event time.
- Severity raised when destination is on a suspicious list **and** same user/device has repeat contact in the session list window.

## 📋 List Checks
- **Suspicious country active list:** countries with no expected business use, checked against destination IP country field.
- **Suspicious IP active list:** poor-reputation IPs/ranges from approved threat intel feed.
- **Allowlist active list:** approved business domains/IPs → match stops playbook, case closed as benign with note.
- **Session list:** user + device + destination pairs over rolling window, repeat contact raises severity instead of duplicate cases.

## ⚙️ Playbook Logic
1. **Trigger:** correlation rule creates the case.
2. **Extract fields:** source user, source device, destination IP, destination domain, category, event time.
3. **Allowlist check:** destination in allowlist active list → case comment, close as benign.
4. **List checks:** destination country vs suspicious country list, destination IP vs suspicious IP list.
5. **Enrichment:** IP reputation (score, malware/phishing/C2 category), geolocation (country, city, ASN), domain category and age.
6. **Decision:**
   - Reputation clean **and** country expected → case comment, lower severity, analyst review.
   - Reputation poor **or** country suspicious → go to approval.
7. **Analyst approval:** notify analyst with user, device, destination, reputation, country, proposed block. No approval = no block. Timeout → case stays open, escalate to SOC queue.
8. **Block (if approved):** block destination IP/domain at proxy or firewall via approved connector/API, temporary expiry, record block reference ID in case notes.
9. **Case update:** note enrichment, approval decision and approver, block action and expiry, session list history. Close true positive if blocked, benign positive if allowlisted, leave open if approval pending.

Simulated values: destination `suspicious-download.example`, destination IP `203.0.113.45` (documentation range).

## 🔥 MITRE ATT&CK Mapping
- T1071 Application Layer Protocol
- T1105 Ingress Tool Transfer
- T1078 Valid Accounts (only if the account shows other suspicious activity)

## ⚠️ Tuning (rule-affecting only)
- Allowlist known corporate VPN/proxy egress IPs, they geolocate to unexpected countries.
- CDN domains resolve to IPs in many countries, check domain category before blocking.
- Expire stale active list entries, keep suspicious country and allowlist lists updated with real business locations.

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

> Turning logs into detections and detections into defense.
