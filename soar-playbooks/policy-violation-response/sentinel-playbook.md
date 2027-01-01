# 🤖 SOAR Playbook – Policy Violation Response (Microsoft Sentinel)

> Turning logs into detections and detections into defense.

Simulated example only. No client data. `.example` domains and documentation IP ranges throughout.

## 🚨 Trigger Rule
- Analytics rule fires on a proxy or firewall policy violation alert (blocked or flagged category).
- Entities mapped to the incident: account, host, destination IP, destination domain.
- Automation rule runs this playbook on incident creation, filtered by analytic rule name and severity.

## ⚙️ Playbook Logic (Logic Apps)
1. **Trigger:** "When Microsoft Sentinel incident creation rule was triggered".
2. **Extract entities:** account, host, destination IP, destination domain.
3. **Allowlist check:** destination IP/domain in approved-destinations watchlist → comment, close as benign.
4. **Enrichment:** IP reputation (score, malware/phishing/C2 category), geolocation (country, city, ASN), domain category and age.
5. **Suspicious country check:** geolocation country not in expected-business-countries watchlist → flag incident.
6. **Decision:**
   - Reputation clean **and** country expected → comment, lower severity, analyst review.
   - Reputation poor **or** country suspicious → go to approval.
7. **Analyst approval:** Teams/email adaptive card with user, device, destination, reputation, country, proposed block. No approval = no block. Timeout → incident stays open, escalate to SOC queue.
8. **Block (if approved):** block destination IP/domain at proxy or firewall via approved connector/API, temporary expiry, record block reference ID in incident comments.
9. **Hunt:** KQL below, other users/devices contacting same destination, last 7 days.
10. **Close/update:** comment enrichment, approval decision and approver, block action and expiry. Close true positive if blocked, benign positive if allowlisted, leave open if approval pending.

## 🔎 Hunt Query
```kusto
// Hunt: other devices contacting the same suspicious destination
let SuspiciousIP = "203.0.113.45";
let SuspiciousDomain = "suspicious-download.example";
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationIP == SuspiciousIP or RequestURL has SuspiciousDomain
| project TimeGenerated, SourceIP, DestinationIP, RequestURL, DeviceName, SourceUserName
| sort by TimeGenerated desc
```

## 🔥 MITRE ATT&CK Mapping
- T1071 Application Layer Protocol
- T1105 Ingress Tool Transfer
- T1078 Valid Accounts (only if the account shows other suspicious activity)

## ⚠️ Tuning (rule-affecting only)
- Allowlist known corporate VPN/proxy egress IPs, they geolocate to unexpected countries.
- CDN domains resolve to IPs in many countries, check domain category before blocking.
- Keep expected-country watchlist updated with real business locations.

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

> Turning logs into detections and detections into defense.
