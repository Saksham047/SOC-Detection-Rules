# 🤖 SOAR Playbook – Policy Violation Response (Microsoft Sentinel)

> Turning logs into detections and detections into defense.

## 📌 Overview
This playbook design shows how a Microsoft Sentinel incident for a policy violation involving a suspicious country or IP can be enriched and responded to using a Logic Apps playbook.

It is a sanitised design based on SOC automation experience. It contains no client data, client names or internal configuration. All domains and IP addresses shown are simulated examples.

---

## 🎯 Objective
- Reduce repetitive analyst checks on policy violation incidents.
- Enrich every incident with IP reputation, geolocation and a suspicious country check.
- Keep analyst approval before any blocking action.
- Hunt for other users or devices contacting the same destination.
- Close or update the incident with a clear audit trail.

---

## 🧠 Detection Coverage
- Policy violation alerts where the destination IP geolocates to a country with no expected business use.
- Policy violation alerts where the destination IP or domain has a poor reputation score.
- Repeated contact with the same suspicious destination from one user or device.

---

## 🛠️ Technologies and Tools
- SIEM: Microsoft Sentinel
- Automation: Azure Logic Apps (Sentinel playbook)
- Enrichment: IP reputation lookup, IP geolocation lookup, domain category lookup
- Response: proxy or firewall block action through an approved connector or API
- Query language: KQL for hunting

---

## 🔍 Detection Format

### 🚨 Trigger
- Sentinel analytics rule creates an incident for a policy violation alert, for example a proxy or firewall log showing a blocked or flagged category.
- The analytics rule maps entities to the incident: user account, device, destination IP and destination domain.
- An automation rule runs this playbook when the incident is created, filtered by analytic rule name and severity.

### ⚙️ Logic Apps Steps
1. **Trigger:** "When Microsoft Sentinel incident creation rule was triggered" connector.
2. **Extract entities:** get incident details and list entities (account, host, IP address, URL or domain).
3. **Allowlist check:** look up the destination domain and IP in a Sentinel watchlist of approved destinations. If allowlisted, add a comment and close the incident as benign with a note.
4. **Enrichment:** call IP reputation and geolocation lookups for the destination IP, and a domain category lookup for the destination domain.
5. **Suspicious country check:** compare the geolocation country against a watchlist of expected business countries. Flag the incident if the country is not expected.
6. **Decision:** if reputation is clean and the country is expected, comment and lower severity for analyst review. If reputation is poor or the country is suspicious, continue to approval.
7. **Analyst approval:** send an approval request (for example Teams or email adaptive card) showing user, device, destination, reputation, country and the proposed block action.
8. **Block action:** if approved, block the destination IP or domain at the proxy or firewall through the approved connector or API, with a temporary expiry.
9. **Hunt:** run a KQL hunting query for other users or devices contacting the same destination in the last 7 days.
10. **Update incident:** add enrichment, approval result, block action and hunt results as incident comments, set severity and status, then close or leave open for analyst follow up.

### 🌍 Enrichment Details
- IP reputation: malicious score, known categories such as malware, phishing or command and control.
- Geolocation: country, city and ASN for the destination IP.
- Suspicious country check: country compared with the expected business country watchlist.
- Domain checks: category, age and whether the domain resolves to the same IP seen in the alert.

### ✅ Analyst Approval
- No block is applied without analyst approval in this design.
- The approval card shows the evidence first, so the analyst decides with context.
- If approval times out, the incident stays open and is escalated to the SOC queue.

### 🛡️ Block Action
- Block the destination domain or IP at the proxy or firewall.
- Use a temporary block with automatic expiry, so a mistake does not become permanent.
- Record the block reference ID in the incident comments.

### 🔎 Hunt Query Idea
Simulated example using a documentation IP range and an `.example` domain:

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

### 📝 Close or Update Incident
- Add a comment with enrichment results, country check outcome and reputation score.
- Add a comment with the approval decision and who approved it.
- Add a comment with the block action taken and its expiry time.
- Close as true positive if blocked, benign positive if allowlisted or approved business use, and leave open if approval is pending.

---

## 🔥 MITRE ATT&CK Mapping
- T1071 Application Layer Protocol
- T1105 Ingress Tool Transfer
- T1078 Valid Accounts (if the same account shows other suspicious activity)

---

## ⚠️ False Positives and Tuning
- VPN or proxy exit nodes can geolocate to an unexpected country. Tune with an allowlist of known corporate egress IPs.
- Content delivery networks can resolve one domain to IPs in many countries. Check the domain category before blocking.
- Travel and remote work can look like suspicious country access. Confirm with the user or manager before account action.
- Keep the expected country watchlist updated with real business locations.

---

## 🚨 Recommended Response
1. Confirm the destination is not business critical before blocking.
2. Check whether the user or device contacted the destination more than once.
3. Hunt for other users or devices with the same destination.
4. Isolate the device only if there are signs of malware or command and control traffic.
5. Document every automated and manual action in the incident.

---

## 🎯 Goal
To show safe SOAR automation in Microsoft Sentinel: enrichment first, analyst approval before impact, and a full audit trail on every incident.

---

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

---

> Turning logs into detections and detections into defense.
