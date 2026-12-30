# 🤖 SOAR Playbook – Policy Violation Response (ArcSight)

> Turning logs into detections and detections into defense.

## 📌 Overview
This playbook design shows how an ArcSight correlation event for a policy violation involving a suspicious country or IP can be enriched and responded to, with the case kept updated at every step.

It is a sanitised design based on SOC automation experience. It contains no client data, client names or internal configuration. All domains and IP addresses shown are simulated examples.

---

## 🎯 Objective
- Reduce repetitive analyst checks on policy violation cases.
- Enrich every case with IP reputation, geolocation and a suspicious country check.
- Keep analyst approval before any blocking action.
- Track repeat contact with the same suspicious destination.
- Update the case with a clear audit trail.

---

## 🧠 Detection Coverage
- Policy violation events where the destination IP geolocates to a country with no expected business use.
- Policy violation events where the destination IP or domain has a poor reputation score.
- Repeated contact with the same suspicious destination from one user or device.

---

## 🛠️ Technologies and Tools
- SIEM: ArcSight ESM (correlation rules, active lists, session lists, cases)
- Automation: ArcSight SOAR actions or an approved external automation tool
- Enrichment: IP reputation lookup, IP geolocation lookup, domain category lookup
- Response: proxy or firewall block action through an approved connector or API

---

## 🔍 Detection Format

### 🚨 Correlation Rule Trigger
- A correlation rule fires on a policy violation event, for example a proxy or firewall event with a blocked or flagged category.
- Rule conditions check the destination against the suspicious country and suspicious IP active lists (see below).
- The rule creates a correlation event and a case, carrying source user, source device, destination IP, destination domain and event time.
- Severity is raised when the destination is on a suspicious list and the same user or device has repeated contact in the session list window.

### 📋 Active List and Session List Checks
- **Suspicious country active list:** countries with no expected business use. The destination IP country field is checked against this list.
- **Suspicious IP active list:** known poor reputation IPs and ranges, refreshed from an approved threat intelligence feed.
- **Allowlist active list:** approved business domains and IPs. A match here stops the playbook and the case is closed as benign with a note.
- **Session list:** tracks user, device and destination pairs over a rolling window, so repeat contact raises severity instead of creating duplicate cases.

### ⚙️ Playbook Steps
1. **Trigger:** correlation rule creates the case from the policy violation event.
2. **Extract fields:** source user, source device, destination IP, destination domain, category and event time.
3. **Allowlist check:** look up the destination in the allowlist active list. If allowlisted, add a case comment and close as benign.
4. **List checks:** check destination country against the suspicious country active list and destination IP against the suspicious IP active list.
5. **Enrichment:** call IP reputation and geolocation lookups for the destination IP, and a domain category lookup for the destination domain.
6. **Decision:** if reputation is clean and the country is expected, comment on the case and lower severity for analyst review. If reputation is poor or the country is suspicious, continue to approval.
7. **Analyst approval:** notify the analyst with user, device, destination, reputation, country and the proposed block action. Wait for approval on the case.
8. **Block action:** if approved, block the destination IP or domain at the proxy or firewall through the approved connector or API, with a temporary expiry.
9. **Case update:** add enrichment, approval result, block action and session list history to the case, set severity and status, then close or leave open for analyst follow up.

### 🌍 Enrichment Details
- IP reputation: malicious score, known categories such as malware, phishing or command and control.
- Geolocation: country, city and ASN for the destination IP.
- Suspicious country check: country compared with the suspicious country active list.
- Domain checks: category, age and whether the domain resolves to the same IP seen in the event.

Simulated example values only: destination `suspicious-download.example`, destination IP `203.0.113.45` (documentation range).

### ✅ Analyst Approval
- No block is applied without analyst approval in this design.
- The approval request shows the evidence first, so the analyst decides with context.
- If approval times out, the case stays open and is escalated to the SOC queue.

### 🛡️ Block Action
- Block the destination domain or IP at the proxy or firewall.
- Use a temporary block with automatic expiry, so a mistake does not become permanent.
- Record the block reference ID in the case notes.

### 📝 Case Update
- Add a case note with enrichment results, country check outcome and reputation score.
- Add a case note with the approval decision and who approved it.
- Add a case note with the block action taken and its expiry time.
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
- Keep the suspicious country and allowlist active lists updated with real business locations, and expire stale entries.

---

## 🚨 Recommended Response
1. Confirm the destination is not business critical before blocking.
2. Check the session list for repeat contact from the same user or device.
3. Search for other users or devices with the same destination.
4. Isolate the device only if there are signs of malware or command and control traffic.
5. Document every automated and manual action in the case.

---

## 🎯 Goal
To show safe SOAR automation in ArcSight: correlation rule trigger, active list and session list checks, enrichment first, analyst approval before impact, and a full audit trail on every case.

---

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

---

> Turning logs into detections and detections into defense.
