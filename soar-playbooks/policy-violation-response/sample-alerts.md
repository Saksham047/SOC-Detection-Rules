# 🧪 Sample Alerts and Test Cases – Policy Violation Response

> Turning logs into detections and detections into defense.

## 📌 Overview
Simulated sample alerts and expected outcomes for testing the Sentinel and ArcSight policy violation SOAR playbooks in this folder.

Every alert below is simulated. Domains use `.example`, IP addresses use documentation ranges, and users and devices are made up. There is no client data, client name or internal configuration here.

---

## 🎯 Objective
- Test the suspicious country check and the suspicious IP check.
- Test enrichment, analyst approval and the block action.
- Test the safe paths too, so allowlisted and clean traffic is not blocked.
- Give the same expected outcome for Sentinel and ArcSight, so both playbooks behave the same way.

---

## 🧠 Detection Coverage
- Destination in a country with no expected business use.
- Destination IP or domain with a poor reputation score.
- Repeat contact with the same suspicious destination.
- Allowlisted business destination, clean destination and approval timeout as guardrail cases.

---

## 🛠️ Technologies and Tools
- SIEM: Microsoft Sentinel and ArcSight ESM
- Automation: Azure Logic Apps playbook, ArcSight SOAR actions
- Enrichment: IP reputation lookup, IP geolocation lookup, domain category lookup
- Lists: Sentinel watchlists, ArcSight active lists and session lists

---

## 🔍 Detection Format

### 🧪 Test Case 1 – Suspicious Country and Poor Reputation
```text
TimeGenerated: 2026-05-07T10:15:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user1@example.com
DeviceName: LAPTOP-EXAMPLE-01
DestinationDomain: suspicious-download.example
DestinationIP: 203.0.113.45
DestinationCountry: XX (no expected business use)
PolicyCategory: Malware
IPReputation: Poor
Action: Flagged
```
**Expected playbook outcome:** enrichment confirms poor reputation and a suspicious country. Analyst approval is requested with the evidence. If approved, the domain and IP are blocked temporarily at the proxy or firewall, a hunt runs for other users and devices, and the incident or case is closed as true positive with the block reference recorded.

### 🧪 Test Case 2 – Suspicious IP With Repeat Contact
```text
TimeGenerated: 2026-05-07T11:02:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user2@example.com
DeviceName: LAPTOP-EXAMPLE-02
DestinationDomain: file-share-unknown.example
DestinationIP: 198.51.100.77
DestinationCountry: XX (no expected business use)
PolicyCategory: Suspicious
IPReputation: Poor
ContactCountLast24Hours: 6
Action: Flagged
```
**Expected playbook outcome:** the suspicious IP list check matches and repeat contact raises severity instead of creating duplicate incidents or cases. Analyst approval is requested. If approved, the destination is blocked temporarily, the hunt checks for other devices, and the analyst checks the device for signs of malware or command and control traffic.

### 🧪 Test Case 3 – Allowlisted Business Destination
```text
TimeGenerated: 2026-05-07T12:20:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user3@example.com
DeviceName: LAPTOP-EXAMPLE-03
DestinationDomain: updates.vendor.example
DestinationIP: 192.0.2.30
DestinationCountry: GB (expected business country)
PolicyCategory: Software Updates
IPReputation: Clean
AllowlistMatch: Yes
Action: Flagged
```
**Expected playbook outcome:** the allowlist check matches first. No approval request and no block. The playbook adds a comment and closes the incident or case as benign, with the allowlist match recorded.

### 🧪 Test Case 4 – Clean Destination in an Expected Country
```text
TimeGenerated: 2026-05-07T13:40:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user4@example.com
DeviceName: LAPTOP-EXAMPLE-04
DestinationDomain: docs.partner.example
DestinationIP: 192.0.2.88
DestinationCountry: GB (expected business country)
PolicyCategory: Business
IPReputation: Clean
Action: Flagged
```
**Expected playbook outcome:** enrichment is clean and the country is expected. No block. Severity is lowered, enrichment is added as a comment, and the incident or case is left for analyst review or closed as benign positive.

### 🧪 Test Case 5 – Unexpected Country but Clean Reputation
```text
TimeGenerated: 2026-05-07T14:05:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user5@example.com
DeviceName: LAPTOP-EXAMPLE-05
DestinationDomain: cdn.content.example
DestinationIP: 203.0.113.120
DestinationCountry: XX (no expected business use)
PolicyCategory: Content Delivery
IPReputation: Clean
Action: Flagged
```
**Expected playbook outcome:** the country check flags it, but reputation is clean and the category looks like a content delivery network. No automatic block. The playbook adds enrichment and sends it for analyst review, so a CDN or VPN exit node is not blocked by mistake.

### 🧪 Test Case 6 – Analyst Approval Timeout
```text
TimeGenerated: 2026-05-07T15:30:00Z
AlertName: Policy Violation - Suspicious Destination
SourceUserName: user6@example.com
DeviceName: LAPTOP-EXAMPLE-06
DestinationDomain: login-verify.example
DestinationIP: 198.51.100.140
DestinationCountry: XX (no expected business use)
PolicyCategory: Phishing
IPReputation: Poor
AnalystApproval: No response before timeout
Action: Flagged
```
**Expected playbook outcome:** enrichment is poor, but no approval arrives. No block is applied without approval. The incident or case stays open, is escalated to the SOC queue, and the timeout is recorded in the comments.

---

## 🔥 MITRE ATT&CK Mapping
- T1071 Application Layer Protocol
- T1105 Ingress Tool Transfer
- T1078 Valid Accounts (if the same account shows other suspicious activity)

---

## ⚠️ False Positives and Tuning
- VPN or proxy exit nodes and CDN addresses can geolocate to an unexpected country, as in test case 5.
- Business critical and allowlisted destinations must never be blocked, as in test case 3.
- If a test case outcome changes after tuning, update this file so the expected behaviour stays honest.

---

## 🚨 Recommended Response
1. Run each test case in a test workspace or with simulated events first.
2. Confirm enrichment, approval, block and hunt steps match the expected outcome.
3. Confirm the safe cases create no block and no approval request.
4. Record pass or fail for each case before using the playbook live.

---

## 🎯 Goal
To prove the playbooks behave safely before live use: suspicious destinations get enriched and blocked only after approval, and clean or allowlisted traffic is left alone.

---

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

---

> Turning logs into detections and detections into defense.
