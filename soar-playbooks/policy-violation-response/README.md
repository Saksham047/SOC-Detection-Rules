# 🤖 SOAR Playbook – Policy Violation Response

## 📌 Overview
This playbook design shows automated enrichment and response for policy violation alerts involving suspicious destinations.

It is a sanitised design based on SOC automation experience. It contains no client data, client names or internal configuration.

---

## 🎯 Objective
- Reduce repetitive analyst checks.
- Enrich alerts with geolocation and IP reputation.
- Block clearly malicious destinations faster.
- Keep human approval for higher impact actions.

---

## 🧠 Playbook Flow

1. Receive SIEM policy violation alert.
2. Extract user, device, destination domain, destination IP and timestamp.
3. Check destination against allowlist.
4. Enrich with IP reputation, geolocation, domain age and category.
5. If destination is known malicious, create high severity incident.
6. Request analyst approval before blocking where policy requires approval.
7. Block destination at proxy or firewall if approved.
8. Hunt for other users or devices contacting the same destination.
9. Add enrichment, action taken and timeline to the incident.
10. Notify SOC team with summary and next steps.

---

## 🔍 Inputs
- Alert ID
- User account
- Device name
- Destination domain
- Destination IP
- Timestamp
- Policy category

---

## 🛡️ Guardrails
- Do not auto block business critical domains.
- Do not lock user accounts without analyst approval.
- Keep audit logs for every automated action.
- Expire temporary blocks automatically.
- Review false positives weekly and tune allowlists.

---

## 🔥 MITRE ATT&CK Mapping
- T1071 Application Layer Protocol
- T1105 Ingress Tool Transfer

---

## 📌 Author Notes
This playbook focuses on safe automation. Enrichment is automated first, blocking follows policy and analyst approval, and every action is documented for incident review.
