# 🌍 Impossible Travel Detection

## 📌 Overview
This detection identifies successful sign-ins for the same user from different countries within a short time window.

This behaviour can indicate compromised credentials, session hijacking or unauthorised access from another region.

---

## 🎯 Why This Detection Triggers
- A user cannot physically travel between distant countries within minutes.
- Credential leakage can allow attackers to sign in from another country.
- VPN and proxy use can also create this pattern, so context is important.

---

## 📥 Log Source
- Microsoft Entra ID SigninLogs
- Successful sign-ins only

---

## 🧠 Detection Logic
1. Collect successful sign-ins with user, IP address, city and country.
2. Compare sign-ins for the same user within 2 hours.
3. Alert when the country changes within that window.
4. Review VPN, travel and device context before escalation.

---

## 🔍 Detection Files
- [Microsoft Sentinel KQL](sentinel-query.kql)
- [ArcSight notes](arcsight-rule.md)
- [Sample logs](sample-logs.txt)

---

## 🔥 MITRE ATT&CK Mapping
- T1078 Valid Accounts

---

## ⚠️ False Positives & Tuning
- Corporate VPN exit nodes in another country
- User travelling with mobile hotspot or roaming
- Shared accounts
- Inaccurate IP geolocation

Mitigation:
- Allowlist known VPN egress ranges.
- Add device compliance and risk level context.
- Increase severity when the sign-in is high risk or from an unknown device.

---

## 🛡️ Recommended Response
- Validate travel and VPN use with the user.
- Review sign-in risk, device and application accessed.
- Revoke sessions if compromise is suspected.
- Force password reset and MFA re-registration where needed.
- Hunt for mailbox rules, downloads and privilege changes.
