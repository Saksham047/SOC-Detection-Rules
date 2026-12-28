# 🔐 ArcSight Correlation Rule – Brute Force Detection

## 📌 Rule Name
Brute Force Login Attempt Detection

---

## 🎯 Use Case
Detect brute force attempts using multiple failed logins, and identify possible compromise when followed by a successful login.

---

## 📥 Log Source
- Windows Security Events
  - Event ID 4625: Failed login
  - Event ID 4624: Successful login

---

## ⚙️ Rule Type
Threshold based correlation rule with active list

---

## 🟡 Stage 1: Failed Login Detection

```text
deviceEventClassId = "4625"
AND Attacker Address IS NOT NULL
AND loginAccount IS NOT NULL
```

Aggregation:
- Count >= 5
- Group by Attacker Address and loginAccount
- Within 2 minutes

Action:
- Add Attacker Address and loginAccount to active list `Suspicious_Auth_Activity`
- Active list expiry: 30 minutes

---

## 🔴 Stage 2: Suspicious Successful Login

```text
Category Behavior = /Authentication/Verify
AND Category Outcome = /Success
AND Attacker Address IS NOT NULL
AND Target Address IS NOT NULL
AND loginAccount != "Unknown user"
AND Type IN (Base, Aggregated)
AND InActiveList("/All Lists/Suspicious_Auth_Activity")
```

---

## 🧠 Correlation Logic
IF the source IP and account are present in the active list
AND a successful login occurs within 30 minutes
THEN trigger a high severity alert.

---

## 🚨 Alert Details
- Medium severity: Multiple failed attempts only
- High severity: Failed attempts followed by successful login
- Category: Authentication Attack
- MITRE ATT&CK: T1110 Brute Force

---

## ⚠️ False Positives
- User entering an incorrect password repeatedly
- Expired credentials
- VPN or IP switching
- Automated scripts or health checks

---

## 🛠️ Recommended Response
- Validate the successful login with the user.
- Check source IP reputation and geolocation.
- Force password reset if compromise is suspected.
- Block the source IP if external and malicious.
- Investigate account activity and lateral movement.

---

## 📌 Notes
- Threshold: 5 attempts within 2 minutes.
- Tune the threshold against baseline behaviour before production use.
