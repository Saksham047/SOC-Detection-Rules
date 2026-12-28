# 🌍 ArcSight Notes – Impossible Travel

## 📌 Rule Name
Impossible Travel Sign-In

---

## 🎯 Purpose
Detect successful sign-ins for the same user from different countries within 2 hours.

---

## 📥 Data Source
- Identity provider sign-in logs with user, source IP, city, country and result

---

## 🧠 Detection Logic

```text
First event:
  Authentication success
  loginAccount is not null
  source country is not null

Second event:
  Authentication success
  same loginAccount
  different source country
  within 2 hours after first event
```

ArcSight implementation notes:
- Use an active list keyed by loginAccount with country, source IP and timestamp.
- Expire active list entries after 2 hours.
- Alert when a new successful sign-in country differs from the active list country.
- Allowlist known VPN egress ranges.

---

## 🔥 MITRE ATT&CK Mapping
- T1078 Valid Accounts

---

## ⚠️ False Positives
- Corporate VPN exit nodes
- User travel
- Shared accounts
- Inaccurate IP geolocation
