# 🔐 Brute Force Detection

## 📌 Overview
This detection identifies multiple failed login attempts from the same account and source IP, followed by a successful login within a short time window.

This pattern can indicate password guessing, credential stuffing or a successful brute force attack.

---

## 🎯 Why This Detection Triggers
- Multiple failed logins show repeated authentication attempts.
- A successful login after those failures increases the chance of account compromise.
- Correlating account, source IP and time reduces noise from isolated password mistakes.

---

## 📥 Log Source
- Windows Security Events
  - Event ID 4625: Failed login
  - Event ID 4624: Successful login

---

## 🧠 Detection Logic
1. Count failed logins by account and source IP within 2 minutes.
2. Trigger the failed login stage when the count reaches 5.
3. Look for a successful login from the same account and source IP within 30 minutes after the failed login window.
4. Raise a high severity alert for investigation.

---

## 🔍 Detection Files
- [Microsoft Sentinel KQL](sentinel-query.kql)
- [ArcSight correlation rule](arcsight-rule.md)
- [Sample logs](sample-logs.txt)

---

## 🔥 MITRE ATT&CK Mapping
- T1110 Brute Force
- T1078 Valid Accounts

---

## ⚠️ False Positives & Tuning
- User entering an incorrect password repeatedly
- Expired credentials
- VPN or IP switching
- Automated scripts or health checks
- Shared service accounts

Tuning ideas:
- Increase the threshold for noisy service accounts.
- Exclude approved vulnerability scanners.
- Baseline normal failed login volume by account type.
- Alert separately on failed attempts only at medium severity.

### Practical tuning notes
- Review seven days of alerts before changing the threshold. Note the account type, source IP and whether a successful login followed.
- Keep allowlist entries narrow: one account, one source IP and one computer where possible. Add an owner and an expiry date so old exceptions are reviewed instead of staying forever.
- Do not allowlist a whole subnet only because one scanner is noisy. A broad exception can hide real password guessing from another host in that range.
- Treat a successful login after failures as higher priority when the source is external, the account is privileged, or the logon type is unusual for that user.
- If a service account keeps failing after a password change, fix the stored credential first. Raising the threshold alone hides a broken service and weakens the detection.

---

## 🛡️ Recommended Response
- Validate whether the successful login was expected.
- Check source IP reputation and geolocation.
- Review account activity after the successful login.
- Force password reset if compromise is suspected.
- Block the source IP if it is external and malicious.
- Investigate for lateral movement.
