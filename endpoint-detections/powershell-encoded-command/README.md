# ⚡ PowerShell Encoded Command Detection

## 📌 Overview
This detection identifies suspicious PowerShell execution using Base64 encoded payloads.

Attackers frequently use the `-EncodedCommand` parameter to obfuscate malicious PowerShell scripts and evade simple string based detection.

---

## 🎯 Detection Objective
Detect PowerShell executions where the command line contains:
- `-EncodedCommand`
- `-enc` followed by a long Base64 style value
- `FromBase64String`
- Download behaviour such as `DownloadString` or `DownloadFile`

---

## 🧠 Why This Matters
Encoded PowerShell commands are commonly used to:
- Download malware
- Execute fileless attacks
- Establish persistence
- Bypass simple string based detections

---

## 🔍 Detection Files
- [Microsoft Sentinel KQL](sentinel-query.kql)
- [ArcSight correlation rule](arcsight-rule.md)
- [Sample logs](sample-logs.txt)

---

## 🔥 MITRE ATT&CK Mapping
- T1059.001 PowerShell
- T1027 Obfuscated Files or Information
- T1105 Ingress Tool Transfer

---

## ⚠️ False Positives & Tuning
Possible false positives:
- Approved admin automation
- Software deployment scripts
- Monitoring agents using encoded commands

Mitigation:
- Allowlist trusted service accounts and deployment servers.
- Require a long Base64 style value after the encoded switch.
- Review parent process and network activity before closing.

---

## 🛡️ Recommended Response
- Decode the Base64 payload safely.
- Check parent process and user context.
- Review network connections and downloaded files.
- Hunt for the same command line across endpoints.
- Isolate the endpoint if malicious activity is confirmed.
