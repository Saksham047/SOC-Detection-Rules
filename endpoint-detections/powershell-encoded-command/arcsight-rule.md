# ⚡ ArcSight Correlation Rule – PowerShell Encoded Command

## 📌 Rule Name
PowerShell Encoded Command Execution

---

## 🎯 Purpose
Detect PowerShell execution using encoded payloads or download behaviour commonly seen in fileless attacks.

---

## 📥 Data Source
- Endpoint process events from Windows logs, Sysmon or EDR feed

---

## 🧠 Detection Logic

```text
processName IN ("powershell.exe", "pwsh.exe")
AND (
    commandLine MATCHES encoded command switch with long Base64 value
    OR commandLine CONTAINS "FromBase64String"
    OR commandLine CONTAINS "DownloadString"
    OR commandLine CONTAINS "DownloadFile"
)
```

Encoded switch pattern:

```text
(?i)(^|\s)-(enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}
```

---

## 🔥 MITRE ATT&CK Mapping
- T1059.001 PowerShell
- T1027 Obfuscated Files or Information
- T1105 Ingress Tool Transfer

---

## ⚠️ False Positives
- Approved admin automation
- Software deployment scripts
- Monitoring agents

---

## 🛡️ Recommended Response
- Decode the payload safely.
- Check parent process and user context.
- Review network connections and downloaded files.
- Hunt for the same command line across endpoints.
