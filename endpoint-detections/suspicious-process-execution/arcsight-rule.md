# 🖥️ ArcSight Correlation Rule – Suspicious Process Execution

## 📌 Rule Name
Suspicious Execution of LOLBins with Malicious Behavior

---

## 🎯 Purpose
Detect execution of commonly abused Windows binaries with suspicious command line arguments and user driven parent processes, often indicative of phishing or initial access attacks.

---

## 📥 Data Source
- Endpoint process events from Windows logs, Sysmon or EDR feed

---

## 🧠 Detection Logic

Trigger an alert when all three conditions match.

### Child Process
```text
processName IN (
  "mshta.exe",
  "regsvr32.exe",
  "wmic.exe",
  "bitsadmin.exe",
  "msbuild.exe",
  "installutil.exe"
)
```

### Suspicious Command Line
```text
commandLine CONTAINS "http://"
OR commandLine CONTAINS "https://"
OR commandLine CONTAINS "javascript"
OR commandLine CONTAINS "vbscript"
OR commandLine CONTAINS "DownloadFile"
OR commandLine CONTAINS "/transfer"
OR commandLine CONTAINS ".xml"
OR commandLine CONTAINS ".csproj"
OR commandLine CONTAINS ".dll"
```

### Parent Process
```text
parentProcessName IN (
  "winword.exe",
  "excel.exe",
  "outlook.exe",
  "wscript.exe",
  "cscript.exe"
)
```

---

## 🔗 Correlation Condition

```text
deviceEventClassId = "Process Creation"
AND child process matches LOLBin list
AND command line matches suspicious pattern list
AND parent process matches Office or script parent list
```

---

## 🔥 MITRE ATT&CK Mapping
- T1059 Command and Scripting Interpreter
- T1204 User Execution
- T1218 Signed Binary Proxy Execution

---

## ⚠️ False Positives
- IT automation scripts
- Admin deployment tools
- Internal system update processes

---

## 🛡️ Recommended Response
- Investigate parent process origin.
- Validate user activity.
- Check endpoint network connections.
- Review recent email and download activity.

---

## 📌 Notes
ArcSight correlation rules rely on event matching conditions rather than query based filtering like KQL. This rule replicates the same detection logic in enterprise SIEM format.
