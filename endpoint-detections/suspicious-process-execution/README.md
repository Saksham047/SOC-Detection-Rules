# 🖥️ Suspicious Process Execution Detection

## 🧠 Overview
This rule detects suspicious execution of commonly abused Windows native binaries, known as LOLBins, combined with malicious command line activity and user driven parent processes.

These patterns are often associated with phishing based initial access and script based attacks.

---

## 🎯 Detection Logic
The rule triggers when:
- A known LOLBin is executed.
- The command line shows web, script or payload activity.
- The process is initiated by Office or scripting engines.

---

## 🚨 Suspicious Processes Monitored
- mshta.exe
- regsvr32.exe
- wmic.exe
- bitsadmin.exe
- msbuild.exe
- installutil.exe

---

## ⚠️ Suspicious Behaviors
- Web based execution using http or https
- Script execution using javascript or vbscript
- File payload indicators such as .dll, .xml and .csproj
- Download activity patterns

---

## 👨‍💻 Parent Process Context
High risk if initiated by:
- winword.exe
- excel.exe
- outlook.exe
- wscript.exe
- cscript.exe

---

## 🔍 Detection Files
- [Microsoft Sentinel KQL](sentinel-query.kql)
- [ArcSight correlation rule](arcsight-rule.md)
- [Sample logs](sample-logs.txt)

---

## 🔥 MITRE ATT&CK Mapping
- T1059 Command and Scripting Interpreter
- T1204 User Execution
- T1218 Signed Binary Proxy Execution

---

## ⚠️ False Positives & Tuning
Possible false positives:
- IT automation scripts
- Admin deployment tools
- Internal system update processes

Mitigation:
- Allowlist trusted service accounts.
- Exclude known automation servers.
- Apply path based exclusions for trusted directories.
- Review parent process and command line before closing as benign.

---

## 🛡️ Response Actions
- Investigate parent process origin.
- Validate user activity legitimacy.
- Check network connections from the endpoint.
- Review recent email and download activity.
- Isolate the endpoint if malicious execution is confirmed.

---

## 📌 Author Notes
This rule is designed for SOC level detection engineering practice and focuses on balancing detection accuracy with noise reduction.
