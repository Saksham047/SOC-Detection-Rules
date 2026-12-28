# 🛡️ SOC Detection Rules Lab

## 👋 Hi, I'm Saksham Dhawan
🔐 SOC Analyst focused on Detection Engineering across SIEM platforms like Microsoft Sentinel and ArcSight.

🎓 MSc Information and Cyber Security student at Royal Holloway, University of London, with a sandwich industrial placement year.

> Turning logs into detections and detections into defense.

---

## 📌 Overview
This repository contains a collection of real-world SIEM detection rules built for Security Operations Center (SOC) use cases.

The detections are designed using:
- Microsoft Sentinel (KQL)
- ArcSight (correlation logic)
- MITRE ATT&CK framework

Sample logs in this repository are simulated for learning and portfolio use. They contain no client data.

---

## 🎯 Objective
- Build practical detection engineering skills
- Simulate real-world attack scenarios
- Convert raw logs into actionable detections
- Create reusable and structured detection logic
- Balance detection accuracy with alert noise reduction

---

## 🧠 Detection Coverage

| Detection | Category | MITRE ATT&CK | Data Source | Sentinel | ArcSight |
|---|---|---|---|---|---|
| [Brute Force Detection](endpoint-detections/brute-force-detection/README.md) | Authentication | T1110 Brute Force | Windows Security Events 4625 and 4624 | ✅ | ✅ |
| [Suspicious Process Execution](endpoint-detections/suspicious-process-execution/README.md) | Endpoint | T1059, T1204, T1218 | Microsoft Defender DeviceProcessEvents | ✅ | ✅ |
| [PowerShell Encoded Command Detection](endpoint-detections/powershell-encoded-command/README.md) | Endpoint | T1059.001, T1027 | Microsoft Defender DeviceProcessEvents | ✅ | ✅ |
| [Impossible Travel Detection](identity-detections/impossible-travel/README.md) | Identity | T1078 Valid Accounts | Microsoft Entra ID SigninLogs | ✅ | 📝 Notes |
| [Policy Violation Response](soar-playbooks/policy-violation-response/README.md) | SOAR | T1071 Application Layer Protocol | SIEM alert, IP reputation and geolocation | 📝 Design | 📝 Design |

---

## 🛠️ Technologies & Tools
- SIEM: Microsoft Sentinel, ArcSight
- Query Language: KQL (Kusto Query Language)
- Logs: Windows Event Logs, Microsoft Defender telemetry, Microsoft Entra ID sign-in logs
- Concepts: Detection Engineering, Log Analysis, MITRE ATT&CK, SOAR

---

## 🔍 Detection Format

Each detection includes:
- Overview
- Why this detection triggers
- Detection logic
- Sample logs
- MITRE ATT&CK mapping
- False positives and tuning
- Recommended response

---

## 🗂️ Repository Structure

```text
endpoint-detections/
identity-detections/
soar-playbooks/
```

---

## 🚧 Roadmap
- Ransomware activity detection
- Privilege escalation detection
- Registry persistence detection
- Account misuse detection
- IOC based detection
- Cloud detections
- Network detections

---

## 🎯 Goal
To become a Detection Engineer capable of building real-world security detections across endpoint, identity and cloud environments.

---

## 📫 Connect with me
https://www.linkedin.com/in/saksham-dhawan-797518200/

---

## 📄 Licence
MIT. See [LICENSE](LICENSE).
