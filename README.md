# Windows Brute-Force Detection & Triage Lab (Splunk SIEM)

## Overview
End-to-end SOC Tier 1 detection engineering lab simulating a local Windows brute-force attack, ingesting Windows Security Event Logs into Splunk Enterprise, building a scheduled SPL detection rule, and triaging the live triggered alert.

## Architecture & Environment
- **Host:** Windows 11 (`DESKTOP-EFI25E3`)
- **SIEM:** Splunk Enterprise (Local Event Log Ingestion)
- **Log Source:** `WinEventLog:Security` (`index=main`)
- **MITRE ATT&CK Mapping:** `T1110.001` – Brute Force: Password Guessing (Credential Access)

## Detection Logic (SPL)
Triggers a **High** severity alert when any single user account records **5 or more failed logon attempts (`EventCode=4625`)** within a **5-minute window**:

```spl
index=main EventCode=4625 
| eval Target_User=mvindex(Account_Name, 1) 
| bucket _time span=5m 
| stats count as Failed_Attempts, values(Source_Network_Address) as Source_IP by _time, Target_User 
| where Failed_Attempts >= 5
```

## Proof of Execution

### 1. Windows Security Log Ingestion (`EventCode=4625`)
<img width="1911" height="912" alt="01-raw-events-search" src="https://github.com/user-attachments/assets/36e43e13-94cf-45f4-b2f9-a9854d46ed36" />


### 2. Failed vs. Successful Logon Timeline (`4625` & `4624`)
<img width="1775" height="817" alt="02-timeline-analysis" src="https://github.com/user-attachments/assets/4a130ac1-a7bd-4ddf-8283-c4b4aa413b09" />


### 3. Scheduled Cron Alert Configuration
<img width="1367" height="182" alt="03-alert-config" src="https://github.com/user-attachments/assets/f17e3673-52ba-4b6e-a18e-1980c4d610df" />


### 4. Live Triggered Alerts Queue (`High` Severity)
<img width="1917" height="215" alt="04-triggered-alerts-queue" src="https://github.com/user-attachments/assets/ecafed76-3452-4e86-be4d-852b8b401b33" />


### 5. Triggered Alert Evidence Table
<img width="1917" height="742" alt="05-triggered-alert-evidence" src="https://github.com/user-attachments/assets/d8032175-0322-4bc3-855e-fddc93ca884f" />
