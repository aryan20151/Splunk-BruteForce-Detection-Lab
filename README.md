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
![Raw Events Search](https://github.com/aryan20151/Splunk-BruteForce-Detection-Lab/blob/main/screenshots/01-raw-events-search.png?raw=true)

### 2. Failed vs. Successful Logon Timeline (`4625` & `4624`)
![Timeline Analysis](https://github.com/aryan20151/Splunk-BruteForce-Detection-Lab/blob/main/screenshots/02-timeline-analysis.png?raw=true)

### 3. Scheduled Cron Alert Configuration
![Alert Configuration](https://github.com/aryan20151/Splunk-BruteForce-Detection-Lab/blob/main/screenshots/03-alert-config.png?raw=true)

### 4. Live Triggered Alerts Queue (`High` Severity)
![Triggered Alerts Queue](https://github.com/aryan20151/Splunk-BruteForce-Detection-Lab/blob/main/screenshots/04-triggered-alerts-queue.png?raw=true)

### 5. Triggered Alert Evidence Table
![Triggered Alert Evidence](https://github.com/aryan20151/Splunk-BruteForce-Detection-Lab/blob/main/screenshots/05-triggered-alert-evidence.png?raw=true)
