<div align="center">

<img src="project-card-azure-honeypot.svg" alt="Project card: Wiped in 47 seconds. Azure honeypot incident response using Microsoft Defender, Microsoft Sentinel and KQL. Under 10 minutes to the first probe, about 5 days dwell time, 0 malware. Controlled honeypot with dummy data." width="100%">

</div>

# MySQL Ransom & Windows Credential Compromise on an Azure Honeypot

![Platform](https://img.shields.io/badge/Platform-Azure-5B2A86?style=flat-square&labelColor=0B0610)
![EDR](https://img.shields.io/badge/EDR-Microsoft%20Defender-5B2A86?style=flat-square&labelColor=0B0610)
![SIEM](https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-5B2A86?style=flat-square&labelColor=0B0610)
![Query](https://img.shields.io/badge/Query-KQL-5B2A86?style=flat-square&labelColor=0B0610)
![Severity](https://img.shields.io/badge/Severity-High-D1243F?style=flat-square&labelColor=0B0610)

**Report ID:** IR-2026-1217-01 · **Analyst:** Cai Spice · **Host:** CORP-WS01-JS13FE (20.119.162.11)

I exposed a deliberately weakened Windows VM running MySQL to the internet for five days and investigated everything that hit it, using Microsoft Defender Advanced Hunting, a custom MySQL audit table and Azure flow logs. All data on the host was dummy data. All times are UTC.

> **Exposed at 18:29. Probed at 18:39. Wiped and held for ransom at 20:17, in 47 seconds. Not discovered for 5 days.**

<img src="divider.svg" alt="" width="100%">

## By The Numbers

| | |
|---|---|
| **< 10 min** | From exposure to the first probe of MySQL |
| **1 h 48 m** | From exposure to every database being dropped |
| **47 s** | For the whole ransomware run: note, theft, deletion, log wipe, shutdown attempt |
| **30 Tables** | Copied in 36 seconds before deletion |
| **120+** | Successful remote `root` logins to MySQL from 21+ IPs |
| **403** | Failed Windows logins from 19 IPs (one tried 86 different usernames) |
| **8** | Successful Windows `administrator` logins from 4 IPs |
| **0** | Malware, exploits or persistence; every compromise used valid credentials |
| **~5 days** | Dwell time between destruction and detection |

<img src="divider.svg" alt="" width="100%">

## Setup

| Component | Configuration (Intentionally Weak) |
|---|---|
| Network | Azure NSG rule allowing all inbound traffic; Windows Firewall off |
| MySQL | `root@'%'` with password `root`, reachable on 3306 |
| Windows | Local `administrator` with password `password`; Guest enabled with no password |
| Data | `js_corp_fin` (planted fake finance data), plus the `sakila` and `world` sample databases |
| Telemetry | Defender for Endpoint, MySQL general log → `MySQLAudit_CL` through the Azure Monitor Agent, NSG flow logs → `NTANetAnalytics` |

<img src="divider.svg" alt="" width="100%">

## What Happened

```mermaid
flowchart LR
    A["18:29 VM exposed"] --> B["18:39 Subnet 64.89.163.0/24 probes 3306"]
    B --> C["20:16 64.89.163.165 logs in as root"]
    C --> D["20:17:01 Ransom note planted"]
    D --> E["20:17:04-40 SELECT * on all 30 tables"]
    E --> F["20:17:41 DROP DATABASE x4"]
    F --> G["20:17:44 Binary logs purged, root revoked, SHUTDOWN tried"]
    G --> H["15 return visits to re-plant the note"]
    H --> I["17 Dec 19:59 Ransom note found"]
    I --> J["20:12 Host isolated"]
```

**MySQL: automated extortion bot.** `64.89.163.165` failed one empty-password attempt, then logged in as `root`. Within 47 seconds it planted a ransom note, granted itself `CREATE`/`DROP`, read every table in all three databases, dropped them, recreated the note, ran `RESET MASTER` and `PURGE BINARY LOGS`, revoked `root@'%'`, and attempted `SHUTDOWN` plus a `JSON_SCHEMA_VALID` crash payload. The shutdown failed: MySQL connection IDs kept counting up. The same bot returned 15 times from the same /24 and from `36.255.97.0/24` to re-plant its note.

**Windows: credential compromise without follow-through.** From 15 Dec, `2.181.66.200` guessed the `administrator` password over SMB. Three more IPs then logged in, two of them with no failures first, which points to the credential being shared between attackers. Defender showed no process execution, no remote file access and no persistence, so the attackers only validated the credential.

### Key Timeline (UTC)

| Time | Event | Source |
|---|---|---|
| 12 Dec 18:29:41 | VM exposed through allow-all NSG rule | Analyst notes |
| 12 Dec 18:39:30 | First probe: 64.89.163.78 → 3306 | NTANetAnalytics |
| 12 Dec 20:16:10 | 64.89.163.165 logs in as `root` | MySQLAudit_CL |
| 12 Dec 20:17:01 | `RECOVER_YOUR_DATA` and ransom note created | MySQLAudit_CL |
| 12 Dec 20:17:41 | `DROP DATABASE` on all databases | MySQLAudit_CL |
| 12 Dec 20:17:44 | `RESET MASTER`, `PURGE BINARY LOGS`, `REVOKE` on root | MySQLAudit_CL |
| 15 Dec 18:24:35 | First Windows `administrator` logon (2.181.66.200, SMB) | DeviceLogonEvents |
| 16 Dec 17:45:32 | Last `administrator` logon (201.71.139.133, SMB) | DeviceLogonEvents |
| 17 Dec 19:59:53 | Ransom note confirmed | MySQLAudit_CL |
| 17 Dec 20:12:53 | Host isolated in Defender | MDE Action Center |

<img src="divider.svg" alt="" width="100%">

## Indicators of Compromise

| Type | Value |
|---|---|
| BTC address | `bc1qfd3xlyjtwjjzzk25d4nkatczx2hs03nsldx0fh` |
| Demand | 0.0177 BTC within 48 hours |
| Email | `ak+2cw3o@onionmail[.]org` |
| URL | `hxxps://is[.]gd/mysql43` |
| DATAID | `2CW3O` |
| Database/table | `RECOVER_YOUR_DATA` |
| Primary IP | `64.89.163.165` (campaign range `64.89.163.0/24`) |
| Related ranges | `36.255.97.0/24`, `45.153.34.81` |
| Windows logons | `2.181.66.200`, `74.50.91.170`, `182.72.94.54`, `201.71.139.133` |

<img src="divider.svg" alt="" width="100%">

## MITRE ATT&CK

| ID | Technique | Evidence |
|---|---|---|
| T1078 | Valid Accounts | MySQL `root` and Windows `administrator` logins |
| T1110.001 / .003 | Password Guessing / Spraying | 403 failed Windows logins |
| T1213 | Data from Information Repositories | `SELECT *` on all tables |
| T1485 | Data Destruction | `DROP DATABASE` |
| T1070 | Indicator Removal | Binary-log purge |
| T1531 | Account Access Removal | `REVOKE ALL … FROM root@'%'` |
| T1489 | Service Stop | `SHUTDOWN` (failed) |
| T1657 | Financial Theft | Bitcoin ransom note |

<img src="divider.svg" alt="" width="100%">

## Detection Rule

The data was destroyed within 2 hours of exposure but found 5 days later. This Sentinel rule, run every 5 minutes, would have fired at 20:17 on 12 Dec:

```kusto
MySQLAudit_CL
| where TimeGenerated > ago(5m)
| extend RawData = replace_string(RawData, "\t", " ")
| where RawData has_any ("DROP DATABASE", "RESET MASTER", "PURGE BINARY LOGS", "RECOVER_YOUR_DATA")
   or (RawData has "REVOKE" and RawData has "root")
| extend DeviceName = tostring(split(_ResourceId, "/")[-1]),
         ConnId = toint(extract(@"Z\s+(\d+)\s+", 1, RawData))
| project TimeGenerated, DeviceName, ConnId, RawData
```

<img src="divider.svg" alt="" width="100%">

## Lessons Learned

1. **Alert on destructive database statements in near real time.** Detection speed, not prevention, was the biggest gap.
2. **Never expose database or management ports.** Allow-list 3306, 3389 and 445, or use Azure Bastion with just-in-time access.
3. **No default credentials and no remote root.** Bind MySQL to localhost or a private subnet.
4. **Keep backups off the host.** The attacker purged the binary logs, so only an external backup allowed recovery.

<img src="divider.svg" alt="" width="100%">

## Response

The host was isolated in Defender, the NSG was locked down, the `administrator` account was deleted and Guest disabled, remote MySQL logon was disabled with a strong `root` password, the firewall was re-enabled, a full antivirus scan was run, and `js_corp_fin` was restored from backup. The honeypot was then decommissioned.

Full incident report: [IR-2026-1217-01](./IR-2026-1217-01.pdf)

> *This was a controlled honeypot holding dummy data. Do not reproduce this configuration on any system holding real data.*
