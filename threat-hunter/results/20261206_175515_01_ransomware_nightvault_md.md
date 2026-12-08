# Threat Analysis: 01_ransomware_nightvault.md

*Input type:* report  
*Model:* claude-sonnet-5-5

## Summary
GLASS ORCHID, a financially motivated ransomware affiliate, exploited an unpatched Fortinet SSL-VPN (CVE-2026-21762) to breach a regional healthcare provider in October 2026. They used Cobalt Strike, Mimikatz and AdFind, moved laterally via RDP and PsExec, exfiltrated about 480 GB to MEGA with rclone, then deployed NightVault ransomware to 340 Windows servers after disabling defenses and deleting backups.

## Threat actors
- **GLASS ORCHID**: Financially motivated ransomware affiliate that conducted the NightVault intrusion.

## Malware
- **NightVault**: Ransomware encryptor (nv.exe) that appends .nvault and drops README_NIGHTVAULT.txt.
- **Cobalt Strike Beacon**: Beacon implant (svchost32.exe) downloaded via PowerShell for C2 and persistence.

## Tools
- **Mimikatz**: Credential dumping tool (m.exe) run on a domain controller.
- **AdFind**: Used to enumerate Active Directory computers.
- **PsExec**: Used to push the ransomware binary to remote hosts via ADMIN$.
- **rclone**: Used to exfiltrate data to MEGA cloud storage.
- **7-Zip**: Used to archive staged data.
- **RDP**: Used for lateral movement with a compromised domain admin account.
- **comsvcs.dll MiniDump**: Living-off-the-land LSASS memory dump via rundll32.
- **nltest**: Used to enumerate domain trusts.
- **wevtutil**: Used to clear the Security event log.
- **vssadmin**: Used to delete volume shadow copies.

## Indicators of compromise

| Type | Value | Context | Source |
|---|---|---|---|
| ipv4 | `198.51.100.23` | Resolved IP of C2 domain | regex, llm |
| ipv4 | `203.0.113.45` | Source of VPN exploitation | regex, llm |
| ipv4 | `203.0.113.77` | Backup C2 on port 8443 | regex, llm |
| domain | `update-cdn-microsoft.com` | Cobalt Strike C2 / payload host | regex, llm |
| url | `https://update-cdn-microsoft.com/api/v2/sync` | Beacon download URL | regex, llm |
| md5 | `a781bc531efd451225738a58a4264015` | Mimikatz m.exe | regex, llm |
| sha256 | `74986aaa7880d12802a9dcf60e3bd95667d9dfecdb03d807c6e27d0beb5c053b` | Cobalt Strike Beacon svchost32.exe | regex, llm |
| sha256 | `7e3b3bf8e6e0fad2ebc774464e14418a1fc716aa72b49779d0e2788352c9c0d1` | NightVault encryptor nv.exe | regex, llm |
| sha256 | `a5cf8cd404f8cafa8f546b7dcec97cd2b79318f88e8e606baaadb29f9b4ada21` | rclone.exe used for exfiltration | regex, llm |
| email | `recovery@nightvault-support.top` | Ransom negotiation contact | regex, llm |
| cve | `CVE-2026-21762` | Fortinet SSL-VPN vulnerability used for initial access | regex, llm |
| file_path | `C:\PerfLogs\1` | Data staging directory | regex, llm |
| file_path | `C:\ProgramData\Microsoft\svchost32.exe` | Beacon drop location | regex, llm |
| file_path | `C:\Windows\System32\comsvcs.dll` |  | regex |
| file_name | `adfind.exe` |  | regex |
| file_name | `m.exe` |  | regex |
| file_name | `nv.exe` |  | regex |
| file_name | `powershell.exe` |  | regex |
| file_name | `rclone.exe` |  | regex |
| file_name | `README_NIGHTVAULT.txt` | Ransom note | llm |
| file_name | `rundll32.exe` |  | regex |
| file_name | `svchost32.exe` |  | regex |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate` | Persistence Run key | regex, llm |
| other | `.nvault` | Encrypted file extension | llm |
| other | `MicrosoftEdgeUpdateCore` | Scheduled task name for persistence | llm |

## Attacker behaviours

- Exploited unpatched Fortinet SSL-VPN appliance for initial access *(observed)*: "exploited CVE-2026-21762 on the internet-facing VPN appliance from 203.0.113.45"
- Authenticated with a harvested service account *(observed)*: "authenticated using a harvested service account"
- Ran obfuscated PowerShell to download Cobalt Strike Beacon *(observed)*: "powershell.exe -nop -w hidden -enc ..."
- Persisted via scheduled task and Run key masquerading as Edge update, with beacon named svchost32.exe *(observed)*: "persisted through a scheduled task named "MicrosoftEdgeUpdateCore""
- Dumped LSASS memory via comsvcs.dll and ran Mimikatz *(observed)*: "dumped LSASS memory using rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump"
- Enumerated AD computers, domain trusts and Domain Admins *(observed)*: "adfind.exe -f objectcategory=computer"
- Lateral movement via RDP and PsExec over ADMIN$ *(observed)*: "used PsExec to push the ransomware binary to remote hosts via the ADMIN$ share"
- HTTPS C2 with backup C2 on port 8443 *(observed)*: "Beacon traffic used HTTPS to update-cdn-microsoft[.]com"
- Staged data in 7-Zip archives and exfiltrated to MEGA with rclone *(observed)*: "exfiltrated to MEGA cloud storage using rclone"
- Disabled Defender via GPO, cleared Security log, deleted shadow copies *(observed)*: "disabled Microsoft Defender via Group Policy, cleared the Security event log"
- Deployed NightVault ransomware to encrypt servers *(observed)*: "The NightVault encryptor (nv.exe) appended the extension `.nvault`"

## MITRE ATT&CK mapping

### Initial Access
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Used harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application (high, observed): Exploited Fortinet SSL-VPN

### Execution
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1059.001](https://attack.mitre.org/techniques/T1059/001/) Command and Scripting Interpreter: PowerShell (high, observed): Obfuscated PowerShell download
- [T1569.002](https://attack.mitre.org/techniques/T1569/002/) System Services: Service Execution (medium, inferred): PsExec remote execution

### Persistence
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Used harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (high, observed): Run key persistence

### Privilege Escalation
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Used harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1484.001](https://attack.mitre.org/techniques/T1484/001/) Domain or Tenant Policy Modification: Group Policy Modification (medium, observed): Defender disabled via GPO
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (high, observed): Run key persistence

### Stealth
- [T1027.010](https://attack.mitre.org/techniques/T1027/010/) Obfuscated Files or Information: Command Obfuscation (medium, observed): Encoded PowerShell command
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location (medium, inferred): Beacon and persistence named after legitimate Windows/Microsoft components
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Used harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1218.011](https://attack.mitre.org/techniques/T1218/011/) System Binary Proxy Execution: Rundll32 (high, observed): rundll32 comsvcs MiniDump

### Defense Impairment
- [T1484.001](https://attack.mitre.org/techniques/T1484/001/) Domain or Tenant Policy Modification: Group Policy Modification (medium, observed): Defender disabled via GPO
- [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools (high, observed): Disabled Microsoft Defender
- [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Disable or Modify Tools: Clear Windows Event Logs (high, observed): Cleared Security log

### Credential Access
- [T1003.001](https://attack.mitre.org/techniques/T1003/001/) OS Credential Dumping: LSASS Memory (high, observed): LSASS dump

### Discovery
- [T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery (high, observed): AdFind computer enumeration
- [T1069.002](https://attack.mitre.org/techniques/T1069/002/) Permission Groups Discovery: Domain Groups (high, observed): Enumerated Domain Admins
- [T1482](https://attack.mitre.org/techniques/T1482/) Domain Trust Discovery (high, observed): nltest trusts

### Lateral Movement
- [T1021.001](https://attack.mitre.org/techniques/T1021/001/) Remote Services: Remote Desktop Protocol (high, observed): RDP lateral movement
- [T1021.002](https://attack.mitre.org/techniques/T1021/002/) Remote Services: SMB/Windows Admin Shares (high, observed): PsExec via ADMIN$
- [T1570](https://attack.mitre.org/techniques/T1570/) Lateral Tool Transfer (high, observed): Pushed ransomware binary to hosts

### Collection
- [T1074.001](https://attack.mitre.org/techniques/T1074/001/) Data Staged: Local Data Staging (high, observed): Staged in C:\PerfLogs\1\
- [T1560.001](https://attack.mitre.org/techniques/T1560/001/) Archive Collected Data: Archive via Utility (high, observed): 7-Zip archives

### Command and Control
- [T1008](https://attack.mitre.org/techniques/T1008/) Fallback Channels (medium, observed): Backup C2
- [T1071.001](https://attack.mitre.org/techniques/T1071/001/) Application Layer Protocol: Web Protocols (high, observed): HTTPS beaconing
- [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer (high, observed): Downloaded Beacon
- [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port (medium, observed): Backup C2 on 8443

### Exfiltration
- [T1567.002](https://attack.mitre.org/techniques/T1567/002/) Exfiltration Over Web Service: Exfiltration to Cloud Storage (high, observed): rclone to MEGA

### Impact
- [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact (high, observed): NightVault encryption
- [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery (high, observed): Deleted shadow copies
