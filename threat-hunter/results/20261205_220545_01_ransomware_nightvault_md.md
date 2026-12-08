# Threat Analysis: 01_ransomware_nightvault.md

*Input type:* report  
*Model:* claude-opus-5-5

## Summary
Between 2 and 9 October 2026, ransomware affiliate GLASS ORCHID breached a regional healthcare provider by exploiting a Fortinet SSL-VPN flaw (CVE-2026-21762) and deployed NightVault ransomware to 340 Windows servers. The actor used Cobalt Strike, LSASS dumping, Mimikatz, AdFind discovery, RDP and PsExec lateral movement. Roughly 480 GB of data was exfiltrated to MEGA with rclone before defenses were disabled, logs cleared, shadow copies deleted and files encrypted.

## Threat actors
- **GLASS ORCHID**: Financially motivated ransomware affiliate that deployed NightVault ransomware against a regional healthcare provider.

## Malware
- **NightVault**: Ransomware encryptor (nv.exe) that appended .nvault to files and dropped README_NIGHTVAULT.txt.
- **Cobalt Strike Beacon**: Beacon implant (svchost32.exe) downloaded via PowerShell and used for HTTPS C2.

## Tools
- **Cobalt Strike**: Offensive framework whose Beacon was used for command and control.
- **Mimikatz**: Credential dumping tool (m.exe) run on a domain controller.
- **AdFind**: Used to enumerate Active Directory computer objects.
- **PsExec**: Used to push the ransomware binary to remote hosts via the ADMIN$ share.
- **rclone**: Used to exfiltrate staged data to MEGA cloud storage.
- **7-Zip**: Used to archive staged data in C:\PerfLogs\1\.
- **comsvcs.dll MiniDump**: Native DLL invoked via rundll32 to dump LSASS memory.
- **nltest**: Used to enumerate domain trusts.
- **wevtutil**: Used to clear the Security event log.
- **vssadmin**: Used to delete volume shadow copies.

## Indicators of compromise

| Type | Value | Context | Source |
|---|---|---|---|
| ipv4 | `198.51.100.23` | Resolution of C2 domain update-cdn-microsoft.com | regex, llm |
| ipv4 | `203.0.113.45` | Source IP of VPN exploitation | regex, llm |
| ipv4 | `203.0.113.77` | Backup C2 on port 8443 | regex, llm |
| domain | `update-cdn-microsoft.com` | Cobalt Strike C2 / payload download domain | regex, llm |
| url | `https://update-cdn-microsoft.com/api/v2/sync` | Cobalt Strike Beacon download URL | regex, llm |
| md5 | `a781bc531efd451225738a58a4264015` | Mimikatz m.exe | regex, llm |
| sha256 | `74986aaa7880d12802a9dcf60e3bd95667d9dfecdb03d807c6e27d0beb5c053b` | Cobalt Strike Beacon svchost32.exe | regex, llm |
| sha256 | `7e3b3bf8e6e0fad2ebc774464e14418a1fc716aa72b49779d0e2788352c9c0d1` | NightVault encryptor nv.exe | regex, llm |
| sha256 | `a5cf8cd404f8cafa8f546b7dcec97cd2b79318f88e8e606baaadb29f9b4ada21` | rclone.exe used for exfiltration | regex, llm |
| email | `recovery@nightvault-support.top` | Ransom negotiation contact | regex, llm |
| cve | `CVE-2026-21762` | Fortinet SSL-VPN vulnerability exploited for initial access | regex, llm |
| file_path | `C:\PerfLogs\1` |  | regex |
| file_path | `C:\PerfLogs\1\` | Exfiltration staging directory | llm |
| file_path | `C:\ProgramData\Microsoft\svchost32.exe` | Beacon drop location | regex, llm |
| file_path | `C:\Windows\System32\comsvcs.dll` |  | regex |
| file_name | `adfind.exe` |  | regex |
| file_name | `m.exe` | Mimikatz binary | regex, llm |
| file_name | `nv.exe` | NightVault encryptor | regex, llm |
| file_name | `powershell.exe` |  | regex |
| file_name | `rclone.exe` | Exfiltration tool | regex, llm |
| file_name | `README_NIGHTVAULT.txt` | Ransom note | llm |
| file_name | `rundll32.exe` |  | regex |
| file_name | `svchost32.exe` |  | regex |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate` | Run key persistence | regex, llm |
| other | `.nvault` | Encrypted file extension | llm |
| other | `MicrosoftEdgeUpdateCore` | Scheduled task name used for persistence | llm |

## Attacker behaviours

- Exploited Fortinet SSL-VPN vulnerability for initial access *(observed)*: "exploiting an unpatched Fortinet SSL-VPN appliance (CVE-2026-21762)"
- Authenticated to VPN with a harvested service account *(observed)*: "authenticated using a harvested service account"
- Ran hidden, encoded PowerShell to download Cobalt Strike Beacon *(observed)*: "powershell.exe -nop -w hidden -enc ..."
- Beacon masqueraded as svchost32.exe in ProgramData\Microsoft *(observed)*: "written to C:\ProgramData\Microsoft\svchost32.exe"
- Persistence via scheduled task masquerading as Edge update *(observed)*: "scheduled task named "MicrosoftEdgeUpdateCore""
- Persistence via HKCU Run key *(observed)*: "Run key HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate"
- Dumped LSASS via rundll32 comsvcs.dll MiniDump and ran Mimikatz on DC *(observed)*: "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump"
- Enumerated AD computers, domain trusts and Domain Admins group *(observed)*: "adfind.exe -f objectcategory=computer ... nltest /domain_trusts ... net group "Domain Admins" /domain"
- Lateral movement over RDP with compromised domain admin account *(observed)*: "moved laterally with RDP using a compromised domain admin account"
- PsExec used to push ransomware via ADMIN$ share *(observed)*: "used PsExec to push the ransomware binary to remote hosts via the ADMIN$ share"
- HTTPS C2 to lookalike domain plus backup C2 on port 8443 *(observed)*: "Beacon traffic used HTTPS to update-cdn-microsoft[.]com ... backup C2 at 203.0.113.77 on port 8443"
- Staged data locally in 7-Zip archives *(observed)*: "staged in C:\PerfLogs\1\ as 7-Zip archives"
- Exfiltrated ~480 GB to MEGA using rclone *(observed)*: "exfiltrated to MEGA cloud storage using rclone"
- Disabled Microsoft Defender via Group Policy *(observed)*: "disabled Microsoft Defender via Group Policy"
- Cleared Security event log *(observed)*: "wevtutil cl Security"
- Deleted volume shadow copies *(observed)*: "vssadmin delete shadows /all /quiet"
- Encrypted files with NightVault and dropped ransom note *(observed)*: "appended the extension `.nvault` and dropped the note README_NIGHTVAULT.txt"

## MITRE ATT&CK mapping

### Resource Development
- [T1583.001](https://attack.mitre.org/techniques/T1583/001/) Acquire Infrastructure: Domains (low, inferred): Lookalike Microsoft domain for C2

### Initial Access
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Use of harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services (medium, observed): Access via SSL-VPN
- [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application (high, observed): VPN exploitation

### Execution
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1059.001](https://attack.mitre.org/techniques/T1059/001/) Command and Scripting Interpreter: PowerShell (high, observed): Encoded PowerShell download
- [T1569.002](https://attack.mitre.org/techniques/T1569/002/) System Services: Service Execution (medium, inferred): PsExec remote execution

### Persistence
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Use of harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services (medium, observed): Access via SSL-VPN
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (high, observed): Run key persistence

### Privilege Escalation
- [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task/Job: Scheduled Task (high, observed): Scheduled task persistence
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Use of harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1484.001](https://attack.mitre.org/techniques/T1484/001/) Domain or Tenant Policy Modification: Group Policy Modification (high, observed): Defender disabled via GPO
- [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (high, observed): Run key persistence

### Stealth
- [T1027.010](https://attack.mitre.org/techniques/T1027/010/) Obfuscated Files or Information: Command Obfuscation (high, observed): Encoded PowerShell command
- [T1036.004](https://attack.mitre.org/techniques/T1036/004/) Masquerading: Masquerade Task or Service (medium, observed): Task named like Edge update
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location (medium, observed): svchost32.exe in ProgramData\Microsoft
- [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (high, observed): Use of harvested service account
- [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts (high, observed): Compromised domain admin account
- [T1218.011](https://attack.mitre.org/techniques/T1218/011/) System Binary Proxy Execution: Rundll32 (high, observed): rundll32 comsvcs MiniDump
- [T1564.003](https://attack.mitre.org/techniques/T1564/003/) Hide Artifacts: Hidden Window (high, observed): PowerShell hidden window

### Defense Impairment
- [T1484.001](https://attack.mitre.org/techniques/T1484/001/) Domain or Tenant Policy Modification: Group Policy Modification (high, observed): Defender disabled via GPO
- [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools (high, observed): Disabling Microsoft Defender
- [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Disable or Modify Tools: Clear Windows Event Logs (high, observed): Security log cleared

### Credential Access
- [T1003.001](https://attack.mitre.org/techniques/T1003/001/) OS Credential Dumping: LSASS Memory (high, observed): LSASS dump via comsvcs and Mimikatz

### Discovery
- [T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery (high, observed): AdFind computer enumeration
- [T1069.002](https://attack.mitre.org/techniques/T1069/002/) Permission Groups Discovery: Domain Groups (high, observed): Domain Admins enumeration
- [T1087.002](https://attack.mitre.org/techniques/T1087/002/) Account Discovery: Domain Account (medium, observed): AD enumeration with AdFind
- [T1482](https://attack.mitre.org/techniques/T1482/) Domain Trust Discovery (high, observed): nltest domain trusts

### Lateral Movement
- [T1021.001](https://attack.mitre.org/techniques/T1021/001/) Remote Services: Remote Desktop Protocol (high, observed): RDP lateral movement
- [T1021.002](https://attack.mitre.org/techniques/T1021/002/) Remote Services: SMB/Windows Admin Shares (high, observed): PsExec via ADMIN$
- [T1570](https://attack.mitre.org/techniques/T1570/) Lateral Tool Transfer (high, observed): Pushing ransomware to remote hosts

### Collection
- [T1074.001](https://attack.mitre.org/techniques/T1074/001/) Data Staged: Local Data Staging (high, observed): Staging in C:\PerfLogs\1\
- [T1560.001](https://attack.mitre.org/techniques/T1560/001/) Archive Collected Data: Archive via Utility (high, observed): 7-Zip archiving

### Command and Control
- [T1008](https://attack.mitre.org/techniques/T1008/) Fallback Channels (high, observed): Backup C2 server
- [T1071.001](https://attack.mitre.org/techniques/T1071/001/) Application Layer Protocol: Web Protocols (high, observed): HTTPS Beacon C2
- [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer (high, observed): Beacon download
- [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port (medium, observed): C2 on port 8443

### Exfiltration
- [T1567.002](https://attack.mitre.org/techniques/T1567/002/) Exfiltration Over Web Service: Exfiltration to Cloud Storage (high, observed): rclone to MEGA

### Impact
- [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact (high, observed): NightVault encryption
- [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery (high, observed): Shadow copy deletion
