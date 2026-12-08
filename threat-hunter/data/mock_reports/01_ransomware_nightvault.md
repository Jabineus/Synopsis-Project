# Threat Advisory TA-2026-041: NightVault Ransomware Intrusion at Regional Healthcare Provider

**Classification:** TLP:CLEAR (fictional training material)
**Threat actor:** GLASS ORCHID (financially motivated, ransomware affiliate)
**Sectors:** Healthcare, Manufacturing

## Executive summary
Between 2 and 9 October 2026, the incident response team investigated a NightVault ransomware
intrusion at a regional healthcare provider. The affiliate tracked as GLASS ORCHID gained initial
access by exploiting an unpatched Fortinet SSL-VPN appliance (CVE-2026-21762) and deployed
ransomware to 340 Windows servers within six days.

## Attack timeline

**Initial access.** On 2 October the actor exploited CVE-2026-21762 on the internet-facing VPN
appliance from 203.0.113.45 and authenticated using a harvested service account.

**Execution and persistence.** The actor ran obfuscated PowerShell (`powershell.exe -nop -w hidden -enc ...`)
to download a Cobalt Strike Beacon from hxxps://update-cdn-microsoft[.]com/api/v2/sync. The beacon
(svchost32.exe, SHA256 74986aaa7880d12802a9dcf60e3bd95667d9dfecdb03d807c6e27d0beb5c053b) was written to
C:\ProgramData\Microsoft\svchost32.exe and persisted through a scheduled task named "MicrosoftEdgeUpdateCore"
and the Run key HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate.

**Credential access.** The operators dumped LSASS memory using `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump`
and also ran Mimikatz (m.exe, MD5 a781bc531efd451225738a58a4264015) on a domain controller.

**Discovery.** AdFind was used to enumerate the Active Directory domain (`adfind.exe -f objectcategory=computer`),
together with `nltest /domain_trusts` and `net group "Domain Admins" /domain`.

**Lateral movement.** The actor moved laterally with RDP using a compromised domain admin account and used
PsExec to push the ransomware binary to remote hosts via the ADMIN$ share.

**Command and control.** Beacon traffic used HTTPS to update-cdn-microsoft[.]com (resolving to 198.51.100.23)
and a backup C2 at 203.0.113.77 on port 8443.

**Exfiltration.** Approximately 480 GB of patient and finance data was staged in C:\PerfLogs\1\ as 7-Zip archives
and exfiltrated to MEGA cloud storage using rclone (rclone.exe, SHA256
a5cf8cd404f8cafa8f546b7dcec97cd2b79318f88e8e606baaadb29f9b4ada21).

**Defense evasion and impact.** Before encryption, the actor disabled Microsoft Defender via Group Policy, cleared
the Security event log with `wevtutil cl Security`, and deleted volume shadow copies with
`vssadmin delete shadows /all /quiet`. The NightVault encryptor (nv.exe, SHA256
7e3b3bf8e6e0fad2ebc774464e14418a1fc716aa72b49779d0e2788352c9c0d1) appended the extension `.nvault` and dropped the
note README_NIGHTVAULT.txt. Negotiation was via a Tor site; contact address recovery@nightvault-support[.]top.

## Indicators of compromise
| Type | Indicator |
|---|---|
| IP | 203.0.113.45 |
| IP | 198.51.100.23 |
| IP | 203.0.113.77 |
| Domain | update-cdn-microsoft[.]com |
| URL | hxxps://update-cdn-microsoft[.]com/api/v2/sync |
| SHA256 | 74986aaa7880d12802a9dcf60e3bd95667d9dfecdb03d807c6e27d0beb5c053b |
| SHA256 | a5cf8cd404f8cafa8f546b7dcec97cd2b79318f88e8e606baaadb29f9b4ada21 |
| SHA256 | 7e3b3bf8e6e0fad2ebc774464e14418a1fc716aa72b49779d0e2788352c9c0d1 |
| MD5 | a781bc531efd451225738a58a4264015 |
| Email | recovery@nightvault-support[.]top |
| CVE | CVE-2026-21762 |
