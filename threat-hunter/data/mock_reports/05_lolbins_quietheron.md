# Hunt Note: QUIET HERON "Living off the Land" Intrusion (fictional)

The QUIET HERON intrusion set focuses on long-term access to telecommunications and energy networks.
The actor makes heavy use of built-in Windows tools and avoids dropping malware, which makes
signature-based detection ineffective.

## Observed tradecraft
- **Initial access:** exploitation of an internet-facing Ivanti Connect Secure appliance (CVE-2025-0282),
  followed by deployment of a web shell (`/dana-na/auth/lastauthserverused.js` modified).
- **Credential access:** `ntdsutil "ac i ntds" "ifm" "create full C:\Windows\Temp\pro" q q` to copy the
  NTDS.dit database from a domain controller; `reg save HKLM\SYSTEM C:\Windows\Temp\sys.hiv` to obtain the
  SYSTEM hive.
- **Discovery:** `wmic process get name,executablepath`, `netsh interface firewall show all`,
  `netstat -ano`, `tasklist /v`, and `wevtutil qe Security /rd:true /f:text /q:"*[System[(EventID=4624)]]"`
  to identify recent logons.
- **Execution / lateral movement:** remote command execution with WMI
  (`wmic /node:10.20.4.11 process call create "cmd.exe /c ..."`) and Windows Remote Management.
- **Proxying / C2:** `netsh interface portproxy add v4tov4 listenport=9999 connectaddress=10.20.1.5 connectport=3389`
  to tunnel RDP, plus compromised SOHO routers acting as an operational relay box network
  (observed: 203.0.113.250, 198.51.100.88).
- **Defense evasion:** cleared logs with `wevtutil cl System`; used `certutil -urlcache -split -f` to download
  a renamed Plink binary to C:\Windows\Temp\update.exe; deleted files after use.
- **Staging:** archived data with `"C:\Program Files\7-Zip\7z.exe" a -pS3cret C:\Windows\Temp\arch.7z`.

## Hashes
- update.exe (renamed Plink) SHA256 26b72d87a53a32059a41dd5748c0a8c5e64dc157bacd0946094122c021b7e051

## Hunting guidance
Look for ntdsutil IFM creation, netsh portproxy rules, and certutil URL downloads, which are rare in most
environments.
