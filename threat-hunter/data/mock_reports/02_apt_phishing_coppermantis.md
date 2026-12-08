# Intelligence Report: COPPER MANTIS Spear-Phishing Campaign Against Defence Suppliers

TLP:CLEAR - fictional exercise data

## Key judgements
- COPPER MANTIS, a suspected state-sponsored espionage group, ran a spear-phishing campaign in
  September 2026 against aerospace and defence-industrial-base suppliers in Europe.
- The group delivered a new backdoor we call INKSHADE via ISO attachments containing LNK files.
- The objective appears to be theft of engineering documents and email.

## Delivery
Targets received emails from the look-alike sender hr-portal@aerodyne-careers[.]net with the subject
"Updated Compensation Plan 2027". The attachment Compensation_2027.iso (SHA256
35fc1b984e63fc0170eeb0d9681ab54cc5787bb3824c8803df2dd394511761cd) contained a shortcut file
Compensation_2027.pdf.lnk and a hidden DLL. Using an ISO container lets the payload avoid Mark-of-the-Web
controls.

## Execution chain
When the victim opens the LNK, it launches `C:\Windows\System32\rundll32.exe` to load the hidden DLL
(version.dll, SHA1 c2b5d42eaaa15531315df1edf221b7552504da9e) by DLL side-loading through a legitimate
signed OneDrive updater binary copied to %LOCALAPPDATA%\Microsoft\OneDriveUpdate\OneDriveStandaloneUpdater.exe.
A decoy PDF is displayed to the user.

INKSHADE achieves persistence by creating a scheduled task "OneDrive Reporting Task-S-1-5-21" that runs at
logon. The implant's configuration is stored XOR-encrypted in the registry under
HKCU\Software\Classes\CLSID\{8a2f1c0e-4b7d-4e53-9a61-2f3c5d6e7a8b}.

## Capabilities and C2
INKSHADE communicates over HTTPS with C2 servers that impersonate Microsoft Graph endpoints:
- graph-msft-sync[.]com
- cdn.officeupdates-eu[.]net
- 192.0.2.150

Traffic is beaconed every 300 seconds with jitter. The implant supports file upload/download, command
execution through cmd.exe, screenshot capture, and keylogging.

## Post-compromise activity
On one victim, operators ran `whoami /all`, `systeminfo`, and `ipconfig /all`, then searched file shares for
CAD files (*.dwg, *.step) and Outlook data. Collected files were compressed with a renamed WinRAR (r.exe)
using a password, and exfiltrated over the existing C2 channel. The operators also accessed the victim's
Microsoft 365 mailbox using stolen session cookies obtained by the implant from the browser.

## IOCs
- hr-portal@aerodyne-careers[.]net
- aerodyne-careers[.]net
- graph-msft-sync[.]com
- cdn.officeupdates-eu[.]net
- 192.0.2.150
- 35fc1b984e63fc0170eeb0d9681ab54cc5787bb3824c8803df2dd394511761cd (Compensation_2027.iso)
- c2b5d42eaaa15531315df1edf221b7552504da9e (version.dll)
- hxxps://graph-msft-sync[.]com/v1.0/me/drive/sync
