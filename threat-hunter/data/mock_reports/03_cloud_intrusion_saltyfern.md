Subject: Flash Alert - SALTY FERN targeting AWS and Microsoft Entra ID environments (fictional)

Summary
SALTY FERN is a cybercriminal group that has compromised cloud environments of at least six SaaS and fintech
companies since August 2026. The group relies on social engineering and abuse of legitimate cloud features
rather than malware.

Initial access
The actors call the IT help desk pretending to be employees and convince staff to reset the victim's
password and enrol a new MFA device. In other cases they performed MFA fatigue attacks, sending repeated push
notifications until the user accepted. Phishing pages hosted at hxxps://sso-okta-verify[.]com/login and
login-microsoftonline-secure[.]xyz captured credentials and session tokens.

Activity in Microsoft Entra ID / Microsoft 365
After access, SALTY FERN registered a new MFA method for persistence, added a federated identity provider to
the tenant so they could authenticate as any user, and created a new OAuth application "Compliance Archive
Sync" granted Mail.Read and Files.Read.All permissions. They searched SharePoint and Teams for terms such as
"vpn", "password", "aws keys" and "vault".

Activity in AWS
Using access keys found in a SharePoint document, the actors called `sts:GetCallerIdentity`, enumerated
resources with `ec2:DescribeInstances` and `s3:ListBuckets`, and created a new IAM user "svc-backup-admin"
with the AdministratorAccess policy attached. They launched large EC2 instances in unused regions, assessed to
be for cryptocurrency mining, and copied S3 bucket contents to an attacker-controlled AWS account
(account ID 111122223333). CloudTrail logging was stopped in us-east-1 with `cloudtrail:StopLogging`.

Remote access tooling
On a small number of VMs the actors installed legitimate remote management tools AnyDesk and ScreenConnect,
and used ngrok to tunnel traffic. Connections originated from residential proxy IPs including
198.51.100.200 and 203.0.113.9, and from the VPS 192.0.2.66.

Indicators
sso-okta-verify[.]com
login-microsoftonline-secure[.]xyz
hxxps://sso-okta-verify[.]com/login
198.51.100.200
203.0.113.9
192.0.2.66
IAM user: svc-backup-admin
OAuth app: Compliance Archive Sync
