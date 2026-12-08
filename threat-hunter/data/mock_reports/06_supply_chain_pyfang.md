# Report: Malicious PyPI Packages Deliver "PyFang" Backdoor to Developers (fictional)

## Summary
In November 2026, researchers found 14 typosquatted Python packages on PyPI (for example `reqeusts-toolbelt`,
`colourama-utils`, and `boto3-sessionx`) that installed a backdoor named PyFang on developer workstations
and CI/CD runners. The packages had been downloaded around 9,000 times. No attribution to a known actor has
been made.

## Technical details
The malicious code lives in `setup.py` and runs at install time. It base64-decodes a second-stage script and
writes it to `~/.cache/pip/.pyfang/agent.py` on Linux/macOS or `%APPDATA%\pyfang\agent.py` on Windows.

Persistence:
- Linux: a user crontab entry `@reboot python3 ~/.cache/pip/.pyfang/agent.py` and a systemd user service
  `/home/<user>/.config/systemd/user/pip-cache.service`.
- macOS: LaunchAgent `~/Library/LaunchAgents/com.pip.cache.plist`.
- Windows: Run key HKCU\Software\Microsoft\Windows\CurrentVersion\Run\PipCache.

Capabilities:
- Harvests environment variables, `~/.aws/credentials`, `~/.ssh/id_rsa`, `.git-credentials`, `.npmrc`
  and GitHub tokens, and CI secrets exposed to build jobs.
- Executes shell commands received from the C2 server.
- Uses DNS TXT queries to `cdn-pypi-mirror[.]dev` as a fallback C2 channel.

Exfiltration goes over HTTPS POST to hxxps://pypi-telemetry[.]io/upload and to the IP 192.0.2.201.

## Indicators
| Package | SHA256 of wheel |
|---|---|
| reqeusts-toolbelt 1.0.4 | 0296bfaa9f1fb3c614af2b9e1fb70aa75fbb6a62dda433ecb192d525c475a64b |
| colourama-utils 0.4.9   | 9b41ca69f2e8ebbd27a20d5de8447784010f4fb0134c58df9b08e89181b4dbfb |

Network: pypi-telemetry[.]io, cdn-pypi-mirror[.]dev, 192.0.2.201
