#!/usr/bin/env python3
"""Static contract checks for keyless Windows device pairing and secure install."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
source = root / "windows-agent-source"
program = (source / "Program.cs").read_text(encoding="utf-8")
worker = (source / "AgentWorker.cs").read_text(encoding="utf-8")
scan_client = (source / "ScanTaskClient.cs").read_text(encoding="utf-8")
pairing = (source / "WindowsPairing.cs").read_text(encoding="utf-8")
config = (source / "AgentConfiguration.cs").read_text(encoding="utf-8")
installer = (source / "Install-Agent.ps1").read_text(encoding="utf-8")
pair_script = (source / "Pair-Agent.ps1").read_text(encoding="utf-8")
uninstaller = (source / "Uninstall-Agent.ps1").read_text(encoding="utf-8")
readme = (source / "README.md").read_text(encoding="utf-8")

checks = {
    "Windows app accepts a CyberDefence pairing URL": '"--pair-url"' in program and '"cyberdefenceai"' in program and '"pair"' in program,
    "Windows app includes a live pairing endpoint smoke test": '"--pairing-endpoint-smoke-test"' in program and "This setup link has expired or has already been used" in pairing,
    "Windows agent polls queued device checks": "ScanTaskClient.ProcessOneAsync" in worker and "ScanPollInterval = TimeSpan.FromMinutes(1)" in worker,
    "Windows quick checks report posture only, not malware scans": 'scan_scope = "device_posture_only"' in scan_client and "files_checked = 0" in scan_client and "threats_found = 0" in scan_client,
    "Windows agent rejects unsupported full or custom scan types": 'scanType, "quick"' in scan_client and 'outcome = "failed"' not in scan_client and "File and malware scans are not implemented" in scan_client,

    "pairing URL extracts a one-use code": "ExtractPairingCode" in program and "pair_[a-f0-9]{64}" in pairing,
    "Windows app calls the one-use redemption endpoint": "/functions/v1/redeem-device-pairing" in pairing,
    "redemption uses the public key and validates the returned credential": '"apikey"' in pairing and '"^cdef_[a-f0-9]{64}$"' in pairing and "sensor_key" in pairing,
    "device credentials are restricted to the approved heartbeat endpoint": "HeartbeatEndpoint" in config and "AllowedEndpoint" not in config,
    "device credentials use Windows DPAPI LocalMachine protection": "DataProtectionScope.LocalMachine" in config and '"^cdef_[a-f0-9]{64}$"' in config,
    "installer secures ProgramData before device pairing": "icacls $cfg /inheritance:r" in installer and installer.index("icacls $cfg") < installer.index("URL Protocol"),
    "installer registers the CyberDefence URL protocol": "Software\\Classes\\cyberdefenceai" in installer and "Pair-Agent.ps1" in installer,
    "installer does not request a manually pasted sensor key": "Read-Host" not in installer and "CYBER_SENSOR_KEY" not in installer,
    "pairing elevates the one-use redemption and restarts the service": "Start-Process" in pair_script and "-Verb RunAs" in pair_script and "Restart-Service" in pair_script,
    "uninstaller removes the URL protocol and encrypted configuration": "Software\\Classes\\cyberdefenceai" in uninstaller and "CyberDefenceAI" in uninstaller,
    "Windows install guide describes one-use pairing without key copying": "Open app and connect computer" in readme and "do not need to copy or paste" in readme,
}
failed = [name for name, passed in checks.items() if not passed]
for name, passed in checks.items():
    print(("PASS" if passed else "FAIL") + " - " + name)
print(f"\\n{len(checks) - len(failed)}/{len(checks)} checks passed")
if failed:
    sys.exit(1)
