#!/usr/bin/env python3
"""Static contract checks for Windows pairing, safe installation and Defender scans."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
source = root / "windows-agent-source"
program = (source / "Program.cs").read_text(encoding="utf-8")
worker = (source / "AgentWorker.cs").read_text(encoding="utf-8")
scan_client = (source / "ScanTaskClient.cs").read_text(encoding="utf-8")
defender_status = (source / "WindowsDefenderStatus.cs").read_text(encoding="utf-8")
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
    "Windows preview agent version is current": '"0.1.6-preview"' in worker,
    "Windows heartbeat includes Defender antivirus, real-time protection and signature freshness": "WindowsDefenderStatus.CollectAsync" in worker and "defender_real_time_protection_enabled" in worker and "defenderStatus.RealTimeProtectionEnabled" in worker and "defender_signature_fresh" in worker and "TimeSpan.FromDays(7)" in worker and "signatureFresh" in worker,
    "Windows posture self-test executes the Defender heartbeat status collector": "WindowsDefenderStatus.CollectAsync" in program and "defender_status = defenderStatus" in program,
    "Defender heartbeat status query has a bounded timeout": "Get-MpComputerStatus" in defender_status and "CancelAfter(TimeSpan.FromSeconds(15))" in defender_status,
    "Windows scan worker matches the backend job claim response": 'TryGetProperty("job"' in scan_client and 'TryGetProperty("claimed"' not in scan_client,
    "Windows quick checks invoke Microsoft Defender QuickScan": "Start-MpScan -ScanType QuickScan" in scan_client and 'scan_scope = "microsoft_defender_quick_scan"' in scan_client and "Get-MpComputerStatus" in scan_client,
    "Windows Defender scan records provider-reported detections and signature state": "Get-MpThreatDetection" in scan_client and "AntivirusSignatureVersion" in scan_client and "DetectionsReported" in scan_client,
    "Windows Defender detections are limited to the current scan window": "InitialDetectionTime -ge $started" in scan_client and "LastThreatStatusChangeTime -ge $started" in scan_client,
    "Windows Defender detections are forwarded to the backend incident pipeline": "endpoint.malware_detected" in scan_client and "ingest-security-event" in scan_client and "detection_event_submitted" in scan_client,
    "Windows Defender scan has a bounded timeout and no custom deletion command": "CancelAfter(TimeSpan.FromMinutes(12))" in scan_client and "Remove-Item" not in scan_client,
    "Windows quick scan waits for Defender-reported completion before reporting success": "QuickScanStartTime" in scan_client and "QuickScanEndTime" in scan_client and "did not confirm Quick Scan completion" in scan_client and "$scanCompletedAt.ToString('o')" in scan_client,
    "Windows Defender quick scan has a dedicated hosted self-test": '"--defender-scan-self-test"' in program and "RunDefenderQuickScanAsync" in program,
    "Windows scan is not reported complete when Defender is disabled": "!defender.AntivirusEnabled || !defender.ScanExecuted" in scan_client and "$scanExecuted = [bool]$status.AntivirusEnabled" in scan_client,
    "Windows agent rejects unsupported scan types rather than misreporting coverage": 'scanType, "quick"' in scan_client and "unsupported_scan_type" in scan_client,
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
