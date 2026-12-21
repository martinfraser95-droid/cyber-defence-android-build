# Cyber Defence AI — Windows agent 0.1.6 preview

The Windows agent reports selected Windows security settings and can run a Microsoft Defender Antivirus Quick Scan on request. It uses the Windows built-in Defender engine and reports the provider's status and detections; it is not a full independent antivirus or EDR product.

## Install and connect

1. Download the Windows agent package from the latest successful [Windows build](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50758261446).
2. Extract the entire ZIP file to a folder on the Windows computer.
3. Open PowerShell **as Administrator** in that extracted folder.
4. Run:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-Agent.ps1`
5. Sign in to the CyberDefence AI dashboard, choose **Add device**, select **Windows computer**, and give it a name.
6. Choose **Open app and connect computer**. When Windows asks whether to open CyberDefence AI, allow it. Approve the Windows security prompt to finish the one-time connection.
7. Return to the dashboard. It shows **Connected** only after the computer sends a real heartbeat.

You do not need to copy or paste a long-lived sensor key. The connection link is one-use and expires after 30 minutes. Use **Reconnect** beside the Windows computer in the dashboard if a new link is needed.

## What it checks

- Windows version, build and update revision.
- Microsoft Defender service status.
- Windows Firewall domain, private and public profile states.
- User Account Control setting.
- Remote Desktop setting.
- Secure Boot status, where Windows can report it.
- Whether the process is running with administrator context.

The service sends a device posture heartbeat approximately every 15 minutes and checks for queued scan requests once per minute. Heartbeat health is marked degraded if Microsoft Defender status is unavailable, Antivirus is disabled, real-time protection is off, or security intelligence is older than seven days or has an implausible future timestamp. A dashboard quick scan starts the built-in Microsoft Defender Quick Scan, subject to Defender being installed and enabled. The agent waits for Defender's own quick-scan start and end timestamps before reporting completion; if Defender does not confirm completion within 10 minutes, the request is marked failed. The scan uses Defender's configured protection and remediation policies; CyberDefence AI does not independently delete or quarantine files.

## Uninstall

Open PowerShell as Administrator in the extracted package folder and run:

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File Uninstall-Agent.ps1`

This removes the Windows service, custom connection-link handler, program files and encrypted local device credential.

## Important limits

- The quick scan depends on Microsoft Defender Antivirus being installed, enabled and healthy. It is not a substitute for a commercial EDR platform or a full custom antivirus engine.
- It does not continuously monitor all processes, inspect network traffic, or guarantee detection of every malicious program.
- The agent does not independently delete or quarantine files; any remediation follows Microsoft Defender's own configured policy.
- It does not provide VPN, firewall enforcement, kill switch or automated containment.
- The executable is not Authenticode-signed. Latest verified native preview SHA-256: `529b9bc55f8d1970a70a550c02de0f36e5eef1875cf126587ea7a9313a90e28b`. 
- CI run [50758261446](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50758261446) passed all 27 pairing, scan-scope and Defender contract checks, Linux and native Windows builds, posture/Defender-status self-tests, Microsoft Defender Quick Scan self-test, live rejection of an unknown pairing code, installer/service-start/uninstall checks, PE-format verification and artifact upload. The build also verified signature freshness reporting. The hosted runner reported real-time protection disabled and Remote Desktop enabled; health correctly remained degraded. The hosted runner's Defender scan returned zero detections; real-time protection was disabled on that runner and was reported separately. This is not a customer-device test. A real Windows computer still needs installation, pairing, heartbeat and uninstall testing before production use.
