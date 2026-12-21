# Cyber Defence AI — Windows agent 0.1.1 preview

The Windows agent reports selected Windows security settings to your CyberDefence AI dashboard. It is a basic device-posture reporter, not a full antivirus or EDR product.

## Install and connect

1. Download the Windows agent package from the latest successful [Windows build](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50749139890).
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

The service sends a device posture heartbeat approximately every 15 minutes.

## Uninstall

Open PowerShell as Administrator in the extracted package folder and run:

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File Uninstall-Agent.ps1`

This removes the Windows service, custom connection-link handler, program files and encrypted local device credential.

## Important limits

- This is not antivirus or EDR.
- It does not scan files, detect every malicious program, quarantine or remove malware, monitor all processes or inspect network traffic.
- It does not provide VPN, firewall enforcement, kill switch or automated containment.
- The executable is not Authenticode-signed. Current preview binary SHA-256: `a2192b3c4138ee28a474745994b6af3595bf864bfb4a628329d107c6fb2f5562`.
- The hosted Windows self-test validates that the posture collector runs. CI also checks the one-use pairing and scan-scope contract, compiles on native Windows and Linux, and exercises installation, service start, pairing protocol registration and uninstall on an isolated Windows runner. A real Windows computer still needs installation, pairing, heartbeat and uninstall testing before production use.
