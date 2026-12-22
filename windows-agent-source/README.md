# Cyber Defence AI — Windows agent 0.1.6 preview

The Windows agent reports selected Windows security settings and can run a Microsoft Defender Antivirus Quick Scan on request. It uses the Windows built-in Defender engine and reports the provider's status and detections; it is not a full independent antivirus or EDR product.

## Install and connect

1. Download the Windows agent package from the latest successful [Windows build workflow](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/workflows/windows-agent-cross-build.yml).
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

If Windows cannot return a recognisable Defender-service or firewall-profile state, the agent records that state as unknown instead of treating a command failure or unfamiliar output as proof that protection is switched off. Unknown values still prevent the overall posture from being marked healthy, but they do not create a false finding that a control is disabled.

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
- The executable is not Authenticode-signed. Latest verified native preview SHA-256 from the earlier build: `34ebd8ce269a5b3afe537ca8df220f24dca122800817d6da4e601787fd05f1f2`; see the latest workflow artifact for the current build checksum. 
- The cloud workflow runs both a native Windows build and a Linux cross-build. Its native Windows job checks pairing and scan contracts, PowerShell syntax, service installation/start/uninstall, local credential-directory permissions, Defender posture and quick-scan behavior, live rejection of an unknown pairing code, PE format and artifact checksums. A passing cloud run verifies behavior on the hosted Windows runner only; it does not replace testing on supported customer Windows versions and hardware. A real Windows computer still needs installation, pairing, heartbeat, scan and uninstall testing before production use.

## Cloud validation

The `Windows posture validation` workflow builds this project on a hosted Windows runner and runs the posture self-test. Latest successful full native validation: [run 51043718085](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/51043718085).

The Windows cloud posture self-test exercises deterministic parser cases: Defender RUNNING/STOPPED/unknown output and all three firewall profiles, including unknown output. These checks prevent command failures or unfamiliar output from being misreported as disabled protection.

The latest full native Windows workflow [run 51043718085](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/51043718085) passed its native Windows build, dependency audit, posture self-test, Microsoft Defender quick-scan self-test, live rejection of an unknown one-use pairing code, service install/start/uninstall, executable format and checksum verification, and artifact upload. This validates the hosted Windows runner only; customer hardware and supported Windows versions still require real-device testing.
