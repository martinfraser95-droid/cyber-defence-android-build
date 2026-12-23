# Android preview installation

This guide is for the CyberDefence AI Android preview APK produced by GitHub Actions. It is a debug preview, not a signed Play Store release.

## Install the preview

1. Open the successful **Build Android agent VPN preview APK** workflow run in GitHub.
2. Download the `cyber-defence-android-agent-debug` artifact ZIP and extract it.
3. Tap `app-debug.apk` to install CyberDefence AI.
4. If Android blocks the install, allow your browser or file manager to install unknown apps temporarily. Turn that permission off again after installation.
5. Open CyberDefence AI.

## Connect the phone to the dashboard

1. Sign in to [cyberdefenceai.shop](https://cyberdefenceai.shop) and open the dashboard.
2. Choose **Set up this device**. The dashboard detects Android automatically and prepares a one-use connection link.
3. Tap **Open CyberDefence app** in the dashboard. If Android asks which app to use, choose CyberDefence AI.
4. Return to the app and wait for the message confirming the device check was reported.
5. Refresh the dashboard. The device should show connected only after its first verified heartbeat.

The current Android agent checks selected Android security settings and a limited launcher-visible app inventory. It is not a full antivirus scan and does not remove malware.

## VPN status

The Android app contains the WireGuard VPN client, but it needs the CyberDefence VPN gateway to be deployed and configured first. Until that is done, the app may explain that VPN setup is still in progress. Your normal device check-in is separate from VPN availability.

Do not enable Android **Always-on VPN** or **Block connections without VPN** until the gateway is live and full-tunnel, DNS, IPv4/IPv6, reconnect and kill-switch tests have passed. Enabling lockdown before a working VPN is configured can block the phone's internet connection.

## Preview limitations

- The APK is unsigned and intended for controlled testing.
- The Android posture check is not an antivirus or malware-removal scan.
- A device is not considered protected until the dashboard receives a fresh verified heartbeat.
- VPN connectivity is not active until a real gateway peer is provisioned and the tunnel is tested.
