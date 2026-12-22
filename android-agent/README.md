# CyberDefence AI — Android phone agent

The Android preview app connects a phone to the CyberDefence AI dashboard and reports a limited set of Android security settings. It is a device-posture reporter, **not a full antivirus app**.

## Simple setup

1. Sign in to the CyberDefence AI dashboard and choose **Add device**.
2. Install the Android test app if it is not already installed.
3. Return to the dashboard and tap **Open app and connect phone**.
4. The app securely receives a one-use setup link, saves its device credential in Android Keystore, and sends its first device check.
5. The dashboard refreshes device status automatically. It shows **Connected** only after a real heartbeat is received. The **Check my device** action opens the Android app and starts its supported device-posture check.

The app does not show connection keys or require copying and pasting them. The phone app explains that it checks Android settings and up to 40 launcher-visible apps; it does not read messages, photos, personal files or passwords. The one-use link expires after 30 minutes. If setup expires or the phone needs reconnecting, use **Reconnect** beside that existing Android device in the dashboard. This creates a fresh link for the same device; when redeemed, previous sensor keys for that device are revoked.

## What the app currently reports

- Android version and security patch date.
- Screen-lock state, storage-encryption status, ADB and developer-options state.
- A small launcher-visible app inventory (up to 40 entries), including package/version and signing-certificate fingerprint where available.
- Device check-ins and selected posture findings.

The dashboard's **Check my device** and per-device **Check now** actions open the app using a secure app link and start a fresh posture check. Android marks only the supported quick posture-check task as completed; unsupported scan types are marked failed, not reported as completed. The app also schedules a periodic background check through Android JobScheduler. Android may defer background work depending on battery, network and manufacturer settings. The dashboard treats a heartbeat older than 45 minutes as offline and refreshes the displayed status every 30 seconds while the page is open.

## What it does not do

- It does not perform a full file or malware scan.
- It does not identify every malicious app or remove/clean infected files.
- It does not monitor all running processes or network traffic.
- It does not provide VPN, firewall, kill-switch, quarantine or automatic remediation.
- A queued scan request is not proof that a malware scan has run.

## Build and testing

Current preview version: **0.3.10** (version code 11). Latest successful build: [50974040994](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50974040994). The APK artifact is available from that run for 14 days.

GitHub Actions runs offline pairing-contract checks and compiles a debug APK. The debug APK is for testing on a device you control; it is not a signed Play Store release. A successful CI build proves the code compiles and the artifact uploads, not that a physical phone has successfully paired. Real-phone installation, pairing, heartbeat and background-check testing are still required.
