# Cyber Defence AI — Android device agent

This is an early Android endpoint agent for the Cyber Defence AI dashboard. It reports device security posture and executes the dashboard's **quick posture check** queue. It is not a full antivirus engine: it does not scan files, inspect running processes, block network traffic, quarantine malware, or provide VPN protection.

## Build

The GitHub Actions workflow builds a debug APK for testing. It is not a signed production release. Install only on a device you control.

## Connect

1. Register the Android phone as an **Endpoint / Device** in the dashboard.
2. Create a one-time sensor key for that exact asset. Copy it immediately; the dashboard cannot show it again.
3. Open Cyber Defence Agent, paste the key, and choose **Save and connect device**.
4. Choose **Run device check now**. Android JobScheduler also attempts a check periodically when network is available (Android may defer background work).
5. Confirm the device heartbeat and scan result appear in the dashboard.

The key is encrypted at rest with an Android Keystore AES-GCM key. The app sends it only as a bearer credential over HTTPS and never writes it to logs.

## Scope and limitations

- Reports Android version, security patch age, secure screen-lock state, ADB/developer-options state, build test-key status and device manufacturer/model.
- Polls the authenticated sensor-key scan queue and completes only `quick` scans as `device_posture_only`.
- No broad file-system, process, malware-signature, network-monitoring, isolation or remediation capability is implemented.
- The APK from CI is a debug build and must not be marketed as a production antivirus product.


Builds are run automatically by GitHub Actions when Android agent source files change.


CI build setup updated to install Android SDK platform 35 and build-tools 35.0.1 directly.

CI license prompt handling updated.
