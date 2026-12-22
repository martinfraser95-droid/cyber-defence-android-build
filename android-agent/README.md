# CyberDefence AI — Android phone agent

The Android preview app connects a phone to the CyberDefence AI dashboard and reports a limited set of Android security settings. It is a device-posture reporter, **not a full antivirus app**.

## Simple setup

1. Sign in to the CyberDefence AI dashboard and choose **Add device**.
2. Install the Android test app if it is not already installed.
3. Return to the dashboard and tap **Open app and connect phone**.
4. The app receives a one-use setup link, saves its device credential in Android Keystore and sends its first device check.
5. The dashboard shows **Connected** only after a real heartbeat is received. **Check my device** opens the app and starts its supported device-posture check.

The app does not display connection keys or require copying and pasting them. It checks Android settings and up to 40 launcher-visible apps; it does not read messages, photos, personal files or passwords. The one-use link expires after 30 minutes. If setup expires or the phone needs reconnecting, use **Reconnect** beside that existing Android device in the dashboard. This creates a fresh link for the same device; when redeemed, previous sensor keys for that device are revoked.

## What the app currently reports

- Android version and security patch date.
- Screen-lock state, storage-encryption status, ADB and developer-options state.
- A launcher-visible app inventory (up to 40 entries), including package/version, installer and signing-certificate fingerprint where available.
- A limited list of high-impact permissions declared by each inventoried app, such as camera, microphone, location, contacts, SMS and media access; where Android's PackageManager exposes it, the agent separately reports which requested permissions are marked granted in package metadata. This is not a live usage monitor; special app-operation access may require separate checks. A declaration or grant is not proof that a permission is actively used or that an app is malicious.
- Whether an inventoried app is marked debuggable by Android. This is a review signal, not proof of compromise or malicious intent.
- Device check-ins and selected posture findings.

The dashboard's **Check my device** and per-device **Check now** actions open the app using a secure app link and start a fresh posture check. Android marks only the supported quick posture-check task as completed; unsupported scan types are marked failed, not reported as completed. The app also schedules a periodic background check through Android JobScheduler. Android may defer background work depending on battery, network and manufacturer settings. The dashboard treats a heartbeat older than 45 minutes as offline and refreshes the displayed status every 30 seconds while the page is open.

## What it does not do

- It does not perform a full file or malware scan.
- It does not identify every malicious app or remove/clean infected files.
- It does not monitor all running processes or network traffic.
- It does not yet provide production VPN protection. Version 0.4.3-preview contains the WireGuard tunnel engine and connection controls, but the gateway and Supabase peer functions are not deployed, so no customer internet traffic is protected yet.
- It does not provide an independent firewall, verified kill switch/lockdown, quarantine or automatic remediation.
- A queued scan request is not proof that a malware scan has run.

## Build and testing

Current preview version: **0.4.3-preview** (version code 20). The granted-permission telemetry uses Android package metadata at inventory time; it is not a live permission-use monitor. The 0.4.2 preview passed pairing, permission-transparency and VPN contract checks, Android lint, APK compilation, merged-manifest WireGuard service verification, and hosted Android 15 emulator installation and launch in [workflow 51079494071](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/51079494071). This run includes the stricter Connected-state check for an active Android VPN transport, DNS and both default routes, plus safe peer-removal recovery that distinguishes server revocation from local tunnel/key cleanup. Version 0.3.13 added transparent reporting of Android's debuggable-app flag. Version 0.3.15 separately reports runtime-granted sensitive permissions, validates that grants are allowlisted and declared, and retains the distinction between permission access and malware evidence.

The debug APK is a test artifact, not a signed Play Store release. The emulator test verifies installation, launch and deep-link routing; its deliberately invalid pairing code does not prove successful live Supabase pairing. Physical-phone installation, live pairing, heartbeat delivery and background-check behavior still require real-device testing.

## WireGuard VPN preview 0.4.3

The Android agent now embeds the official WireGuard tunnel library from Maven Central and uses its Go userspace backend. The app generates a device key pair, keeps the private key encrypted with Android Keystore, sends only the public key to the authenticated Supabase peer-provisioning function, validates the returned dual-stack configuration, and exposes one-tap connect/disconnect and peer-removal controls.

The official WireGuard backend uses Android's `VpnService` API and applies its full-tunnel routing behaviour when both default routes are configured. The build enables Java 17 desugaring and uses the upstream library's current 16-KB page-size-compatible native build.

This is still a preview. The gateway host, TLS control endpoint, DNS resolver, firewall policy and Supabase gateway secrets are not deployed. The cloud Android emulator validates build/install/launch only; it does not prove real-phone VPN traffic, reconnect, DNS, IPv4/IPv6 leak protection, lockdown or kill-switch behaviour. Do not label VPN protection active until those tests pass on physical Android devices.
