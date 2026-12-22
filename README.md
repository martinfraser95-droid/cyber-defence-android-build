# CyberDefence AI cloud build and verification workspace

This repository hosts free public cloud workflows for Android, Windows, iOS and dashboard build verification. The production source dashboard remains in the CyberDefence AI application repository.

## Android agent

- Current preview: **0.3.11** (version code 12).
- Toolchain: Android Gradle Plugin 9.5.0, Gradle 9.9.4, Java 17, Android API 36, Build Tools 36.0.0.
- Lint and debug APK compilation passed.
- Android 15/API 35 cloud emulator run 51014377120 installed the APK, confirmed the main activity resumed, and delivered a correctly shaped one-use pairing deep link.
- The agent reports selected Android security settings and a limited launcher-visible app inventory. It is not a full antivirus scanner, malware remover, VPN, firewall or automatic containment product.
- Physical Android pairing and background behavior remain untested.

## Windows agent

- The native Windows build and service-install smoke test passed in run 51006912262.
- The canonical project file now targets **.NET 10 LTS** with current 10.0.16 Windows Services and DPAPI packages.
- Both native Windows and Linux cross-build workflows install .NET 10 and override the older project file embedded in the source archive with the checked-in project file.
- Microsoft Defender Quick Scan is used where available; this is not an independent CyberDefence malware engine.

## iOS app

- `ios-agent/CyberDefenceCore` contains the Swift 6.2 shared core.
- The SwiftUI app handles one-use pairing, device-only Keychain storage and basic verified heartbeat.
- The macOS 26 / Xcode 27 cloud workflow previously passed shared-core tests and compiled for Simulator and iPhone device architectures.
- The full app/Simulator workflow now uses an explicit `App/Info.plist` and a dedicated local Swift package path; its corrected cloud run is queued.
- The NetworkExtension Packet Tunnel Provider, production WireGuard runtime/gateway, antivirus scanning and physical iPhone verification remain outstanding.

## Dashboard and public website

- A full Node.js 26.13.1 / npm 11.20.0 dashboard production build passed in run 51015022252.
- The build runs all security regression tests, `npm audit --audit-level=high` (zero vulnerabilities), and a Vite production build.
- The cloud smoke test fetched the public homepage, separate dashboard entry, magic-link callback script, and draft privacy/terms pages.
- The main website route is `/`; the secure React dashboard is `/dashboard/`. Authentication callback parameters are preserved while routing from the homepage to the dashboard.

## Release rule

No feature is labelled fully active until its own tests pass. Cloud simulators do not replace real-device verification, independent penetration testing or an independent security review. A debug APK or unsigned iOS build is not a production release.
