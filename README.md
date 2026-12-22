# CyberDefence AI mobile agent cloud builds

This repository holds the canonical Android agent preview and the shared Swift foundation for future iOS development. It also hosts free public cloud workflows for dependency auditing and mobile-platform compilation.

## Android agent

- Current preview: **0.3.11** (version code 12).
- Latest verified debug build: [run 50989063271](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50989063271).
- Toolchain: Android Gradle Plugin 9.5.0, Gradle 9.9.4, Java 17, Android API 36, Build Tools 36.0.0.
- The build passed lint and 30 pairing/posture contract checks. Its debug APK is not a signed production release.
- The agent reports selected Android security settings and a limited launcher-visible app inventory. It is not a full antivirus scanner, malware remover, VPN, firewall or automatic containment product.
- A cloud Android 16 emulator smoke test is being added to verify install, launch and pairing deep-link handling. Do not treat it as passed until a workflow run completes successfully.

## iOS foundation

- `ios-agent/` contains a Swift 6.2 shared core.
- It strictly validates the one-use `cyberdefenceai://pair?code=...` link format, redeems codes through the existing backend, validates returned sensor credentials, and stores them in Keychain.
- It generates WireGuard-compatible X25519 key pairs using CryptoKit, keeps private keys in device-only Keychain storage, and validates peer endpoints/routes/DNS. The expanded tests are running in the macOS cloud workflow; no tunnel is active yet.
- The macOS 26 / Xcode 27 cloud workflow passed 7 tests and compiled the shared core for both iOS Simulator and iPhone device architectures: [run 50990495559](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50990495559).
- A SwiftUI iPhone app now handles one-use pairing, device-only Keychain storage and basic verified heartbeat. Its expanded cloud build and Simulator smoke test are pending. The NetworkExtension Packet Tunnel Provider, actual WireGuard runtime/gateway, antivirus scanning and physical iPhone verification remain outstanding.

## Free cloud workflows

- Android debug build, lint, pairing contract checks and emulator smoke test.
- iOS shared-core tests and iOS SDK compilation on macOS.
- Dashboard dependency lockfile generation, clean `npm ci` and `npm audit` using only the public dependency manifest (no private dashboard source or secrets).

No preview build is labelled production-ready until its actual platform tests pass.
