# iOS shared core — development foundation

The `CyberDefenceCore` local Swift package lives in `ios-agent/CyberDefenceCore`; the initial CyberDefence AI SwiftUI iPhone app lives in `ios-agent/App`.

Current scope:
- Strictly validate the one-use `cyberdefenceai://pair?code=...` deep link format used by the Android agent and backend.
- Redeem one-use pairing codes through the existing Supabase pairing function, validate the returned sensor-key format and hide transport details from customer-facing errors.
- Store the sensor credential in Apple Keychain; on iOS the item is device-only and available after the first unlock for background work.
- Generate WireGuard-compatible X25519 key pairs with CryptoKit and validate peer public keys, endpoints, allowed routes, DNS addresses and keepalive settings. The private key stays on-device in a separate device-only Keychain item; only the public key is intended for backend registration.
- Present a simple iPhone connection screen, redeem one-use pairing links, store the sensor credential in Keychain and send server-authenticated basic device heartbeats.
- Clearly disclose that this preview does not provide an iOS VPN tunnel, malware scanning or antivirus removal.
- Reject wrong schemes/hosts, duplicate parameters, unexpected query parameters, malformed credentials and URL fragments.
- No secret or pairing credential logging.

The SwiftUI app and basic pairing/heartbeat flow now exist. The NetworkExtension Packet Tunnel Provider, production WireGuard runtime, real VPN gateway configuration, iOS antivirus capability and physical iPhone testing remain outstanding.

The macOS 26 cloud workflow passed run [50990495559](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50990495559): all 7 initial Swift pairing-link tests passed, and the shared core compiled for both iOS Simulator and iPhone device architectures using Xcode 27 / Swift 6.2. Pairing redemption, Keychain storage and X25519 key-pair regression tests have since been added. The full app workflow generates an Xcode project with XcodeGen, builds for iOS Simulator, installs and launches on a cloud iPhone Simulator, and opens a pairing deep link. The first attempt exposed an XcodeGen local-package path issue; the Swift package is now in a dedicated directory and the corrected cloud run has been triggered. The app build and Simulator smoke test remain unverified until that run passes. A passing package build does not verify the app UI, VPN entitlement, packet tunnel behavior or a physical iPhone.


## Current cloud verification checkpoint

The Android 0.3.11 build has now passed the hosted Android 15 emulator smoke test, including APK installation, app launch and the pairing deep-link launch. Windows x64 has passed both hosted Linux cross-publishing and native Windows checks, including install/service/uninstall and posture/Defender self-tests. The iOS shared Swift core has passed its unit tests and simulator/device-architecture compilation; the complete SwiftUI app generation and simulator launch are still awaiting a clean successful run.
