# iOS shared core — development foundation

This package contains the shared Swift core and the initial CyberDefence AI SwiftUI iPhone app.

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

The macOS 26 cloud workflow passed run [50990495559](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50990495559): all 7 initial Swift pairing-link tests passed, and the shared core compiled for both iOS Simulator and iPhone device architectures using Xcode 27 / Swift 6.2. Pairing redemption, Keychain storage and X25519 key-pair regression tests have since been added. The full app workflow now also generates an Xcode project, builds for iOS Simulator, installs and launches on a cloud iPhone Simulator, and opens a pairing deep link. Its latest queued run was cancelled before producing build logs, so the app build and Simulator smoke test remain unverified. A passing package build does not verify the app UI, VPN entitlement, packet tunnel behavior or a physical iPhone.
