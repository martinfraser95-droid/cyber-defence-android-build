# iOS shared core — development foundation

This package is the shared, platform-neutral foundation for the future CyberDefence AI iOS app and Packet Tunnel extension.

Current scope:
- Strictly validate the one-use `cyberdefenceai://pair?code=...` deep link format used by the Android agent and backend.
- Redeem one-use pairing codes through the existing Supabase pairing function, validate the returned sensor-key format and hide transport details from customer-facing errors.
- Store the sensor credential in Apple Keychain; on iOS the item is device-only and available after the first unlock for background work.
- Generate WireGuard-compatible X25519 key pairs with CryptoKit and validate peer public keys, endpoints, allowed routes, DNS addresses and keepalive settings. The private key stays on-device in a separate device-only Keychain item; only the public key is intended for backend registration.
- Reject wrong schemes/hosts, duplicate parameters, unexpected query parameters, malformed credentials and URL fragments.
- No secret or pairing credential logging.

This is not yet an iOS app, VPN or antivirus product. The next engineering stages are the SwiftUI app, secure pairing client, Keychain-backed sensor credential storage, NetworkExtension Packet Tunnel Provider, WireGuard integration and real gateway configuration.

The macOS 26 cloud workflow passed run [50990495559](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/50990495559): all 7 initial Swift pairing-link tests passed, and the shared core compiled for both iOS Simulator and iPhone device architectures using Xcode 27 / Swift 6.2. Pairing redemption, Keychain storage and X25519 key-pair regression tests have since been added; their updated cloud run is pending. A passing package build does not verify the app UI, VPN entitlement, packet tunnel behavior or a physical iPhone.
