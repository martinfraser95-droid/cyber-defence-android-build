# iOS shared core — development foundation

This package is the shared, platform-neutral foundation for the future CyberDefence AI iOS app and Packet Tunnel extension.

Current scope:
- Strictly validate the one-use `cyberdefenceai://pair?code=...` deep link format used by the Android agent and backend.
- Reject wrong schemes/hosts, duplicate parameters, unexpected query parameters, malformed credentials and URL fragments.
- No secret or pairing credential logging.

This is not yet an iOS app, VPN or antivirus product. The next engineering stages are the SwiftUI app, secure pairing client, Keychain-backed sensor credential storage, NetworkExtension Packet Tunnel Provider, WireGuard integration and real gateway configuration.

The macOS cloud workflow runs Swift tests and compiles the shared core for iOS Simulator and iPhone device architectures. A passing package build does not verify the app UI, VPN entitlement, packet tunnel behavior or a physical iPhone.
