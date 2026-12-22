# iOS shared core — development foundation

The `CyberDefenceCore` local Swift package lives in `ios-agent/CyberDefenceCore`; the CyberDefence AI SwiftUI iPhone app lives in `ios-agent/App`.

## Implemented foundation

- Strictly validate the one-use `cyberdefenceai://pair?code=...` deep link format used by the Android agent and backend.
- Redeem one-use pairing codes through the existing Supabase pairing function, validate the returned sensor-key format and hide transport details from customer-facing errors.
- Store the sensor credential in Apple Keychain; the item is device-only and available after the first unlock.
- Generate WireGuard-compatible X25519 key pairs with CryptoKit and validate peer public keys, endpoints, allowed routes, DNS addresses and keepalive settings. The private key stays on-device in a separate device-only Keychain item; only the public key is intended for backend registration.
- Present a simple iPhone connection screen, redeem one-use pairing links, store the device credential and send server-authenticated basic device heartbeats.
- Reject wrong schemes/hosts, duplicate parameters, unexpected query parameters, malformed credentials and URL fragments.
- Avoid logging secrets or pairing credentials.

## Explicit limitations

The current app is a device-enrolment and basic check-in preview. It does **not** provide an iOS VPN tunnel, malware scanning or antivirus removal. The NetworkExtension Packet Tunnel Provider, production WireGuard runtime, gateway provisioning, iOS antivirus capability, Apple signing/entitlement work and physical iPhone testing remain outstanding. The screen must continue to show VPN and antivirus as unavailable until those capabilities are implemented and verified.

## Cloud verification

The macOS 26 cloud workflow run [51040984289](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/51040984289) completed successfully, including all build and Simulator steps:
- Swift unit tests passed.
- Shared core compiled for iOS Simulator arm64 and iPhone device arm64.
- XcodeGen generated the application project.
- The SwiftUI app built for iOS Simulator.
- The app installed and launched in a cloud iPhone Simulator, and the pairing deep link was opened.

**Run-status qualification:** The overall workflow conclusion is **success**. The smoke test opens a deliberately invalid test pairing code; it does not prove successful live Supabase pairing, a real iPhone installation, VPN traffic tunnelling, antivirus behavior, Apple production signing or production readiness.

## Next implementation milestones

1. Add a NetworkExtension Packet Tunnel Provider target and required Apple capabilities.
2. Integrate a maintained WireGuard tunnel runtime and test tunnel lifecycle and traffic routing in supported Apple test environments.
3. Add secure backend peer registration, gateway provisioning, key rotation and revocation.
4. Add only iOS security features permitted by Apple's platform APIs and clearly disclose platform limitations.
5. Complete signed-device testing and security review before marking protection active.

## WireGuard packet tunnel integration status

The iOS project now contains a dedicated Network Extension target (`CyberDefencePacketTunnel`) and a provider implementation that calls the pinned upstream WireGuardKit adapter. The provider accepts a narrowly defined configuration dictionary (client private key, assigned tunnel addresses, server public key, endpoint, allowed routes and DNS servers), validates the fields, and starts/stops the WireGuard adapter inside the packet-tunnel process.

The cloud iOS workflow prepares the upstream WireGuardKit Swift/C sources and builds its Go backend for iPhone arm64 and Apple Silicon simulator arm64 before generating the Xcode project. This is being validated in CI; do not treat the iOS VPN as available until that build and subsequent device/gateway traffic tests pass.

Still required before a production VPN can be enabled:
- Cloud-compile and simulator-test the new one-tap VPN UI, `VPNConnectionController`, and `VPNPeerProvisioningClient`. The app now requests a server-issued dual-stack peer using only its public key, then installs the iOS profile and observes system status. The matching Supabase provisioning/revocation functions are committed but not deployed, and no gateway endpoint/secrets are configured yet.
- Secure provisioning of tunnel configuration from a deployed gateway, including shared Keychain/access-group handling for private key material.
- A real WireGuard gateway with per-device peer registration, routing, DNS and egress.
- Signed builds with Apple Network Extension entitlement approval and provisioning profiles.
- Real iPhone tests covering connect, disconnect, reconnect, DNS, IPv4/IPv6 leak protection, route coverage, and failure/kill-switch behaviour.

The provider is not connected to a production gateway yet, and no VPN traffic is currently protected by this preview.
