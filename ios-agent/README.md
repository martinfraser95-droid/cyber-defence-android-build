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

The current app includes a real WireGuard NetworkExtension Packet Tunnel Provider, a WireGuardKit integration, secure Keychain sharing, and one-tap provisioning/profile controls. These source components are not yet a verified production VPN: the latest full cloud build still needs to complete, the provisioning functions are not deployed, and there is no live gateway. No malware scanning or antivirus removal is implemented for iOS. Apple production signing/entitlement approval and physical iPhone traffic testing remain outstanding.

## Cloud verification

The macOS 26 cloud workflow run [51040984289](https://github.com/martinfraser95-droid/cyber-defence-android-build/actions/runs/51040984289) completed successfully, including all build and Simulator steps:
- Swift unit tests passed.
- Shared core compiled for iOS Simulator arm64 and iPhone device arm64.
- XcodeGen generated the application project.
- The SwiftUI app built for iOS Simulator.
- The app installed and launched in a cloud iPhone Simulator, and the pairing deep link was opened.

**Run-status qualification:** The overall workflow conclusion is **success**. The smoke test opens a deliberately invalid test pairing code; it does not prove successful live Supabase pairing, a real iPhone installation, VPN traffic tunnelling, antivirus behavior, Apple production signing or production readiness.

## Next implementation milestones

1. Complete the full cloud build and Simulator validation of the Packet Tunnel target and pinned WireGuard runtime.
2. Deploy and harden the gateway plus authenticated Supabase provisioning/revocation functions.
3. Complete signed-device testing, Apple Network Extension entitlement approval, and IPv4/IPv6/DNS leak and kill-switch testing.
4. Add only iOS security features permitted by Apple's platform APIs and clearly disclose platform limitations.

## WireGuard packet tunnel integration status

The iOS project now contains a dedicated Network Extension target (`CyberDefencePacketTunnel`) and a provider implementation that calls the pinned upstream WireGuardKit adapter. The provider accepts a narrowly defined configuration dictionary containing only the server public key, endpoint, assigned tunnel addresses, allowed routes, DNS servers, MTU and keepalive settings. It reads the client private key from the shared device-only Keychain group, validates the tunnel configuration, and starts/stops the WireGuard adapter inside the packet-tunnel process. The app profile sets `includeAllNetworks = true` so iOS routes most network traffic through the tunnel and drops traffic when the tunnel transitions away from connected; some system and local-network traffic remains excluded by iOS.

The cloud iOS workflow prepares the upstream WireGuardKit Swift/C sources and builds its Go backend for iPhone arm64 and Apple Silicon simulator arm64 before generating the Xcode project. This is being validated in CI; do not treat the iOS VPN as available until that build and subsequent device/gateway traffic tests pass.

Still required before a production VPN can be enabled:
- Complete cloud compilation and Simulator testing of the one-tap VPN UI, `VPNConnectionController`, and `VPNPeerProvisioningClient`. The source now requests a server-issued dual-stack peer using only its public key, installs the iOS profile, observes system status, and displays the configured full-tunnel protection state. The latest full app/extension build is still pending validation.
- Deploy the matching Supabase provisioning/revocation functions and configure the gateway endpoint/control secret. The functions are committed but not deployed, and no live gateway endpoint/secrets are configured yet.
- Verify shared Keychain/access-group handling in signed builds; the app and extension source now declare the same access group, and the provider reads the private key from that group.
- A real WireGuard gateway with per-device peer registration, routing, DNS and egress.
- Signed builds with Apple Network Extension entitlement approval and provisioning profiles.
- Real iPhone tests covering connect, disconnect, reconnect, DNS, IPv4/IPv6 leak protection, route coverage, and failure/kill-switch behaviour.

The provider source is integrated, but it is not connected to a production gateway yet. No VPN traffic is currently protected by this preview.


## Required cloud build gate before an iOS release

The combined cross-platform preflight compiles the shared Swift core and checks the Packet Tunnel source contract. It does not, by itself, prove that the complete SwiftUI app and Network Extension build together. The pull-request compatibility workflow must also pass its Xcode build and simulator checks before the iOS app is treated as a verified build. Physical iPhone installation, Apple signing/entitlement approval, and live VPN traffic/leak tests remain separate release gates.
