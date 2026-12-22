#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
PROJECT = (ROOT / "project.yml").read_text()
PROVIDER = (ROOT / "PacketTunnel/PacketTunnelProvider.swift").read_text()
APP_VPN = (ROOT / "App/VPNConnectionController.swift").read_text()
APP_MODEL = (ROOT / "App/AppModel.swift").read_text()
CONTENT_VIEW = (ROOT / "App/ContentView.swift").read_text()
PROVISION_CLIENT = (ROOT / "CyberDefenceCore/Sources/CyberDefenceCore/VPNPeerProvisioningClient.swift").read_text()
PEER_CONFIG = (ROOT / "CyberDefenceCore/Sources/CyberDefenceCore/WireGuardPeerConfiguration.swift").read_text()
KEY_STORE = (ROOT / "CyberDefenceCore/Sources/CyberDefenceCore/KeychainWireGuardKeyStore.swift").read_text()
APP_INFO = (ROOT / "App/Info.plist").read_text()
TUNNEL_INFO = (ROOT / "PacketTunnel/Info.plist").read_text()
APP_ENTITLEMENTS = (ROOT / "App/CyberDefenceAI.entitlements").read_text()
TUNNEL_ENTITLEMENTS = (ROOT / "PacketTunnel/PacketTunnel.entitlements").read_text()
WORKFLOW = (ROOT.parent / ".github/workflows/ios-core-tests.yml").read_text()
COMPAT_WORKFLOW = (ROOT.parent / ".github/workflows/ios-compatibility-build.yml").read_text()
CORE_PACKAGE = (ROOT / "CyberDefenceCore/Package.swift").read_text()
HEARTBEAT_CLIENT = (ROOT / "CyberDefenceCore/Sources/CyberDefenceCore/AgentHeartbeatClient.swift").read_text()

DISCONNECT_BLOCK = APP_VPN.split("func disconnect() async throws {", 1)[1].split("func removeProfile()", 1)[0]
REMOVE_PROFILE_BLOCK = APP_VPN.split("func removeProfile() async throws {", 1)[1].split("func refreshStatus()", 1)[0]
DISCONNECT_AFTER_STOP = DISCONNECT_BLOCK.split("try await stopAndWait(manager.connection)", 1)[1]

checks = {
    "Xcode project declares a Packet Tunnel app extension": "CyberDefencePacketTunnel:" in PROJECT and "type: app-extension" in PROJECT,
    "extension links the upstream WireGuardKit product": "product: WireGuardKit" in PROJECT,
    "extension uses Apple's packet-tunnel entitlement": "packet-tunnel-provider" in TUNNEL_ENTITLEMENTS,
    "Packet Tunnel Info.plist declares the Keychain group exactly once": TUNNEL_INFO.count("CYBERDEFENCE_KEYCHAIN_ACCESS_GROUP") == 1,
    "app and extension share the same Keychain access group": "$(AppIdentifierPrefix)shop.cyberdefenceai.ios.shared" in APP_ENTITLEMENTS and "$(AppIdentifierPrefix)shop.cyberdefenceai.ios.shared" in TUNNEL_ENTITLEMENTS,
    "provider loads private key from Keychain": "SecItemCopyMatching" in PROVIDER and "shop.cyberdefenceai.ios.wireguard" in PROVIDER,
    "private key is not accepted from provider configuration": 'values["privateKey"]' not in PROVIDER,
    "provider validates and builds a WireGuard tunnel configuration": "makeTunnelConfiguration" in PROVIDER and "TunnelConfiguration(name:" in PROVIDER,
    "packet tunnel requires both IPv4 and IPv6 client addresses": 'addressTexts.count == 2' in PROVIDER and 'hasSuffix("/32")' in PROVIDER and 'hasSuffix("/128")' in PROVIDER,
    "packet tunnel requires both full-tunnel routes": 'allowedTexts.contains("0.0.0.0/0")' in PROVIDER and 'allowedTexts.contains("::/0")' in PROVIDER,
    "packet tunnel requires validated DNS resolvers": 'dnsTexts.count <= 4' in PROVIDER and 'dns.count == dnsTexts.count' in PROVIDER,
    "provider starts the WireGuard adapter": "start(tunnelConfiguration: tunnel)" in PROVIDER,
    "iOS distinguishes revoked credentials from temporary connection failures": "case unauthorized" in HEARTBEAT_CLIENT and "response.statusCode == 401" in HEARTBEAT_CLIENT and "catch AgentHeartbeatError.unauthorized" in APP_MODEL,
    "iOS guides revoked devices to local VPN cleanup": "showRevokedDeviceCredential()" in APP_MODEL and "Device access revoked" in APP_MODEL and "VPN cleanup pending" in APP_MODEL,
    "iOS removes the local profile even when gateway revocation cannot be confirmed": "gatewayRevocationConfirmed" in APP_MODEL and "try await vpnController.removeProfile()" in APP_MODEL and "Local VPN removed; server cleanup pending" in APP_MODEL,
    "iOS offers a retry action for pending gateway cleanup": 'vpnStatusTitle.contains("pending")' in CONTENT_VIEW and "Retry VPN cleanup" in CONTENT_VIEW,
    "iOS enables full-tunnel fail-closed routing": "tunnelProtocol.includeAllNetworks = true" in APP_VPN and "isKillSwitchEnabled = tunnelProtocol.includeAllNetworks" in APP_VPN,
    "iOS kill-switch state is synchronized with the app UI": "Publishers.CombineLatest(vpnController.$isConnected, vpnController.$isKillSwitchEnabled)" in APP_MODEL and "isVPNKillSwitchEnabled" in APP_MODEL and "VPN leak protection" in CONTENT_VIEW,
    "iOS warns that stopping the tunnel can block network traffic": "may block internet traffic until you reconnect or remove the profile" in APP_MODEL,
    "iOS provides confirmed VPN profile removal and explains server-side cleanup may remain pending": "showingRemoveVPNConfirmation" in CONTENT_VIEW and "Remove VPN profile" in CONTENT_VIEW and "server cleanup will be shown as pending" in CONTENT_VIEW,
    "iOS keeps full-tunnel routing configured when the tunnel is manually stopped": "isConnected = false" in DISCONNECT_AFTER_STOP and "isKillSwitchEnabled = false" not in DISCONNECT_AFTER_STOP,
    "iOS clears full-tunnel routing only when the profile is removed": "isKillSwitchEnabled = false" in REMOVE_PROFILE_BLOCK,
    "iOS clears kill-switch state only after profile removal": "isKillSwitchEnabled = false" in APP_VPN,
    "provider stops the WireGuard adapter": "adapter.stop" in PROVIDER,
    "provider keeps upstream tunnel error logs free of peer details": "level, _ in" in PROVIDER and "Tunnel engine reported an error." in PROVIDER and "NSLog(\"[CyberDefenceAI VPN] %@\", message)" not in PROVIDER,
    "peer config validates tunnel MTU": "(1280...9000).contains(mtu)" in PEER_CONFIG,
    "app passes validated MTU to tunnel extension": '"mtu": peer.mtu' in APP_VPN,
    "extension enforces tunnel MTU": "(1280...9000).contains(mtu)" in PROVIDER,
    "app passes validated persistent keepalive": '"persistentKeepalive": Int(peer.persistentKeepalive)' in APP_VPN,
    "extension validates and applies persistent keepalive": 'values["persistentKeepalive"]' in PROVIDER and "peer.persistentKeepAlive = UInt16(keepalive)" in PROVIDER,
    "app stores the private key in Keychain": "keyStore.save(keyPair)" in APP_VPN,
    "app and extension resolve the same Keychain group at runtime": "CYBERDEFENCE_KEYCHAIN_ACCESS_GROUP" in APP_INFO and "CYBERDEFENCE_KEYCHAIN_ACCESS_GROUP" in TUNNEL_INFO and "$(AppIdentifierPrefix)shop.cyberdefenceai.ios.shared" in APP_INFO and "$(AppIdentifierPrefix)shop.cyberdefenceai.ios.shared" in TUNNEL_INFO,
    "Keychain store applies the explicit access group": "kSecAttrAccessGroup" in KEY_STORE and "accessGroup: String? = nil" in KEY_STORE,
    "VPN preference callbacks use explicit throwing-continuation types": APP_VPN.count("CheckedContinuation<Void, Error>") == 3 and "CheckedContinuation<[NETunnelProviderManager], Error>" in APP_VPN,
    "VPN controller receives its Keychain group without overriding NSObject.init": "init(accessGroup: String) throws" in APP_VPN and "VPNConnectionController(accessGroup: vpnKeychainAccessGroup)" in APP_MODEL and "override init() throws" not in APP_VPN,
    "VPN app controller passes the configured access group": "KeychainWireGuardKeyStore(accessGroup: accessGroup)" in APP_VPN,
    "Packet Tunnel lookup applies the explicit access group": "kSecAttrAccessGroup as String: accessGroup" in PROVIDER,
    "app installs the native Network Extension VPN profile": "NETunnelProviderManager()" in APP_VPN and "saveToPreferences" in APP_VPN,
    "app starts the configured packet tunnel": "startVPNTunnel()" in APP_VPN,
    "app observes actual system VPN status changes": "NEVPNStatusDidChange" in APP_VPN and "refreshStatus()" in APP_VPN,
    "provisioning client sends only the device public key": "RequestBody(publicKey: keyPair.publicKeyBase64)" in PROVISION_CLIENT and "private_key" not in PROVISION_CLIENT,
    "provisioning client authenticates with the device sensor credential": "Bearer \\(credential.value)" in PROVISION_CLIENT,
    "app provisions peer before starting the tunnel": "client.provision(credential: credential, keyPair: keyPair)" in APP_MODEL and "vpnController.connect(" in APP_MODEL,
    "app exposes one-tap VPN controls": "Connect VPN" in CONTENT_VIEW and "Stop VPN (leak protection stays on)" in CONTENT_VIEW,
    "app exposes safe prior-peer revocation recovery": "revokeVPNProfile()" in APP_MODEL and "Remove previous VPN profile" in CONTENT_VIEW,
    "app removes the saved system VPN profile after peer revocation": "removeProfile()" in APP_MODEL and "removeFromPreferences" in APP_VPN,
    "app distinguishes server revocation from local profile/key cleanup failures": "gatewayRevocationConfirmed" in APP_MODEL and "Local VPN cleanup pending" in APP_MODEL and "Local VPN key cleanup pending" in APP_MODEL and "Local VPN removed; server cleanup pending" in APP_MODEL,
    "app waits for iOS to confirm VPN stop before removal": "stopAndWait(manager.connection)" in APP_VPN and "disconnectTimedOut" in APP_VPN and "Task.sleep(nanoseconds: 100_000_000)" in APP_VPN,
    "app does not persist private key in provider configuration": '"privateKey": keyPair' not in APP_VPN and '"privateKey"' not in APP_VPN,
    "shared core supports Swift 6.1 compatibility": CORE_PACKAGE.startswith("// swift-tools-version: 6.1"),
    "app and Packet Tunnel use Swift 5 language mode for upstream WireGuard concurrency compatibility": PROJECT.count('SWIFT_VERSION: "5.0"') == 2 and "SWIFT_VERSION=5.0" in COMPAT_WORKFLOW,
    "cloud build pins the upstream WireGuard source": "2fec12a6e1f6e3460b6ee483aa00ad29cddadab1" in WORKFLOW,
    "cloud build creates the local WireGuard Swift package": "cp -R /tmp/wireguard-apple/Sources/WireGuardKit " in WORKFLOW,
    "cloud builds raise WireGuard package manifest to supported tools version": "swift-tools-version:5.5" in WORKFLOW and "swift-tools-version:5.5" in COMPAT_WORKFLOW,
    "cloud builds apply a typed Swift 6-compatible WireGuard concurrentMap patch": (
        "Array+ConcurrentMap.swift" in WORKFLOW and "queue.sync(execute: work)" in WORKFLOW and "@escaping (Element) -> U" in WORKFLOW and
        "Array+ConcurrentMap.swift" in COMPAT_WORKFLOW and "queue.sync(execute: work)" in COMPAT_WORKFLOW and "@escaping (Element) -> U" in COMPAT_WORKFLOW
    ),
    "cloud build imports Darwin system types in WireGuard C module": "WireGuardKitC.h" in WORKFLOW and "sys/types.h" in WORKFLOW,
    "cloud build compiles iPhone WireGuard backend": "PLATFORM_NAME=iphoneos ARCHS=arm64" in WORKFLOW,
    "cloud build compiles simulator WireGuard backend using iOS target and simulator SDK": "PLATFORM_NAME=iphoneos ARCHS=arm64 SDKROOT=\"$(xcrun --sdk iphonesimulator --show-sdk-path)\"" in WORKFLOW,
    "extension has a local WireGuard library search path": "Vendor/WireGuardKit/lib/$(PLATFORM_NAME)" in PROJECT,
}

failed = [name for name, ok in checks.items() if not ok]
for name, ok in checks.items():
    print(("PASS" if ok else "FAIL") + " " + name)
if failed:
    print(f"{len(failed)} packet tunnel contract check(s) failed", file=sys.stderr)
    raise SystemExit(1)
print(f"All {len(checks)} packet tunnel contract checks passed")
