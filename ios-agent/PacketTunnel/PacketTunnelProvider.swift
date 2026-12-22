import Foundation
import NetworkExtension
import Security
import WireGuardKit

/// Runs the upstream WireGuard engine inside Apple's packet-tunnel extension process.
/// Configuration is supplied by the containing app through NETunnelProviderProtocol.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var adapter: WireGuardAdapter?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              let privateKey = Self.loadPrivateKeyFromSharedKeychain(),
              let tunnel = Self.makeTunnelConfiguration(configuration, privateKeyBase64: privateKey) else {
            completionHandler(PacketTunnelError.invalidConfiguration)
            return
        }

        let wireGuard = WireGuardAdapter(with: self) { level, _ in
            // Upstream error text can include endpoint or peer details. Keep logs generic.
            if level == .error {
                NSLog("[CyberDefenceAI VPN] Tunnel engine reported an error.")
            }
        }
        adapter = wireGuard
        wireGuard.start(tunnelConfiguration: tunnel) { error in
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        guard let adapter else {
            completionHandler()
            return
        }
        adapter.stop { [weak self] _ in
            self?.adapter = nil
            completionHandler()
        }
    }

    private static func loadPrivateKeyFromSharedKeychain() -> String? {
        guard let accessGroup = Bundle.main.object(forInfoDictionaryKey: "CYBERDEFENCE_KEYCHAIN_ACCESS_GROUP") as? String,
              !accessGroup.isEmpty, !accessGroup.contains("$(") else { return nil }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "shop.cyberdefenceai.ios.wireguard",
            kSecAttrAccount as String: "wireguard-private-key",
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let encoded = String(data: data, encoding: .utf8),
              PrivateKey(base64Key: encoded) != nil else { return nil }
        return encoded
    }

    private static func makeTunnelConfiguration(_ values: [String: Any], privateKeyBase64: String) -> TunnelConfiguration? {
        guard let privateKey = PrivateKey(base64Key: privateKeyBase64),
              let addressTexts = values["addresses"] as? [String],
              addressTexts.count == 2,
              addressTexts.contains(where: { $0.hasSuffix("/32") }),
              addressTexts.contains(where: { $0.hasSuffix("/128") }),
              let serverKeyText = values["serverPublicKey"] as? String,
              let serverKey = PublicKey(base64Key: serverKeyText),
              let endpointText = values["endpoint"] as? String,
              let endpoint = Endpoint(from: endpointText),
              let allowedTexts = values["allowedIPs"] as? [String],
              allowedTexts.contains("0.0.0.0/0"),
              allowedTexts.contains("::/0"),
              let dnsTexts = values["dnsServers"] as? [String],
              !dnsTexts.isEmpty, dnsTexts.count <= 4 else { return nil }

        let addresses = addressTexts.compactMap(IPAddressRange.init(from:))
        let allowedIPs = allowedTexts.compactMap(IPAddressRange.init(from:))
        guard addresses.count == addressTexts.count,
              allowedIPs.count == allowedTexts.count else { return nil }

        var interface = InterfaceConfiguration(privateKey: privateKey)
        interface.addresses = addresses
        let dns = dnsTexts.compactMap(DNSServer.init(from:))
        guard dns.count == dnsTexts.count else { return nil }
        interface.dns = dns
        if let mtu = values["mtu"] as? Int {
            guard (1280...9000).contains(mtu) else { return nil }
            interface.mtu = UInt16(mtu)
        }

        var peer = PeerConfiguration(publicKey: serverKey)
        peer.endpoint = endpoint
        peer.allowedIPs = allowedIPs
        if let keepalive = values["persistentKeepalive"] as? Int {
            guard (0...65535).contains(keepalive) else { return nil }
            peer.persistentKeepAlive = UInt16(keepalive)
        } else {
            peer.persistentKeepAlive = 25
        }

        return TunnelConfiguration(name: "CyberDefence AI", interface: interface, peers: [peer])
    }
}

private enum PacketTunnelError: LocalizedError {
    case invalidConfiguration

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration:
            return "The VPN server configuration is incomplete or invalid."
        }
    }
}
