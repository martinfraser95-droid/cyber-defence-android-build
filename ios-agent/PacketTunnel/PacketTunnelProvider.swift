import Foundation
import NetworkExtension
import WireGuardKit

/// Runs the upstream WireGuard engine inside Apple's packet-tunnel extension process.
/// Configuration is supplied by the containing app through NETunnelProviderProtocol.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var adapter: WireGuardAdapter?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              let tunnel = Self.makeTunnelConfiguration(configuration) else {
            completionHandler(PacketTunnelError.invalidConfiguration)
            return
        }

        let wireGuard = WireGuardAdapter(with: self) { level, message in
            // Never log configuration strings, private keys, or credentials.
            if level == .error {
                NSLog("[CyberDefenceAI VPN] %@", message)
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

    private static func makeTunnelConfiguration(_ values: [String: Any]) -> TunnelConfiguration? {
        guard let privateKeyText = values["privateKey"] as? String,
              let privateKey = PrivateKey(base64Key: privateKeyText),
              let addressTexts = values["addresses"] as? [String],
              !addressTexts.isEmpty,
              let serverKeyText = values["serverPublicKey"] as? String,
              let serverKey = PublicKey(base64Key: serverKeyText),
              let endpointText = values["endpoint"] as? String,
              let endpoint = Endpoint(from: endpointText),
              let allowedTexts = values["allowedIPs"] as? [String],
              !allowedTexts.isEmpty else { return nil }

        let addresses = addressTexts.compactMap(IPAddressRange.init(from:))
        let allowedIPs = allowedTexts.compactMap(IPAddressRange.init(from:))
        guard addresses.count == addressTexts.count,
              allowedIPs.count == allowedTexts.count else { return nil }

        var interface = InterfaceConfiguration(privateKey: privateKey)
        interface.addresses = addresses
        if let dnsTexts = values["dnsServers"] as? [String] {
            let dns = dnsTexts.compactMap(DNSServer.init(from:))
            guard dns.count == dnsTexts.count else { return nil }
            interface.dns = dns
        }
        if let mtu = values["mtu"] as? Int {
            guard (576...9000).contains(mtu) else { return nil }
            interface.mtu = UInt16(mtu)
        }

        var peer = PeerConfiguration(publicKey: serverKey)
        peer.endpoint = endpoint
        peer.allowedIPs = allowedIPs
        peer.persistentKeepAlive = 25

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
