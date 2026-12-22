import Foundation
import Darwin

/// Validated server-side peer details. The device's private key is deliberately not part of this type.
public struct WireGuardPeerConfiguration: Equatable, Sendable {
    public let serverPublicKey: Data
    public let endpointHost: String
    public let endpointPort: UInt16
    public let allowedIPs: [String]
    public let dnsServers: [String]
    public let persistentKeepalive: UInt16
    public let mtu: Int

    public init?(
        serverPublicKeyBase64: String,
        endpointHost: String,
        endpointPort: Int,
        allowedIPs: [String],
        dnsServers: [String] = [],
        persistentKeepalive: Int = 25,
        mtu: Int = 1380
    ) {
        guard let publicKey = Data(base64Encoded: serverPublicKeyBase64),
              publicKey.count == 32,
              Self.isValidEndpointHost(endpointHost),
              (1...65535).contains(endpointPort),
              !allowedIPs.isEmpty,
              allowedIPs.allSatisfy(Self.isValidCIDR),
              Set(allowedIPs).count == allowedIPs.count,
              dnsServers.allSatisfy(Self.isIPAddress),
              Set(dnsServers).count == dnsServers.count,
              (0...65535).contains(persistentKeepalive),
              (1280...9000).contains(mtu)
        else { return nil }

        self.serverPublicKey = publicKey
        self.endpointHost = endpointHost
        self.endpointPort = UInt16(endpointPort)
        self.allowedIPs = allowedIPs
        self.dnsServers = dnsServers
        self.persistentKeepalive = UInt16(persistentKeepalive)
        self.mtu = mtu
    }

    private static func isIPAddress(_ value: String) -> Bool {
        guard !value.isEmpty, !value.contains(where: { $0.isWhitespace }) else { return false }
        var ipv4 = in_addr()
        if value.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 { return true }
        var ipv6 = in6_addr()
        return value.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1
    }

    private static func isValidCIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              isIPAddress(String(parts[0]))
        else { return false }

        let maxPrefix = parts[0].contains(":") ? 128 : 32
        return (0...maxPrefix).contains(prefix)
    }

    private static func isValidEndpointHost(_ host: String) -> Bool {
        guard !host.isEmpty,
              host.utf8.count <= 253,
              !host.contains(where: { $0.isWhitespace }),
              !host.contains("/"),
              !host.contains("://")
        else { return false }

        if isIPAddress(host) { return true }

        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        let labelPattern = #"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"#
        return labels.allSatisfy {
            $0.utf8.count <= 63 && $0.range(of: labelPattern, options: .regularExpression) != nil
        }
    }
}
