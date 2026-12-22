import Foundation
import Testing
@testable import CyberDefenceCore

struct WireGuardPeerConfigurationTests {
    private let serverKey = Data(repeating: 0x42, count: 32).base64EncodedString()

    @Test func acceptsValidDualStackPeerConfiguration() throws {
        let config = try #require(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            allowedIPs: ["0.0.0.0/0", "::/0"],
            dnsServers: ["1.1.1.1", "2606:4700:4700::1111"],
            persistentKeepalive: 25
        ))

        #expect(config.serverPublicKey.count == 32)
        #expect(config.endpointPort == 51820)
        #expect(config.allowedIPs == ["0.0.0.0/0", "::/0"])
        #expect(config.dnsServers.count == 2)
        #expect(config.persistentKeepalive == 25)
        #expect(config.mtu == 1380)
    }

    @Test func acceptsLiteralIpv4AndIpv6Endpoints() {
        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "203.0.113.10",
            endpointPort: 51820,
            allowedIPs: ["10.0.0.0/8"]
        ) != nil)

        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "2001:db8::10",
            endpointPort: 51820,
            allowedIPs: ["fd00::/8"]
        ) != nil)
    }

    @Test func rejectsMalformedServerKeyAndEndpoint() {
        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: "not-a-key",
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            allowedIPs: ["0.0.0.0/0"]
        ) == nil)

        for host in ["", "localhost", "https://vpn.example.com", "vpn.example.com/path", "bad host.example"] {
            #expect(WireGuardPeerConfiguration(
                serverPublicKeyBase64: serverKey,
                endpointHost: host,
                endpointPort: 51820,
                allowedIPs: ["0.0.0.0/0"]
            ) == nil)
        }
    }

    @Test func rejectsInvalidPortsAndRoutes() {
        for port in [0, 65536] {
            #expect(WireGuardPeerConfiguration(
                serverPublicKeyBase64: serverKey,
                endpointHost: "vpn.example.com",
                endpointPort: port,
                allowedIPs: ["0.0.0.0/0"]
            ) == nil)
        }

        for route in ["0.0.0.0/33", "192.0.2.0/abc", "192.0.2.1", "2001:db8::/129", "not-an-ip/24"] {
            #expect(WireGuardPeerConfiguration(
                serverPublicKeyBase64: serverKey,
                endpointHost: "vpn.example.com",
                endpointPort: 51820,
                allowedIPs: [route]
            ) == nil)
        }
    }

    @Test func rejectsEmptyOrDuplicateRoutesAndInvalidDns() {
        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            allowedIPs: []
        ) == nil)

        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            allowedIPs: ["0.0.0.0/0", "0.0.0.0/0"]
        ) == nil)

        #expect(WireGuardPeerConfiguration(
            serverPublicKeyBase64: serverKey,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            allowedIPs: ["0.0.0.0/0"],
            dnsServers: ["not-an-ip"]
        ) == nil)
    }
    @Test func rejectsOutOfRangeTunnelMtu() {
        for mtu in [1279, 9001] {
            #expect(WireGuardPeerConfiguration(
                serverPublicKeyBase64: serverKey,
                endpointHost: "vpn.example.com",
                endpointPort: 51820,
                allowedIPs: ["0.0.0.0/0"],
                mtu: mtu
            ) == nil)
        }
    }

}
