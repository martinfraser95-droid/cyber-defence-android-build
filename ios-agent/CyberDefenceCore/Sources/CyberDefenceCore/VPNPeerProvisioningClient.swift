import Darwin
import Foundation

public struct ProvisionedVPNConfiguration: Equatable, Sendable {
    public let peer: WireGuardPeerConfiguration
    public let clientAddresses: [String]

    public init(peer: WireGuardPeerConfiguration, clientAddresses: [String]) {
        self.peer = peer
        self.clientAddresses = clientAddresses
    }
}

public enum VPNPeerProvisioningError: Error, Equatable {
    case invalidConfiguration
    case invalidInput
    case peerConflict
    case rejected
    case invalidResponse
    case transportFailure
}

public struct VPNPeerProvisioningClient: Sendable {
    private let provisionEndpoint: URL
    private let revokeEndpoint: URL
    private let publishableKey: String
    private let transport: any PairingHTTPTransport

    public init(
        supabaseURL: URL,
        publishableKey: String,
        transport: any PairingHTTPTransport = URLSessionPairingTransport()
    ) throws {
        guard supabaseURL.scheme == "https",
              supabaseURL.host != nil,
              supabaseURL.query == nil,
              supabaseURL.fragment == nil,
              !publishableKey.isEmpty
        else { throw VPNPeerProvisioningError.invalidConfiguration }

        let functionsURL = supabaseURL
            .appendingPathComponent("functions")
            .appendingPathComponent("v1")
        self.provisionEndpoint = functionsURL.appendingPathComponent("vpn-peer-provision")
        self.revokeEndpoint = functionsURL.appendingPathComponent("vpn-peer-revoke")
        self.publishableKey = publishableKey
        self.transport = transport
    }

    public func provision(
        credential: SensorCredential,
        keyPair: WireGuardKeyPair
    ) async throws -> ProvisionedVPNConfiguration {
        struct RequestBody: Encodable {
            let publicKey: String
            enum CodingKeys: String, CodingKey { case publicKey = "public_key" }
        }
        struct ResponseBody: Decodable {
            let ready: Bool
            let vpn: VPNPayload
        }
        struct VPNPayload: Decodable {
            let serverPublicKey: String
            let endpointHost: String
            let endpointPort: Int
            let clientAddresses: [String]
            let allowedIPs: [String]
            let dnsServers: [String]
            let mtu: Int
            let persistentKeepalive: Int

            enum CodingKeys: String, CodingKey {
                case serverPublicKey = "server_public_key"
                case endpointHost = "endpoint_host"
                case endpointPort = "endpoint_port"
                case clientAddresses = "client_addresses"
                case allowedIPs = "allowed_ips"
                case dnsServers = "dns_servers"
                case mtu
                case persistentKeepalive = "persistent_keepalive"
            }
        }

        var request = URLRequest(url: provisionEndpoint, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(publishableKey, forHTTPHeaderField: "apikey")
        request.setValue("Bearer \(credential.value)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(RequestBody(publicKey: keyPair.publicKeyBase64))

        let response: PairingHTTPResponse
        do {
            response = try await transport.send(request)
        } catch {
            throw VPNPeerProvisioningError.transportFailure
        }

        if response.statusCode == 409 { throw VPNPeerProvisioningError.peerConflict }
        guard response.statusCode == 200 else { throw VPNPeerProvisioningError.rejected }

        guard let payload = try? JSONDecoder().decode(ResponseBody.self, from: response.data),
              payload.ready,
              Self.isDualStackAddressSet(payload.vpn.clientAddresses),
              payload.vpn.allowedIPs.contains("0.0.0.0/0"),
              payload.vpn.allowedIPs.contains("::/0"),
              let peer = WireGuardPeerConfiguration(
                serverPublicKeyBase64: payload.vpn.serverPublicKey,
                endpointHost: payload.vpn.endpointHost,
                endpointPort: payload.vpn.endpointPort,
                allowedIPs: payload.vpn.allowedIPs,
                dnsServers: payload.vpn.dnsServers,
                persistentKeepalive: payload.vpn.persistentKeepalive,
                mtu: payload.vpn.mtu
              )
        else { throw VPNPeerProvisioningError.invalidResponse }

        return ProvisionedVPNConfiguration(peer: peer, clientAddresses: payload.vpn.clientAddresses)
    }

    public func revoke(credential: SensorCredential) async throws -> Bool {
        struct RevokeResponse: Decodable { let revoked: Bool }

        var request = URLRequest(url: revokeEndpoint, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(publishableKey, forHTTPHeaderField: "apikey")
        request.setValue("Bearer \(credential.value)", forHTTPHeaderField: "Authorization")
        request.httpBody = Data("{}".utf8)

        let response: PairingHTTPResponse
        do {
            response = try await transport.send(request)
        } catch {
            throw VPNPeerProvisioningError.transportFailure
        }
        guard response.statusCode == 200,
              let result = try? JSONDecoder().decode(RevokeResponse.self, from: response.data)
        else { throw VPNPeerProvisioningError.rejected }
        return result.revoked
    }

    private static func isDualStackAddressSet(_ addresses: [String]) -> Bool {
        guard addresses.count == 2 else { return false }
        let hasIPv4 = addresses.contains { value in
            let parts = value.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, parts[1] == "32" else { return false }
            var address = in_addr()
            return String(parts[0]).withCString { inet_pton(AF_INET, $0, &address) } == 1
        }
        let hasIPv6 = addresses.contains { value in
            let parts = value.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, parts[1] == "128" else { return false }
            var address = in6_addr()
            return String(parts[0]).withCString { inet_pton(AF_INET6, $0, &address) } == 1
        }
        return hasIPv4 && hasIPv6
    }
}
