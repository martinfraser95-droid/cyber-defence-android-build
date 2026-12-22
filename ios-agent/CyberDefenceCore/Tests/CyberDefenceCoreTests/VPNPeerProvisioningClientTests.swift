import Foundation
import Testing
@testable import CyberDefenceCore

private struct CapturedVPNRequest: Sendable {
    let url: URL
    let method: String?
    let apiKey: String?
    let authorization: String?
    let body: Data?
}

private actor VPNRequestRecorder {
    private var captured: CapturedVPNRequest?
    func record(_ request: URLRequest) {
        captured = CapturedVPNRequest(
            url: request.url!,
            method: request.httpMethod,
            apiKey: request.value(forHTTPHeaderField: "apikey"),
            authorization: request.value(forHTTPHeaderField: "Authorization"),
            body: request.httpBody
        )
    }
    func value() -> CapturedVPNRequest? { captured }
}

private struct StubVPNTransport: PairingHTTPTransport {
    let response: PairingHTTPResponse
    let recorder: VPNRequestRecorder
    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        await recorder.record(request)
        return response
    }
}

private struct FailingVPNTransport: PairingHTTPTransport {
    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        throw URLError(.notConnectedToInternet)
    }
}

struct VPNPeerProvisioningClientTests {
    private let sensorKey = "cdef_" + String(repeating: "b", count: 64)
    private let clientKeyPair = WireGuardKeyPair(
        privateKeyBase64: Data(repeating: 0x11, count: 32).base64EncodedString()
    )!
    private let serverPublicKey = Data(repeating: 0x42, count: 32).base64EncodedString()

    private func provisionResponse(
        addresses: [String] = ["10.77.0.2/32", "fd77:77::2/128"],
        routes: [String] = ["0.0.0.0/0", "::/0"],
        mtu: Int = 1380
    ) throws -> PairingHTTPResponse {
        let payload: [String: Any] = [
            "ready": true,
            "vpn": [
                "server_public_key": serverPublicKey,
                "endpoint_host": "vpn.example.com",
                "endpoint_port": 51820,
                "client_addresses": addresses,
                "allowed_ips": routes,
                "dns_servers": ["10.77.0.1", "fd77:77::1"],
                "mtu": mtu,
                "persistent_keepalive": 25
            ]
        ]
        return PairingHTTPResponse(statusCode: 200, data: try JSONSerialization.data(withJSONObject: payload))
    }

    @Test func provisionsDualStackPeerUsingOnlyPublicKey() async throws {
        let recorder = VPNRequestRecorder()
        let client = try VPNPeerProvisioningClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: StubVPNTransport(response: try provisionResponse(), recorder: recorder)
        )
        let result = try await client.provision(
            credential: SensorCredential(value: sensorKey)!,
            keyPair: clientKeyPair
        )

        #expect(result.clientAddresses == ["10.77.0.2/32", "fd77:77::2/128"])
        #expect(result.peer.endpointHost == "vpn.example.com")
        #expect(result.peer.endpointPort == 51820)
        #expect(result.peer.allowedIPs == ["0.0.0.0/0", "::/0"])
        #expect(result.peer.dnsServers == ["10.77.0.1", "fd77:77::1"])
        #expect(result.peer.mtu == 1380)
        #expect(result.peer.persistentKeepalive == 25)

        let capturedValue = await recorder.value()
        let captured = try #require(capturedValue)
        #expect(captured.url.absoluteString == "https://example.supabase.co/functions/v1/vpn-peer-provision")
        #expect(captured.method == "POST")
        #expect(captured.apiKey == "public-test-key")
        #expect(captured.authorization == "Bearer \(sensorKey)")
        let body = try #require(captured.body)
        let json = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
        #expect(json["public_key"] as? String == clientKeyPair.publicKeyBase64)
        #expect(json["private_key"] == nil)
        #expect(json.count == 1)
    }

    @Test func rejectsNonDualStackOrInvalidGatewayConfiguration() async throws {
        let invalidResponses = [
            try provisionResponse(addresses: ["10.77.0.2/32"]),
            try provisionResponse(routes: ["0.0.0.0/0"]),
            try provisionResponse(mtu: 9001)
        ]
        for response in invalidResponses {
            let client = try VPNPeerProvisioningClient(
                supabaseURL: URL(string: "https://example.supabase.co")!,
                publishableKey: "public-test-key",
                transport: StubVPNTransport(response: response, recorder: VPNRequestRecorder())
            )
            do {
                _ = try await client.provision(
                    credential: SensorCredential(value: sensorKey)!,
                    keyPair: clientKeyPair
                )
                Issue.record("Invalid gateway configuration should be rejected.")
            } catch let error as VPNPeerProvisioningError {
                #expect(error == .invalidResponse)
            }
        }
    }

    @Test func mapsPeerConflictAndTransportFailure() async throws {
        let conflictClient = try VPNPeerProvisioningClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: StubVPNTransport(
                response: PairingHTTPResponse(statusCode: 409, data: Data()),
                recorder: VPNRequestRecorder()
            )
        )
        do {
            _ = try await conflictClient.provision(
                credential: SensorCredential(value: sensorKey)!,
                keyPair: clientKeyPair
            )
            Issue.record("Peer conflict should be surfaced.")
        } catch let error as VPNPeerProvisioningError {
            #expect(error == .peerConflict)
        }

        let offlineClient = try VPNPeerProvisioningClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: FailingVPNTransport()
        )
        do {
            _ = try await offlineClient.provision(
                credential: SensorCredential(value: sensorKey)!,
                keyPair: clientKeyPair
            )
            Issue.record("Offline transport should fail.")
        } catch let error as VPNPeerProvisioningError {
            #expect(error == .transportFailure)
        }
    }

    @Test func revokesGatewayPeerWithDeviceCredential() async throws {
        let recorder = VPNRequestRecorder()
        let client = try VPNPeerProvisioningClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: StubVPNTransport(
                response: PairingHTTPResponse(statusCode: 200, data: Data(#"{ "revoked": true }"#.utf8)),
                recorder: recorder
            )
        )
        let revoked = try await client.revoke(credential: SensorCredential(value: sensorKey)!)
        #expect(revoked)
        let capturedValue = await recorder.value()
        let captured = try #require(capturedValue)
        #expect(captured.url.absoluteString == "https://example.supabase.co/functions/v1/vpn-peer-revoke")
        #expect(captured.method == "POST")
        #expect(captured.authorization == "Bearer \(sensorKey)")
    }
}
