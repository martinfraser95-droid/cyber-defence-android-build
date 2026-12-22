import Foundation
import Testing
@testable import CyberDefenceCore

private struct CapturedPairingRequest: Sendable {
    let url: URL
    let method: String?
    let apiKey: String?
    let contentType: String?
    let body: Data?
}

private actor PairingRequestRecorder {
    private var captured: CapturedPairingRequest?

    func record(url: URL, method: String?, apiKey: String?, contentType: String?, body: Data?) {
        captured = CapturedPairingRequest(
            url: url,
            method: method,
            apiKey: apiKey,
            contentType: contentType,
            body: body
        )
    }

    func value() -> CapturedPairingRequest? { captured }
}

private struct StubPairingTransport: PairingHTTPTransport {
    let response: PairingHTTPResponse
    let recorder: PairingRequestRecorder

    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        await recorder.record(url: request.url!, method: request.httpMethod, apiKey: request.value(forHTTPHeaderField: "apikey"), contentType: request.value(forHTTPHeaderField: "Content-Type"), body: request.httpBody)
        return response
    }
}

private struct FailingPairingTransport: PairingHTTPTransport {
    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        throw URLError(.notConnectedToInternet)
    }
}

struct PairingRedemptionClientTests {
    private let code = "pair_" + String(repeating: "a", count: 64)
    private let sensorKey = "cdef_" + String(repeating: "b", count: 64)

    private func response(connected: Bool = true, key: String? = nil, status: Int = 200) throws -> PairingHTTPResponse {
        let payload: [String: Any] = [
            "connected": connected,
            "sensor_key": key ?? sensorKey
        ]
        return PairingHTTPResponse(
            statusCode: status,
            data: try JSONSerialization.data(withJSONObject: payload)
        )
    }

    @Test func redeemsOneUseCodeAndValidatesSensorCredential() async throws {
        let recorder = PairingRequestRecorder()
        let transport = StubPairingTransport(response: try response(), recorder: recorder)
        let client = try PairingRedemptionClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: transport
        )

        let credential = try await client.redeem(code: code)
        #expect(credential.value == sensorKey)
        #expect(credential.description == "SensorCredential(<redacted>)")
        #expect(!credential.description.contains(sensorKey))

        let captured = await recorder.value()
        #expect(captured?.url.absoluteString == "https://example.supabase.co/functions/v1/redeem-device-pairing")
        #expect(captured?.method == "POST")
        #expect(captured?.apiKey == "public-test-key")
        #expect(captured?.contentType == "application/json")
        let body = try JSONSerialization.jsonObject(with: captured?.body ?? Data()) as? [String: String]
        #expect(body?["code"] == code)
    }

    @Test func rejectsMalformedPairingCodeBeforeNetworkRequest() async throws {
        let recorder = PairingRequestRecorder()
        let transport = StubPairingTransport(response: try response(), recorder: recorder)
        let client = try PairingRedemptionClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: transport
        )

        do {
            _ = try await client.redeem(code: "not-a-pairing-code")
            Issue.record("Malformed pairing code should be rejected.")
        } catch let error as PairingClientError {
            #expect(error == .invalidPairingCode)
        }
        let captured = await recorder.value()
        #expect(captured == nil)
    }

    @Test func rejectsNonHTTPSConfiguration() {
        do {
            _ = try PairingRedemptionClient(
                supabaseURL: URL(string: "http://example.supabase.co")!,
                publishableKey: "public-test-key"
            )
            Issue.record("Insecure Supabase URL should be rejected.")
        } catch let error as PairingClientError {
            #expect(error == .invalidConfiguration)
        } catch {
            Issue.record("Unexpected error type.")
        }
    }

    @Test func rejectsBackendDenial() async throws {
        let recorder = PairingRequestRecorder()
        let transport = StubPairingTransport(response: try response(status: 403), recorder: recorder)
        let client = try PairingRedemptionClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: transport
        )

        do {
            _ = try await client.redeem(code: code)
            Issue.record("Non-success response should be rejected.")
        } catch let error as PairingClientError {
            #expect(error == .rejected)
        }
    }

    @Test func rejectsMalformedSensorKeyAndDisconnectedResponse() async throws {
        for (connected, key) in [(true, "bad-key"), (false, sensorKey)] {
            let recorder = PairingRequestRecorder()
            let transport = StubPairingTransport(response: try response(connected: connected, key: key), recorder: recorder)
            let client = try PairingRedemptionClient(
                supabaseURL: URL(string: "https://example.supabase.co")!,
                publishableKey: "public-test-key",
                transport: transport
            )

            do {
                _ = try await client.redeem(code: code)
                Issue.record("Incomplete pairing response should be rejected.")
            } catch let error as PairingClientError {
                #expect(error == .invalidResponse)
            }
        }
    }

    @Test func hidesTransportErrorDetails() async throws {
        let client = try PairingRedemptionClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: FailingPairingTransport()
        )

        do {
            _ = try await client.redeem(code: code)
            Issue.record("Offline transport should fail.")
        } catch let error as PairingClientError {
            #expect(error == .transportFailure)
        }
    }
}
