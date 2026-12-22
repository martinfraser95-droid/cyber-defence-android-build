import Foundation
import Testing
@testable import CyberDefenceCore

private struct CapturedHeartbeatRequest: Sendable {
    let url: URL
    let method: String?
    let apiKey: String?
    let authorization: String?
    let contentType: String?
    let body: Data?
}

private actor HeartbeatRequestRecorder {
    private var captured: CapturedHeartbeatRequest?

    func record(url: URL, method: String?, apiKey: String?, authorization: String?, contentType: String?, body: Data?) {
        captured = CapturedHeartbeatRequest(
            url: url,
            method: method,
            apiKey: apiKey,
            authorization: authorization,
            contentType: contentType,
            body: body
        )
    }

    func value() -> CapturedHeartbeatRequest? { captured }
}

private struct StubHeartbeatTransport: PairingHTTPTransport {
    let response: PairingHTTPResponse
    let recorder: HeartbeatRequestRecorder

    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        await recorder.record(
            url: request.url!,
            method: request.httpMethod,
            apiKey: request.value(forHTTPHeaderField: "apikey"),
            authorization: request.value(forHTTPHeaderField: "Authorization"),
            contentType: request.value(forHTTPHeaderField: "Content-Type"),
            body: request.httpBody
        )
        return response
    }
}

private struct FailingHeartbeatTransport: PairingHTTPTransport {
    func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        throw URLError(.notConnectedToInternet)
    }
}

struct AgentHeartbeatClientTests {
    private let sensorKey = "cdef_" + String(repeating: "b", count: 64)
    private let posture = IOSPostureSnapshot(
        iosVersion: "27.1",
        model: "iPhone",
        checkedAtMilliseconds: 1797919000000
    )!

    @Test func sendsAuthenticatedIosHeartbeatWithoutPuttingSensorKeyInBody() async throws {
        let recorder = HeartbeatRequestRecorder()
        let transport = StubHeartbeatTransport(
            response: PairingHTTPResponse(statusCode: 201, data: Data(#"{ "saved": true }"#.utf8)),
            recorder: recorder
        )
        let client = try AgentHeartbeatClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: transport
        )
        let credential = SensorCredential(value: sensorKey)!

        try await client.send(
            credential: credential,
            agentVersion: "0.1.0",
            health: .degraded,
            posture: posture
        )

        let capturedValue = await recorder.value()
        let captured = try #require(capturedValue)
        #expect(captured.url.absoluteString == "https://example.supabase.co/functions/v1/agent-heartbeat")
        #expect(captured.method == "POST")
        #expect(captured.apiKey == "public-test-key")
        #expect(captured.authorization == "Bearer \(sensorKey)")
        #expect(captured.contentType == "application/json")

        let body = try #require(captured.body)
        let json = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
        #expect(json["agent_platform"] as? String == "ios")
        #expect(json["agent_version"] as? String == "0.1.0")
        #expect(json["health"] as? String == "degraded")
        #expect(json["sensor_key"] == nil)
        let postureJSON = try #require(json["posture"] as? [String: Any])
        #expect(postureJSON["ios_version"] as? String == "27.1")
        #expect(postureJSON["manufacturer"] as? String == "Apple")
        #expect(postureJSON["model"] as? String == "iPhone")
    }

    @Test func rejectsInvalidPostureAndAgentVersion() async throws {
        #expect(IOSPostureSnapshot(iosVersion: "", model: "iPhone", checkedAtMilliseconds: 1) == nil)
        #expect(IOSPostureSnapshot(iosVersion: "27.1", model: "", checkedAtMilliseconds: 1) == nil)
        #expect(IOSPostureSnapshot(iosVersion: "27.1", model: "iPhone", checkedAtMilliseconds: -1) == nil)

        let recorder = HeartbeatRequestRecorder()
        let transport = StubHeartbeatTransport(
            response: PairingHTTPResponse(statusCode: 201, data: Data(#"{ "saved": true }"#.utf8)),
            recorder: recorder
        )
        let client = try AgentHeartbeatClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: transport
        )

        do {
            try await client.send(
                credential: SensorCredential(value: sensorKey)!,
                agentVersion: "",
                health: .degraded,
                posture: posture
            )
            Issue.record("Empty agent version should be rejected.")
        } catch let error as AgentHeartbeatError {
            #expect(error == .invalidInput)
        }
        let captured = await recorder.value()
        #expect(captured == nil)
    }

    @Test func rejectsBackendFailureAndUnconfirmedHeartbeat() async throws {
        for response in [
            PairingHTTPResponse(statusCode: 403, data: Data(#"{ "saved": false }"#.utf8)),
            PairingHTTPResponse(statusCode: 201, data: Data(#"{ "saved": false }"#.utf8))
        ] {
            let recorder = HeartbeatRequestRecorder()
            let client = try AgentHeartbeatClient(
                supabaseURL: URL(string: "https://example.supabase.co")!,
                publishableKey: "public-test-key",
                transport: StubHeartbeatTransport(response: response, recorder: recorder)
            )
            do {
                try await client.send(
                    credential: SensorCredential(value: sensorKey)!,
                    agentVersion: "0.1.0",
                    health: .degraded,
                    posture: posture
                )
                Issue.record("Unconfirmed heartbeat should fail.")
            } catch let error as AgentHeartbeatError {
                #expect(error == (response.statusCode == 403 ? .rejected : .invalidResponse))
            }
        }
    }

    @Test func hidesTransportErrorDetails() async throws {
        let client = try AgentHeartbeatClient(
            supabaseURL: URL(string: "https://example.supabase.co")!,
            publishableKey: "public-test-key",
            transport: FailingHeartbeatTransport()
        )
        do {
            try await client.send(
                credential: SensorCredential(value: sensorKey)!,
                agentVersion: "0.1.0",
                health: .degraded,
                posture: posture
            )
            Issue.record("Offline transport should fail.")
        } catch let error as AgentHeartbeatError {
            #expect(error == .transportFailure)
        }
    }
}
