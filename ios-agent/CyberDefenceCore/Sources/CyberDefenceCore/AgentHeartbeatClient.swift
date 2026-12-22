import Foundation

public enum AgentHealth: String, Sendable {
    case healthy
    case degraded
    case offline
    case needsAttention = "needs_attention"
}

public struct IOSPostureSnapshot: Codable, Equatable, Sendable {
    public let iosVersion: String
    public let manufacturer: String
    public let model: String
    public let checkedAtMilliseconds: Int64

    enum CodingKeys: String, CodingKey {
        case iosVersion = "ios_version"
        case manufacturer
        case model
        case checkedAtMilliseconds = "checked_at"
    }

    public init?(iosVersion: String, model: String, checkedAtMilliseconds: Int64) {
        guard !iosVersion.isEmpty, iosVersion.count <= 80,
              !model.isEmpty, model.count <= 80,
              checkedAtMilliseconds >= 0,
              checkedAtMilliseconds <= 9_007_199_254_740_991
        else { return nil }

        self.iosVersion = iosVersion
        self.manufacturer = "Apple"
        self.model = model
        self.checkedAtMilliseconds = checkedAtMilliseconds
    }
}

public enum AgentHeartbeatError: Error, Equatable {
    case invalidConfiguration
    case invalidInput
    case rejected
    case unauthorized
    case invalidResponse
    case transportFailure
}

public struct AgentHeartbeatClient: Sendable {
    private let endpoint: URL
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
        else { throw AgentHeartbeatError.invalidConfiguration }

        self.endpoint = supabaseURL
            .appendingPathComponent("functions")
            .appendingPathComponent("v1")
            .appendingPathComponent("agent-heartbeat")
        self.publishableKey = publishableKey
        self.transport = transport
    }

    public func send(
        credential: SensorCredential,
        agentVersion: String,
        health: AgentHealth,
        posture: IOSPostureSnapshot
    ) async throws {
        guard !agentVersion.isEmpty, agentVersion.count <= 40 else {
            throw AgentHeartbeatError.invalidInput
        }

        struct Payload: Encodable {
            let agentPlatform: String
            let agentVersion: String
            let health: String
            let posture: IOSPostureSnapshot

            enum CodingKeys: String, CodingKey {
                case agentPlatform = "agent_platform"
                case agentVersion = "agent_version"
                case health
                case posture
            }
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 12)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(publishableKey, forHTTPHeaderField: "apikey")
        request.setValue("Bearer \(credential.value)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(Payload(
            agentPlatform: "ios",
            agentVersion: agentVersion,
            health: health.rawValue,
            posture: posture
        ))

        let response: PairingHTTPResponse
        do {
            response = try await transport.send(request)
        } catch {
            throw AgentHeartbeatError.transportFailure
        }

        if response.statusCode == 401 {
            throw AgentHeartbeatError.unauthorized
        }
        guard (200..<300).contains(response.statusCode) else {
            throw AgentHeartbeatError.rejected
        }

        struct HeartbeatResponse: Decodable {
            let saved: Bool
        }
        guard let result = try? JSONDecoder().decode(HeartbeatResponse.self, from: response.data),
              result.saved
        else { throw AgentHeartbeatError.invalidResponse }
    }
}
