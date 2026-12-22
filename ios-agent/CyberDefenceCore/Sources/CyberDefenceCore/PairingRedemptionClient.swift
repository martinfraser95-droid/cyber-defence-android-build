import Foundation

public struct SensorCredential: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let value: String

    public init?(value: String) {
        guard value.range(of: #"^cdef_[a-f0-9]{64}$"#, options: .regularExpression) != nil else {
            return nil
        }
        self.value = value
    }

    public var description: String { "SensorCredential(<redacted>)" }
    public var debugDescription: String { "SensorCredential(<redacted>)" }
}

public struct PairingHTTPResponse: Sendable {
    public let statusCode: Int
    public let data: Data

    public init(statusCode: Int, data: Data) {
        self.statusCode = statusCode
        self.data = data
    }
}

public protocol PairingHTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> PairingHTTPResponse
}

public struct URLSessionPairingTransport: PairingHTTPTransport {
    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func send(_ request: URLRequest) async throws -> PairingHTTPResponse {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw PairingClientError.invalidResponse
        }
        return PairingHTTPResponse(statusCode: http.statusCode, data: data)
    }
}

public enum PairingClientError: Error, Equatable {
    case invalidConfiguration
    case invalidPairingCode
    case rejected
    case invalidResponse
    case transportFailure
}

public struct PairingRedemptionClient: Sendable {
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
        else { throw PairingClientError.invalidConfiguration }

        self.endpoint = supabaseURL
            .appendingPathComponent("functions")
            .appendingPathComponent("v1")
            .appendingPathComponent("redeem-device-pairing")
        self.publishableKey = publishableKey
        self.transport = transport
    }

    public func redeem(code: String) async throws -> SensorCredential {
        guard code.range(of: #"^pair_[a-f0-9]{64}$"#, options: .regularExpression) != nil else {
            throw PairingClientError.invalidPairingCode
        }

        var request = URLRequest(url: endpoint, timeoutInterval: 12)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(publishableKey, forHTTPHeaderField: "apikey")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["code": code], options: [.sortedKeys])

        let response: PairingHTTPResponse
        do {
            response = try await transport.send(request)
        } catch {
            throw PairingClientError.transportFailure
        }

        guard (200..<300).contains(response.statusCode) else {
            throw PairingClientError.rejected
        }

        struct RedemptionPayload: Decodable {
            let connected: Bool
            let sensor_key: String
        }

        guard let payload = try? JSONDecoder().decode(RedemptionPayload.self, from: response.data),
              payload.connected,
              let credential = SensorCredential(value: payload.sensor_key)
        else { throw PairingClientError.invalidResponse }

        return credential
    }
}
