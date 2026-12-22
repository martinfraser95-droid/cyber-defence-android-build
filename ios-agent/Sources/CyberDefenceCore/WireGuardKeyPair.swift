import CryptoKit
import Foundation

/// An X25519 key pair compatible with WireGuard's Curve25519 peer keys.
/// The private key is sensitive and must never be sent to the backend or logged.
public struct WireGuardKeyPair: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    private let privateRepresentation: Data
    public let publicKey: Data

    public var privateKeyBase64: String { privateRepresentation.base64EncodedString() }
    public var publicKeyBase64: String { publicKey.base64EncodedString() }

    public init?(privateKeyBase64: String) {
        guard let data = Data(base64Encoded: privateKeyBase64),
              data.count == 32,
              let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data)
        else { return nil }

        self.privateRepresentation = data
        self.publicKey = key.publicKey.rawRepresentation
    }

    private init(key: Curve25519.KeyAgreement.PrivateKey) {
        self.privateRepresentation = key.rawRepresentation
        self.publicKey = key.publicKey.rawRepresentation
    }

    public static func generate() -> WireGuardKeyPair {
        WireGuardKeyPair(key: Curve25519.KeyAgreement.PrivateKey())
    }

    public var description: String { "WireGuardKeyPair(<private key redacted>)" }
    public var debugDescription: String { "WireGuardKeyPair(<private key redacted>)" }
}
