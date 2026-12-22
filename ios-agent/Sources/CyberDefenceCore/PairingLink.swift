import Foundation

/// A validated one-use CyberDefence AI device-pairing link.
/// The returned code is a short-lived pairing credential and must never be logged.
public struct PairingLink: Equatable, Sendable {
    public let code: String

    public init?(url: URL) {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "cyberdefenceai",
              components.host == "pair",
              components.path.isEmpty,
              components.user == nil,
              components.password == nil,
              components.port == nil,
              components.fragment == nil,
              let items = components.queryItems,
              items.count == 1,
              items[0].name == "code",
              let code = items[0].value,
              code.range(of: #"^pair_[a-f0-9]{64}$"#, options: .regularExpression) != nil
        else { return nil }

        self.code = code
    }
}
