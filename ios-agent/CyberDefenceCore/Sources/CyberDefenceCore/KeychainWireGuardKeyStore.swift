import Foundation
import Security

public enum WireGuardKeyStoreError: Error, Equatable {
    case operationFailed
    case invalidStoredKey
}

/// Stores a WireGuard private key locally. Only the public key should be registered
/// with the CyberDefence AI backend.
public struct KeychainWireGuardKeyStore: Sendable {
    private let service: String
    private let accessGroup: String?
    private let account = "wireguard-private-key"

    public init(service: String = "shop.cyberdefenceai.ios.wireguard", accessGroup: String? = nil) throws {
        guard !service.isEmpty, accessGroup?.isEmpty != true else { throw WireGuardKeyStoreError.operationFailed }
        self.service = service
        self.accessGroup = accessGroup
    }

    public func save(_ keyPair: WireGuardKeyPair) throws {
        let query = baseQuery()
        var attributes: [String: Any] = [
            kSecValueData as String: Data(keyPair.privateKeyBase64.utf8)
        ]
        #if os(iOS)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        #endif

        let status = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            guard updateStatus == errSecSuccess else { throw WireGuardKeyStoreError.operationFailed }
        } else if status != errSecSuccess {
            throw WireGuardKeyStoreError.operationFailed
        }
    }

    public func load() throws -> WireGuardKeyPair? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess,
              let data = result as? Data,
              let encoded = String(data: data, encoding: .utf8),
              let keyPair = WireGuardKeyPair(privateKeyBase64: encoded)
        else { throw WireGuardKeyStoreError.invalidStoredKey }
        return keyPair
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw WireGuardKeyStoreError.operationFailed
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }
}
