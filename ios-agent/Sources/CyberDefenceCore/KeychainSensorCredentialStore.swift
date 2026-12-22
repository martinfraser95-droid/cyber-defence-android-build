import Foundation
import Security

public enum SensorCredentialStoreError: Error, Equatable {
    case operationFailed
    case invalidStoredCredential
}

/// Stores only the device sensor credential in the Apple Keychain.
/// On iOS the item is device-only and available after the first unlock.
public struct KeychainSensorCredentialStore: Sendable {
    private let service: String
    private let account = "device-sensor-key"

    public init(service: String = "shop.cyberdefenceai.ios.agent") throws {
        guard !service.isEmpty else { throw SensorCredentialStoreError.operationFailed }
        self.service = service
    }

    public func save(_ credential: SensorCredential) throws {
        let query = baseQuery()
        var attributes: [String: Any] = [
            kSecValueData as String: Data(credential.value.utf8)
        ]
        #if os(iOS)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        #endif

        let status = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            guard updateStatus == errSecSuccess else { throw SensorCredentialStoreError.operationFailed }
        } else if status != errSecSuccess {
            throw SensorCredentialStoreError.operationFailed
        }
    }

    public func load() throws -> SensorCredential? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess,
              let data = result as? Data,
              let value = String(data: data, encoding: .utf8),
              let credential = SensorCredential(value: value)
        else { throw SensorCredentialStoreError.invalidStoredCredential }
        return credential
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SensorCredentialStoreError.operationFailed
        }
    }

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }
}
