import Foundation
import Testing
@testable import CyberDefenceCore

struct KeychainSensorCredentialStoreTests {
    @Test func savesLoadsReplacesAndDeletesDeviceCredential() throws {
        let service = "shop.cyberdefenceai.tests.\(UUID().uuidString)"
        let store = try KeychainSensorCredentialStore(service: service)
        let first = SensorCredential(value: "cdef_" + String(repeating: "a", count: 64))!
        let replacement = SensorCredential(value: "cdef_" + String(repeating: "b", count: 64))!

        try store.delete()
        #expect(try store.load() == nil)

        try store.save(first)
        #expect(try store.load() == first)

        try store.save(replacement)
        #expect(try store.load() == replacement)

        try store.delete()
        #expect(try store.load() == nil)
    }

    @Test func rejectsInvalidServiceName() {
        do {
            _ = try KeychainSensorCredentialStore(service: "")
            Issue.record("Empty Keychain service should be rejected.")
        } catch let error as SensorCredentialStoreError {
            #expect(error == .operationFailed)
        } catch {
            Issue.record("Unexpected error type.")
        }
    }
}
