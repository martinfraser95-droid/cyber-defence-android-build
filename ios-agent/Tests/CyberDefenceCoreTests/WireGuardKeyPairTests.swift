import Foundation
import Testing
@testable import CyberDefenceCore

struct WireGuardKeyPairTests {
    @Test func generatesValidX25519KeyPair() {
        let pair = WireGuardKeyPair.generate()
        let privateData = Data(base64Encoded: pair.privateKeyBase64)
        let publicData = Data(base64Encoded: pair.publicKeyBase64)

        #expect(privateData?.count == 32)
        #expect(publicData?.count == 32)
        #expect(pair.description == "WireGuardKeyPair(<private key redacted>)")
        #expect(!pair.description.contains(pair.privateKeyBase64))
    }

    @Test func reconstructsSamePublicKeyFromPrivateKey() throws {
        let original = WireGuardKeyPair.generate()
        let restored = try #require(WireGuardKeyPair(privateKeyBase64: original.privateKeyBase64))

        #expect(restored == original)
        #expect(restored.publicKeyBase64 == original.publicKeyBase64)
    }

    @Test func matchesRfc7748X25519PublicKeyVector() throws {
        let pair = try #require(WireGuardKeyPair(privateKeyBase64: "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="))
        #expect(pair.publicKeyBase64 == "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=")
    }

    @Test func rejectsMalformedPrivateKeyEncodings() {
        #expect(WireGuardKeyPair(privateKeyBase64: "not-base64") == nil)
        #expect(WireGuardKeyPair(privateKeyBase64: Data(repeating: 0, count: 16).base64EncodedString()) == nil)
    }
}

struct KeychainWireGuardKeyStoreTests {
    @Test func savesLoadsAndDeletesPrivateKeyOnDeviceKeychain() throws {
        let service = "shop.cyberdefenceai.tests.wireguard.\(UUID().uuidString)"
        let store = try KeychainWireGuardKeyStore(service: service)
        let pair = WireGuardKeyPair.generate()

        try store.delete()
        #expect(try store.load() == nil)

        try store.save(pair)
        let loadedValue = try store.load()
        let loaded = try #require(loadedValue)
        #expect(loaded == pair)
        #expect(loaded.publicKeyBase64 == pair.publicKeyBase64)

        try store.delete()
        #expect(try store.load() == nil)
    }
}
