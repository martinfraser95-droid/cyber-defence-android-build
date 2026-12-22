import Foundation
import Testing
@testable import CyberDefenceCore

struct PairingLinkTests {
    private let validCode = "pair_" + String(repeating: "a", count: 64)

    @Test func acceptsValidOneUsePairingLink() {
        let url = URL(string: "cyberdefenceai://pair?code=\(validCode)")!
        #expect(PairingLink(url: url)?.code == validCode)
    }

    @Test func rejectsWrongScheme() {
        let url = URL(string: "https://pair?code=\(validCode)")!
        #expect(PairingLink(url: url) == nil)
    }

    @Test func rejectsWrongHost() {
        let url = URL(string: "cyberdefenceai://check?code=\(validCode)")!
        #expect(PairingLink(url: url) == nil)
    }

    @Test func rejectsMalformedCredential() {
        let url = URL(string: "cyberdefenceai://pair?code=pair_1234")!
        #expect(PairingLink(url: url) == nil)
    }

    @Test func rejectsDuplicateCredentialParameters() {
        let url = URL(string: "cyberdefenceai://pair?code=\(validCode)&code=\(validCode)")!
        #expect(PairingLink(url: url) == nil)
    }

    @Test func rejectsUnexpectedQueryParameters() {
        let url = URL(string: "cyberdefenceai://pair?code=\(validCode)&redirect=https://example.com")!
        #expect(PairingLink(url: url) == nil)
    }

    @Test func rejectsFragment() {
        let url = URL(string: "cyberdefenceai://pair?code=\(validCode)#unexpected")!
        #expect(PairingLink(url: url) == nil)
    }
}
