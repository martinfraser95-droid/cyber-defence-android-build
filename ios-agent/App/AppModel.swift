import Foundation
import Combine
import UIKit

@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var statusTitle = "Not connected"
    @Published private(set) var statusMessage = "Open the one-time setup link from your dashboard on this device."
    @Published private(set) var isConnected = false
    @Published private(set) var isLinked = false
    @Published private(set) var isBusy = false

    private let credentialStore: KeychainSensorCredentialStore?
    private let configuration: SupabaseConfiguration?
    private var deviceLabel: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }

    init() {
        credentialStore = try? KeychainSensorCredentialStore()
        configuration = SupabaseConfiguration.fromBundle()
        statusMessage = "Open the one-time setup link from your dashboard on this \(deviceLabel)."
    }

    func handleSetupLink(_ url: URL) async {
        guard !isBusy else { return }
        guard let pairingLink = PairingLink(url: url) else {
            statusTitle = "Setup link not recognised"
            statusMessage = "Open the latest one-time connection link from your CyberDefence AI dashboard."
            return
        }
        guard let configuration, let credentialStore else {
            statusTitle = "Setup is not ready"
            statusMessage = "The app connection settings are not configured yet."
            return
        }

        isBusy = true
        defer { isBusy = false }
        let credential: SensorCredential
        do {
            let client = try PairingRedemptionClient(
                supabaseURL: configuration.url,
                publishableKey: configuration.publishableKey
            )
            credential = try await client.redeem(code: pairingLink.code)
            try credentialStore.save(credential)
            isLinked = true
        } catch {
            isConnected = false
            statusTitle = "Could not finish setup"
            statusMessage = "The setup link may have expired, or secure device storage may be unavailable. Create a new connection link in your dashboard and try again."
            return
        }

        do {
            try await sendHeartbeat(using: credential, configuration: configuration)
            isConnected = true
            statusTitle = "Connected"
            statusMessage = "This \(deviceLabel) has checked in. Only basic device details are reported; VPN and antivirus protection are not active in this preview."
        } catch {
            isConnected = false
            statusTitle = "Device linked; check-in pending"
            statusMessage = "Your setup link was accepted and saved, but the server has not confirmed a check-in yet. Check your internet connection and tap Check connection. You do not need a new setup link."
        }
    }

    func refreshConnection() async {
        guard !isBusy else { return }
        guard let credentialStore else {
            statusTitle = "Setup is not ready"
            statusMessage = "Secure device storage is unavailable on this device."
            return
        }
        do {
            guard let credential = try credentialStore.load() else {
                isConnected = false
                isLinked = false
                statusTitle = "Not connected"
                statusMessage = "Open the one-time setup link from your dashboard on this \(deviceLabel)."
                return
            }
            isLinked = true
            guard let configuration else {
                statusTitle = "Setup is not ready"
                statusMessage = "The app connection settings are not configured yet."
                return
            }
            isBusy = true
            defer { isBusy = false }
            try await sendHeartbeat(using: credential, configuration: configuration)
            isConnected = true
            statusTitle = "Connected"
            statusMessage = "This \(deviceLabel) has checked in. Only basic device details are reported; VPN and antivirus protection are not active in this preview."
        } catch {
            isConnected = false
            statusTitle = "Connection needs attention"
            statusMessage = "The dashboard has not confirmed a fresh check-in. Open the app again when your internet connection is available."
        }
    }

    private func sendHeartbeat(
        using credential: SensorCredential,
        configuration: SupabaseConfiguration
    ) async throws {
        let timestamp = Int64(Date().timeIntervalSince1970 * 1_000)
        guard let posture = IOSPostureSnapshot(
            iosVersion: UIDevice.current.systemVersion,
            model: UIDevice.current.model,
            checkedAtMilliseconds: timestamp
        ) else { throw AgentHeartbeatError.invalidInput }

        let client = try AgentHeartbeatClient(
            supabaseURL: configuration.url,
            publishableKey: configuration.publishableKey
        )
        try await client.send(
            credential: credential,
            agentVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0",
            health: .degraded,
            posture: posture
        )
    }
}

private struct SupabaseConfiguration {
    let url: URL
    let publishableKey: String

    static func fromBundle() -> SupabaseConfiguration? {
        guard let urlString = Bundle.main.object(forInfoDictionaryKey: "SUPABASE_URL") as? String,
              let key = Bundle.main.object(forInfoDictionaryKey: "SUPABASE_PUBLISHABLE_KEY") as? String,
              !urlString.contains("$("),
              !key.contains("$("),
              let url = URL(string: urlString),
              url.scheme == "https",
              url.host != nil,
              !key.isEmpty
        else { return nil }

        return SupabaseConfiguration(url: url, publishableKey: key)
    }
}
