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
    @Published private(set) var vpnStatusTitle = "VPN not connected"
    @Published private(set) var vpnStatusMessage = "Connect this device to request its secure VPN profile."
    @Published private(set) var isVPNConnected = false
    @Published private(set) var isVPNKillSwitchEnabled = false
    @Published private(set) var isVPNBusy = false

    private let credentialStore: KeychainSensorCredentialStore?
    private let configuration: SupabaseConfiguration?
    private let vpnController: VPNConnectionController?
    private var cancellables = Set<AnyCancellable>()
    private var deviceLabel: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }

    init() {
        credentialStore = try? KeychainSensorCredentialStore()
        configuration = SupabaseConfiguration.fromBundle()
        vpnController = try? VPNConnectionController()
        if let vpnController {
            Publishers.CombineLatest(vpnController.$isConnected, vpnController.$isKillSwitchEnabled)
                .sink { [weak self] connected, killSwitchEnabled in
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        self.isVPNConnected = connected
                        self.isVPNKillSwitchEnabled = killSwitchEnabled
                        self.vpnStatusTitle = connected ? "VPN connected" : "VPN disconnected"
                        self.vpnStatusMessage = connected
                            ? "iOS confirms the WireGuard tunnel is connected. Full-tunnel routing is configured in the iOS VPN profile."
                            : killSwitchEnabled
                                ? "The VPN tunnel is stopped, but iOS leak protection remains enabled and may block internet traffic until you reconnect or remove the profile."
                                : "The iOS VPN tunnel is not currently connected."
                    }
                }.store(in: &cancellables)
        }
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
            try? await vpnController?.refreshStatus()
            isVPNKillSwitchEnabled = vpnController?.isKillSwitchEnabled ?? false
            isVPNConnected = vpnController?.isConnected ?? false
            isConnected = true
            statusTitle = "Connected"
            statusMessage = "This \(deviceLabel) has checked in. Basic device check-in is active. VPN and antivirus protection have separate status controls below."
        } catch AgentHeartbeatError.unauthorized {
            showRevokedDeviceCredential()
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
            try? await vpnController?.refreshStatus()
            isVPNKillSwitchEnabled = vpnController?.isKillSwitchEnabled ?? false
            isVPNConnected = vpnController?.isConnected ?? false
            isConnected = true
            statusTitle = "Connected"
            statusMessage = "This \(deviceLabel) has checked in. Basic device check-in is active. VPN and antivirus protection have separate status controls below."
        } catch AgentHeartbeatError.unauthorized {
            showRevokedDeviceCredential()
        } catch {
            isConnected = false
            statusTitle = "Connection needs attention"
            statusMessage = "The dashboard has not confirmed a fresh check-in. Open the app again when your internet connection is available."
        }
    }

    private func showRevokedDeviceCredential() {
        isConnected = false
        statusTitle = "Device access revoked"
        statusMessage = "The server no longer accepts this device credential. Remove the VPN profile to revoke any remaining gateway peer and clear the local VPN configuration."
        vpnStatusTitle = "VPN cleanup needed"
        vpnStatusMessage = "The local tunnel may still appear connected until you remove the VPN profile."
    }

    func connectVPN() async {
        guard !isVPNBusy else { return }
        guard let configuration, let credentialStore, let vpnController else {
            vpnStatusTitle = "VPN setup unavailable"
            vpnStatusMessage = "The secure VPN settings are not available in this app build."
            return
        }
        isVPNBusy = true
        defer { isVPNBusy = false }

        do {
            guard let credential = try credentialStore.load() else {
                vpnStatusTitle = "Connect this device first"
                vpnStatusMessage = "Open the one-time device setup link before connecting the VPN."
                return
            }
            let keyPair = try vpnController.loadOrCreateKeyPair()
            let client = try VPNPeerProvisioningClient(
                supabaseURL: configuration.url,
                publishableKey: configuration.publishableKey
            )
            let provisioned = try await client.provision(credential: credential, keyPair: keyPair)
            try await vpnController.connect(
                keyPair: keyPair,
                peer: provisioned.peer,
                clientAddresses: provisioned.clientAddresses
            )
            try await vpnController.refreshStatus()
            isVPNKillSwitchEnabled = vpnController.isKillSwitchEnabled
            isVPNConnected = vpnController.isConnected
            if vpnController.isConnected {
                vpnStatusTitle = "VPN connected"
                vpnStatusMessage = "iOS confirms the WireGuard tunnel is connected. Full-tunnel leak protection is enabled."
            } else {
                vpnStatusTitle = "VPN starting"
                vpnStatusMessage = "iOS has received the connection request. Waiting for the system to confirm the tunnel. Full-tunnel routing is configured while this profile remains installed."
            }
        } catch VPNPeerProvisioningError.peerConflict {
            vpnStatusTitle = "VPN setup needs attention"
            vpnStatusMessage = "This device has a previous VPN key registered. Revoke the old VPN profile before setting up a new one."
        } catch let error as VPNPeerProvisioningError {
            isVPNConnected = false
            vpnStatusTitle = "VPN service unavailable"
            switch error {
            case .peerConflict:
                vpnStatusMessage = "This device already has a different VPN key registered. Remove the previous profile before setting up again."
            case .transportFailure:
                vpnStatusMessage = "The VPN gateway could not be reached. Device check-in still works, but VPN protection is not active."
            case .invalidResponse:
                vpnStatusMessage = "The VPN gateway returned incomplete settings. VPN protection has not been started."
            default:
                vpnStatusMessage = "The VPN service is not ready. Device check-in still works, but VPN protection is not active."
            }
        } catch {
            isVPNConnected = false
            vpnStatusTitle = "Could not start VPN"
            vpnStatusMessage = "iOS could not install or start the VPN profile. Check the system VPN permission and try again."
        }
    }

    func disconnectVPN() async {
        guard !isVPNBusy else { return }
        guard let vpnController else { return }
        isVPNBusy = true
        defer { isVPNBusy = false }
        do {
            try await vpnController.disconnect()
            try await vpnController.refreshStatus()
            isVPNConnected = vpnController.isConnected
            isVPNKillSwitchEnabled = vpnController.isKillSwitchEnabled
            if !isVPNConnected {
                vpnStatusTitle = "VPN disconnected"
                vpnStatusMessage = isVPNKillSwitchEnabled
                    ? "The VPN tunnel is stopped, but iOS leak protection remains enabled and may block internet traffic until you reconnect or remove the profile."
                    : "This device's VPN tunnel is stopped. Other device check-ins are unchanged."
            }
        } catch {
            vpnStatusTitle = "Could not stop VPN"
            vpnStatusMessage = "iOS did not confirm that the VPN tunnel stopped. Check the device VPN settings."
        }
    }

    func revokeVPNProfile() async {
        guard !isVPNBusy else { return }
        guard let configuration, let credentialStore, let vpnController else { return }
        isVPNBusy = true
        defer { isVPNBusy = false }
        do {
            guard let credential = try credentialStore.load() else {
                throw VPNPeerProvisioningError.rejected
            }
            let client = try VPNPeerProvisioningClient(
                supabaseURL: configuration.url,
                publishableKey: configuration.publishableKey
            )
            let revoked = try await client.revoke(credential: credential)
            guard revoked else {
                vpnStatusTitle = "VPN peer not found"
                vpnStatusMessage = "The gateway did not confirm removal, so the saved VPN key was kept. Retry after the gateway is reachable."
                return
            }
            do {
                try await vpnController.removeProfile()
            } catch {
                vpnStatusTitle = "Gateway peer removed; profile cleanup pending"
                vpnStatusMessage = "The VPN server has removed this device, but iOS did not confirm local profile removal. Keep this app installed and retry profile cleanup."
                return
            }
            do {
                try vpnController.deleteKeyPair()
            } catch {
                vpnStatusTitle = "Gateway peer removed; key cleanup pending"
                vpnStatusMessage = "The iOS VPN profile is removed, but its local private key could not be deleted. Retry cleanup from this device."
                return
            }
            isVPNConnected = false
            isVPNKillSwitchEnabled = false
            vpnStatusTitle = "VPN profile removed"
            vpnStatusMessage = "The gateway peer was revoked and the local WireGuard profile and private key were removed. Internet traffic will use the normal device connection until you connect the VPN again."
        } catch VPNPeerProvisioningError.transportFailure {
            vpnStatusTitle = "Could not reach VPN server"
            vpnStatusMessage = "The server did not confirm peer removal. The saved VPN profile and private key were kept so you can retry safely."
        } catch {
            vpnStatusTitle = "Could not remove VPN profile"
            vpnStatusMessage = "The removal request could not be completed. The saved VPN key was kept so you can retry safely."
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
