import Foundation
import Combine
import NetworkExtension
import Darwin

enum VPNConnectionError: LocalizedError {
    case invalidClientAddresses
    case missingTunnelManager
    case disconnectTimedOut

    var errorDescription: String? {
        switch self {
        case .invalidClientAddresses:
            return "The VPN gateway returned invalid device addresses."
        case .missingTunnelManager:
            return "The iOS VPN configuration could not be loaded."
        case .disconnectTimedOut:
            return "iOS did not confirm that the VPN tunnel stopped."
        }
    }
}

/// Installs and controls the iOS system VPN profile.
/// The private key stays in the shared Keychain group and is never written to
/// NETunnelProviderProtocol.providerConfiguration.
@MainActor
final class VPNConnectionController: NSObject, ObservableObject {
    @Published private(set) var isConnecting = false
    @Published private(set) var isConnected = false
    @Published private(set) var isKillSwitchEnabled = false

    private let keyStore: KeychainWireGuardKeyStore
    private let providerBundleIdentifier = "shop.cyberdefenceai.ios.PacketTunnel"

    init(accessGroup: String) throws {
        guard !accessGroup.isEmpty, !accessGroup.contains("$(") else {
            throw WireGuardKeyStoreError.operationFailed
        }
        keyStore = try KeychainWireGuardKeyStore(accessGroup: accessGroup)
        super.init()
        NotificationCenter.default.addObserver(self, selector: #selector(connectionStatusDidChange(_:)), name: .NEVPNStatusDidChange, object: nil)
    }

    deinit {
        NotificationCenter.default.removeObserver(self, name: .NEVPNStatusDidChange, object: nil)
    }

    @objc private func connectionStatusDidChange(_ notification: Notification) {
        Task { @MainActor [weak self] in
            try? await self?.refreshStatus()
        }
    }

    func loadOrCreateKeyPair() throws -> WireGuardKeyPair {
        if let existing = try keyStore.load() { return existing }
        let generated = WireGuardKeyPair.generate()
        try keyStore.save(generated)
        return generated
    }

    func deleteKeyPair() throws {
        try keyStore.delete()
    }

    func connect(
        keyPair: WireGuardKeyPair,
        peer: WireGuardPeerConfiguration,
        clientAddresses: [String]
    ) async throws {
        guard Self.validClientAddresses(clientAddresses) else {
            throw VPNConnectionError.invalidClientAddresses
        }
        isConnecting = true
        defer { isConnecting = false }

        // The app and Packet Tunnel extension share this Keychain access group.
        try keyStore.save(keyPair)

        let manager = try await loadOrCreateManager()
        let tunnelProtocol = NETunnelProviderProtocol()
        tunnelProtocol.providerBundleIdentifier = providerBundleIdentifier
        tunnelProtocol.serverAddress = peer.endpointHost
        // iOS routes most network traffic through this tunnel and drops traffic
        // if the tunnel transitions away from the connected state.
        tunnelProtocol.includeAllNetworks = true
        tunnelProtocol.providerConfiguration = [
            "serverPublicKey": peer.serverPublicKey.base64EncodedString(),
            "endpoint": Self.endpointString(host: peer.endpointHost, port: peer.endpointPort),
            "addresses": clientAddresses,
            "allowedIPs": peer.allowedIPs,
            "dnsServers": peer.dnsServers,
            "mtu": peer.mtu,
            "persistentKeepalive": Int(peer.persistentKeepalive)
        ]

        manager.protocolConfiguration = tunnelProtocol
        manager.localizedDescription = "CyberDefence AI"
        manager.isEnabled = true

        try await save(manager)
        isKillSwitchEnabled = tunnelProtocol.includeAllNetworks
        try await reload(manager)

        guard let installed = try await loadAllManagers().first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
        }) else {
            throw VPNConnectionError.missingTunnelManager
        }

        try installed.connection.startVPNTunnel()
        // Starting the request is not proof that the tunnel is connected.
        isConnected = installed.connection.status == .connected
        isKillSwitchEnabled = (installed.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true
    }

    func disconnect() async throws {
        let managers = try await loadAllManagers()
        guard let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
        }) else {
            isConnected = false
            isKillSwitchEnabled = false
            return
        }
        try await stopAndWait(manager.connection)
        isConnected = false
    }

    func removeProfile() async throws {
        let managers = try await loadAllManagers()
        guard let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
        }) else {
            isConnected = false
            isKillSwitchEnabled = false
            return
        }
        try await stopAndWait(manager.connection)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.removeFromPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
        isConnected = false
        isKillSwitchEnabled = false
    }

    func refreshStatus() async throws {
        let managers = try await loadAllManagers()
        guard let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
        }), let tunnelProtocol = manager.protocolConfiguration as? NETunnelProviderProtocol else {
            isConnected = false
            isKillSwitchEnabled = false
            return
        }
        isConnected = manager.connection.status == .connected
        isKillSwitchEnabled = tunnelProtocol.includeAllNetworks
    }

    private func stopAndWait(_ connection: NEVPNConnection) async throws {
        if connection.status == .invalid || connection.status == .disconnected { return }
        connection.stopVPNTunnel()
        for _ in 0..<100 {
            if connection.status == .invalid || connection.status == .disconnected { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw VPNConnectionError.disconnectTimedOut
    }

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        let managers = try await loadAllManagers()
        return managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
        }) ?? NETunnelProviderManager()
    }

    private func loadAllManagers() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<[NETunnelProviderManager], Error>) in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: managers ?? [])
                }
            }
        }
    }

    private func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }

    private func reload(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }

    private static func endpointString(host: String, port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    private static func validClientAddresses(_ values: [String]) -> Bool {
        guard !values.isEmpty, values.count <= 8, Set(values).count == values.count else { return false }
        return values.allSatisfy(validCIDR)
    }

    private static func validCIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let address = String(parts[0])
        var ipv4 = in_addr()
        if address.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            return (0...32).contains(prefix)
        }
        var ipv6 = in6_addr()
        if address.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            return (0...128).contains(prefix)
        }
        return false
    }
}
