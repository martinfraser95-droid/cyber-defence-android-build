import SwiftUI

struct ContentView: View {
    @ObservedObject var model: AppModel
    @State private var showingRemoveVPNConfirmation = false

    var body: some View {
        ZStack {
            Color(red: 0.025, green: 0.055, blue: 0.095).ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    HStack(spacing: 12) {
                        Text("CD")
                            .font(.system(size: 19, weight: .bold))
                            .foregroundStyle(Color(red: 0.48, green: 0.92, blue: 0.87))
                            .frame(width: 48, height: 48)
                            .background(Color(red: 0.07, green: 0.22, blue: 0.30))
                            .clipShape(RoundedRectangle(cornerRadius: 14))
                        VStack(alignment: .leading, spacing: 2) {
                            Text("CYBERDEFENCE AI")
                                .font(.caption.weight(.bold))
                                .tracking(1.6)
                                .foregroundStyle(.white.opacity(0.65))
                            Text("Device security")
                                .font(.title2.weight(.bold))
                                .foregroundStyle(.white)
                        }
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Text("DEVICE CONNECTION")
                                .font(.caption.weight(.bold))
                                .tracking(1.3)
                                .foregroundStyle(.white.opacity(0.62))
                            Spacer()
                            Circle()
                                .fill(model.isConnected ? Color.green : Color.orange)
                                .frame(width: 9, height: 9)
                            Text(model.isConnected ? "Connected" : (model.isLinked ? "Linked — check-in needed" : "Not linked"))
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                        }
                        Text(model.statusTitle)
                            .font(.title2.weight(.bold))
                            .foregroundStyle(.white)
                        Text(model.statusMessage)
                            .font(.body)
                            .foregroundStyle(.white.opacity(0.72))
                            .fixedSize(horizontal: false, vertical: true)
                        Button {
                            Task { await model.refreshConnection() }
                        } label: {
                            HStack {
                                if model.isBusy { ProgressView().tint(Color.black) }
                                Text(model.isBusy ? "Checking…" : "Check connection")
                                    .fontWeight(.bold)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(Color(red: 0.48, green: 0.92, blue: 0.87))
                            .foregroundStyle(Color(red: 0.02, green: 0.08, blue: 0.11))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                        }
                        .disabled(model.isBusy)
                    }
                    .padding(20)
                    .background(Color(red: 0.06, green: 0.12, blue: 0.19))
                    .overlay(RoundedRectangle(cornerRadius: 18).stroke(Color.white.opacity(0.10)))
                    .clipShape(RoundedRectangle(cornerRadius: 18))

                    VStack(alignment: .leading, spacing: 12) {
                        Text("VPN CONNECTION")
                            .font(.caption.weight(.bold))
                            .tracking(1.3)
                            .foregroundStyle(.white.opacity(0.62))
                        HStack {
                            Text(model.vpnStatusTitle)
                                .font(.headline)
                                .foregroundStyle(.white)
                            Spacer()
                            Circle()
                                .fill(model.isVPNConnected ? Color.green : Color.orange)
                                .frame(width: 9, height: 9)
                        }
                        Text(model.vpnStatusMessage)
                            .font(.subheadline)
                            .foregroundStyle(.white.opacity(0.68))
                            .fixedSize(horizontal: false, vertical: true)
                        Button {
                            Task {
                                if model.isVPNConnected {
                                    await model.disconnectVPN()
                                } else {
                                    await model.connectVPN()
                                }
                            }
                        } label: {
                            HStack {
                                if model.isVPNBusy { ProgressView().tint(Color.black) }
                                Text(model.isVPNBusy ? "Setting up VPN…" : (model.isVPNConnected ? "Stop VPN (leak protection stays on)" : "Connect VPN"))
                                    .fontWeight(.bold)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(Color(red: 0.48, green: 0.92, blue: 0.87))
                            .foregroundStyle(Color(red: 0.02, green: 0.08, blue: 0.11))
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                        }
                        .disabled(model.isVPNBusy || !model.isLinked)
                        if model.isLinked {
                            Button {
                                showingRemoveVPNConfirmation = true
                            } label: {
                                Text(model.vpnStatusTitle.contains("pending") ? "Retry VPN cleanup" : (model.vpnStatusTitle == "VPN setup needs attention" ? "Remove previous VPN profile" : "Remove VPN profile"))
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 12)
                                    .foregroundStyle(.white)
                                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.24)))
                            }
                            .disabled(model.isVPNBusy)
                            .confirmationDialog(
                                "Remove VPN profile?",
                                isPresented: $showingRemoveVPNConfirmation,
                                titleVisibility: .visible
                            ) {
                                Button("Remove profile", role: .destructive) {
                                    Task { await model.revokeVPNProfile() }
                                }
                                Button("Cancel", role: .cancel) { }
                            } message: {
                                Text("CyberDefence AI will try to revoke the gateway peer, then remove this phone’s local VPN profile and private key. If the server cannot be reached, local removal can still finish and server cleanup will be shown as pending. Device check-in remains linked.")
                            }
                        }
                    }
                    .padding(20)
                    .background(Color(red: 0.06, green: 0.12, blue: 0.19))
                    .overlay(RoundedRectangle(cornerRadius: 18).stroke(Color.white.opacity(0.10)))
                    .clipShape(RoundedRectangle(cornerRadius: 18))

                    VStack(alignment: .leading, spacing: 9) {
                        Text("CONNECT THIS DEVICE")
                            .font(.caption.weight(.bold))
                            .tracking(1.3)
                            .foregroundStyle(.white.opacity(0.62))
                        Text("Open the one-time connection link from your CyberDefence AI dashboard on this device. The app will verify it and securely save the device credential.")
                            .font(.body)
                            .foregroundStyle(.white.opacity(0.72))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(20)
                    .background(Color(red: 0.06, green: 0.12, blue: 0.19))
                    .clipShape(RoundedRectangle(cornerRadius: 18))

                    VStack(alignment: .leading, spacing: 12) {
                        Text("PROTECTION AVAILABILITY")
                            .font(.caption.weight(.bold))
                            .tracking(1.3)
                            .foregroundStyle(.white.opacity(0.62))
                        protectionRow("Device check-in", status: "Basic", detail: "Reports iOS version and device model after a verified check-in.")
                        Divider().overlay(.white.opacity(0.12))
                        protectionRow(
                            "VPN protection",
                            status: model.isVPNConnected ? "Connected" : (model.isVPNKillSwitchEnabled ? "Tunnel stopped; leak protection on" : "Not connected"),
                            detail: model.vpnStatusMessage
                        )
                        Divider().overlay(.white.opacity(0.12))
                        protectionRow(
                            "VPN leak protection",
                            status: model.isVPNKillSwitchEnabled ? "Configured" : "Not configured",
                            detail: model.isVPNKillSwitchEnabled
                                ? "iOS routes most network traffic through the VPN and drops traffic when the tunnel disconnects. Some system and local-network traffic may be excluded."
                                : "Not enabled. Connect the VPN to install the full-tunnel protection profile."
                        )
                        Divider().overlay(.white.opacity(0.12))
                        protectionRow("Antivirus and malware removal", status: "Not active", detail: "This iOS preview does not scan apps or remove malware.")
                    }
                    .padding(20)
                    .background(Color(red: 0.06, green: 0.12, blue: 0.19))
                    .clipShape(RoundedRectangle(cornerRadius: 18))

                    Text("Connection status is confirmed by the CyberDefence AI server. A successful check-in does not mean the device has full antivirus or VPN protection.")
                        .font(.footnote)
                        .foregroundStyle(.white.opacity(0.48))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(20)
            }
        }
        .preferredColorScheme(.dark)
        .task { await model.refreshConnection() }
    }

    private func protectionRow(_ title: String, status: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(title).font(.headline).foregroundStyle(.white)
                Spacer()
                Text(status)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.75))
            }
            Text(detail)
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.62))
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 4)
    }
}
