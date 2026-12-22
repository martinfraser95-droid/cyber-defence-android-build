import SwiftUI

@main
struct CyberDefenceAIApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .task { await model.refreshConnection() }
                .onOpenURL { url in
                    Task { await model.handleSetupLink(url) }
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        Task { await model.refreshConnection() }
                    }
                }
        }
    }
}
