import SwiftUI

@main
struct PadLinkApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .onAppear {
                    // Mantener pantalla encendida
                    UIApplication.shared.isIdleTimerDisabled = true
                }
        }
    }
}