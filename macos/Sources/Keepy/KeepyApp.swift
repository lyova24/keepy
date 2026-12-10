import SwiftUI
import AppKit
import CoreServices

@main struct KeepyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var store = AppStore()
    @StateObject private var updates = UpdateController()
    @StateObject private var shortcuts = TrayShortcutSettings()
    @StateObject private var tray = TrayMenuController()
    var body: some Scene {
        Window(AppLogo.name, id: "main") {
            WorkspaceView(restart: delegate.restart).environmentObject(store).preferredColorScheme(store.colorScheme)
                .modifier(WindowSurface(enabled: store.settings.liquidGlass))
                .background(TrayMenuBridge(controller: tray, store: store, shortcuts: shortcuts))
                .background(SettingsAccessBridge(store: store))
                .onAppear { delegate.attach(store, updates: updates, tray: tray) }
        }
        .defaultSize(width: 560, height: 620)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { updates.check() }.disabled(!updates.canCheck)
                Button("Show Diagnostic Log") { Task { await AppDiagnostics.shared.show() } }
            }
            CommandGroup(after: .newItem) {
                Button("New Entry") { store.addEntry() }.keyboardShortcut("n").disabled(store.vault == nil || store.busy || store.editor != nil || store.vaultSettingsHaveChanges)
                Button("New Group") { store.addGroup() }.keyboardShortcut("n", modifiers: [.command, .shift]).disabled(store.vault == nil || store.busy || store.editor != nil || store.vaultSettingsHaveChanges)
                Divider()
                Button("Import YAML…") { store.importYAML() }.keyboardShortcut("i", modifiers: [.command, .shift]).disabled(store.vault == nil || store.busy || store.editor != nil || store.vaultSettingsHaveChanges)
                Button("New Vault…") { store.editor = EditorRoute(kind: .createVault) }.disabled(store.busy || !store.serviceAvailable || store.editor != nil || store.vaultSettingsHaveChanges)
            }
            CommandMenu("Vault") {
                Button("Agent Access…") { store.showingAgentAccess=true }.disabled(!store.serviceAvailable || store.editor != nil)
                Button("Current Vault Settings…") { store.openVaultSettings(.overview) }.disabled(!store.canManageVault)
                Divider()
                Button("Lock Vault") { store.lock() }.keyboardShortcut("l", modifiers: [.command, .shift]).disabled(store.vault == nil)
                Button("Edit Selection…") { if let node = store.selectedNode { store.edit(node) } }.keyboardShortcut("e").disabled(store.selectedNode == nil || store.busy || store.editor != nil || store.vaultSettingsHaveChanges)
            }
        }
        Settings {
            SettingsView().environmentObject(store).environmentObject(updates).environmentObject(shortcuts).preferredColorScheme(store.colorScheme)
                .modifier(WindowSurface(enabled: store.settings.liquidGlass))
        }
    }
}
@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    private weak var store: AppStore?
    private var observers: [NSObjectProtocol] = []
    private var eventMonitor: Any?
    private var timer: Timer?
    private var watchdog: MainRunLoopWatchdog? = MainRunLoopWatchdog()
    private var launchedAtLogin = false
    private var tray: TrayMenuController?
    private var restartRequested = false
    func applicationDidFinishLaunching(_ notification: Notification) {
        let event = NSAppleEventManager.shared().currentAppleEvent
        launchedAtLogin = event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem || event?.paramDescriptor(forKeyword: keyAELaunchedAsLogInItem) != nil || ProcessInfo.processInfo.arguments.contains("--hidden")
        if launchedAtLogin { NSApp.hide(nil) }
        else if ProcessInfo.processInfo.arguments.contains("--restarted") { NSApp.activate() }
    }
    func applicationWillFinishLaunching(_ notification: Notification) {
        guard ProcessInfo.processInfo.environment["KEEPY_DATA_DIR"] == nil,
              let identifier = Bundle.main.bundleIdentifier else { return }
        if let existing = NSRunningApplication.runningApplications(withBundleIdentifier: identifier).first(where: { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }) {
            existing.activate(options: [.activateAllWindows])
            NSApp.terminate(nil)
        }
    }
    func attach(_ store: AppStore, updates: UpdateController, tray: TrayMenuController) {
        guard self.store == nil else { return }
        self.store = store
        self.tray = tray
        updates.start()
        if !UserDefaults.standard.bool(forKey: "compactWorkspaceLayout") {
            DispatchQueue.main.async {
                guard let window = NSApp.windows.first(where: { $0.identifier?.rawValue == "main" }) else { return }
                window.setContentSize(NSSize(width: 560, height: 620))
                window.center()
                UserDefaults.standard.set(true, forKey: "compactWorkspaceLayout")
            }
        }
        observers.append(store.observeComputerLock(on: DistributedNotificationCenter.default()))
        observers.append(NotificationCenter.default.addObserver(forName: .coreStopped, object: nil, queue: .main) { [weak store] _ in
            Task { @MainActor in store?.serviceStopped() }
        })
        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak store] event in
            Task { @MainActor in store?.touch() }; return event
        }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak store] _ in Task { @MainActor in await store?.refresh() } }
        Task { await store.refresh() }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func restart() {
        restartRequested = true
        NSApp.terminate(nil)
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let shouldRestart = restartRequested
        restartRequested = false
        if store?.touchIDInProgress == true { store?.lock() }
        if (store?.busy == true || store?.settingsSaving == true) && store?.touchIDInProgress != true {
            let alert = NSAlert()
            alert.messageText = "Keepy is saving changes"
            alert.informativeText = "Wait for the current operation to finish, then try again."
            alert.runModal()
            return .terminateCancel
        }
        if let store, store.hasPendingEdits && !store.touchIDInProgress {
            let alert = NSAlert()
            alert.messageText = shouldRestart ? "Discard unsaved changes and restart?" : "Discard unsaved changes and quit?"
            alert.informativeText = "An editor or unsaved Settings is open. Choose Keep Editing to save your changes first."
            alert.addButton(withTitle: "Keep Editing")
            alert.addButton(withTitle: shouldRestart ? "Discard and Restart" : "Discard and Quit")
            guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
        }
        if shouldRestart {
            do { try scheduleRestart() }
            catch {
                AppDiagnostics.shared.record(.app, .restartFailed, number: (error as NSError).code)
                store?.error = "Keepy could not restart. Quit and reopen the application."
                return .terminateCancel
            }
        }
        timer?.invalidate()
        tray?.stop()
        Task {
            await store?.shutdown()
            watchdog = nil
            await AppDiagnostics.shared.flush(waitUpTo: .milliseconds(500))
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
    private func scheduleRestart() throws {
        guard let executable = Bundle.main.executableURL,
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            throw CocoaError(.fileNoSuchFile)
        }

        // Wait for this instance to exit before Keepy's single-instance check runs again.
        let launcher = Process()
        launcher.executableURL = URL(fileURLWithPath: "/bin/sh")
        launcher.arguments = ["-c", """
            while /bin/kill -0 "$1" 2>/dev/null; do /bin/sleep 0.1; done
            exec "$2" --restarted
            """, "keepy-restart", String(ProcessInfo.processInfo.processIdentifier), executable.path]
        launcher.standardInput = FileHandle.nullDevice
        launcher.standardOutput = FileHandle.nullDevice
        launcher.standardError = FileHandle.nullDevice
        try launcher.run()
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { sender.windows.first(where: { $0.identifier?.rawValue == "main" })?.makeKeyAndOrderFront(nil) }
        return true
    }
}
