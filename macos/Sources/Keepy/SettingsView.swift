import SwiftUI
import ServiceManagement

struct GeneralSettingsView: View {
    private enum IdleLockChoice: Hashable {
        case after(Int)
        case never
        case custom
    }

    private static let idleLockPresets = [60, 300, 900, 1800, 3600, 14_400, 86_400]

    @EnvironmentObject var shortcuts: TrayShortcutSettings
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var updates: UpdateController
    @ViewState private var draft = Preferences()
    @ViewState private var saving = false
    @ViewState private var base = Preferences()
    @ViewState private var customIdleLockInput: String?

    private var idleLockChoice: Binding<IdleLockChoice> {
        Binding {
            if !draft.desktopIdleLockEnabled { return .never }
            if customIdleLockInput != nil || !Self.idleLockPresets.contains(draft.autoLockSeconds) { return .custom }
            return .after(draft.autoLockSeconds)
        } set: { choice in
            if choice == .never, !validCustomIdleLock { draft.autoLockSeconds = base.autoLockSeconds }
            customIdleLockInput = choice == .custom ? String(draft.autoLockSeconds) : nil
            draft.desktopIdleLockEnabled = choice != .never
            if case let .after(seconds) = choice { draft.autoLockSeconds = seconds }
        }
    }

    private var customIdleLock: Binding<String> {
        Binding {
            customIdleLockInput ?? String(draft.autoLockSeconds)
        } set: { input in
            customIdleLockInput = input
            if let seconds = Int(input), (60...86_400).contains(seconds) { draft.autoLockSeconds = seconds }
        }
    }

    private var validCustomIdleLock: Bool {
        guard let input = customIdleLockInput else { return true }
        return Int(input).map { (60...86_400).contains($0) } ?? false
    }

    private var hasChanges: Bool { draft != store.settings || !validCustomIdleLock }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section("Appearance") {
                    Picker("Theme", selection: $draft.appearance) {
                        Text("System").tag("system"); Text("Light").tag("light"); Text("Dark").tag("dark")
                    }
                    if #available(macOS 26, *) { Toggle("Liquid Glass", isOn: $draft.liquidGlass) }
                    else { Text("Liquid Glass is available on macOS 26 and later.").font(.caption).foregroundStyle(.secondary) }
                }
                Section("Security") {
                    Picker("Lock after inactivity", selection: idleLockChoice) {
                        ForEach(Self.idleLockPresets, id: \.self) { seconds in
                            Text(Duration.seconds(seconds).formatted(.units(allowed: [.hours, .minutes], width: .wide)))
                                .tag(IdleLockChoice.after(seconds))
                        }
                        Text("Custom").tag(IdleLockChoice.custom)
                        Text("Never").tag(IdleLockChoice.never)
                    }
                    if idleLockChoice.wrappedValue == .custom {
                        TextField("Custom interval (seconds)", text: customIdleLock)
                        if !validCustomIdleLock {
                            Text("Enter an interval between 60 and 86,400 seconds.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Text("The timer measures time without activity in Keepy.").font(.caption).foregroundStyle(.secondary)
                    Toggle("Lock vault when the computer locks", isOn: $draft.lockOnComputerLock)
                    Text("Locks immediately when you lock your Mac. Display sleep by itself follows the inactivity timer.")
                        .font(.caption).foregroundStyle(.secondary)
                    Stepper("Clear clipboard after \(draft.clipboardClearSeconds) seconds", value: $draft.clipboardClearSeconds, in: 5...3600, step: 5)
                }
                Section("Menu Bar") {
                    Toggle("Show full credential names", isOn: Binding(
                        get: { shortcuts.showFullCredentialNames }, set: { shortcuts.setShowFullCredentialNames($0) }
                    ))
                    Text("Off: entry and field only. On: include the full folder path. Full context is always available in tooltips. This setting applies immediately.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                TrayShortcutSection()
                Section("Startup") {
                    Toggle("Launch at login", isOn: $draft.autostart)
                    if SMAppService.mainApp.status == .requiresApproval {
                        Button("Allow in Login Items Settings…") { SMAppService.openSystemSettingsLoginItems() }
                    }
                }
                Section("Updates") {
                    Toggle("Automatically check for updates", isOn: Binding(
                        get: { updates.automaticallyChecks }, set: { updates.setAutomaticallyChecks($0) }
                    )).disabled(updates.configurationError != nil)
                    Button("Check for Updates…") { updates.check() }.disabled(!updates.canCheck)
                    if let error = updates.configurationError {
                        Text(error).font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("Updates are downloaded and installed only with your approval.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                EditorError()
            }.formStyle(.grouped).scrollContentBackground(.hidden)
            Divider()
            HStack {
                Text("Version \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development")").font(.caption).foregroundStyle(.secondary); Spacer()
                Button("Cancel") { resetDraft(to: store.settings); store.error = nil }
                    .disabled(!hasChanges || saving)
                if saving { ProgressView().controlSize(.small) }
                Button("Save") { saving = true; Task { if await store.saveSettings(draft,expected:base) {base=draft}; saving = false } }
                    .disabled(!hasChanges || !validCustomIdleLock || saving || !store.serviceAvailable)
            }.padding(16)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
            .onAppear { resetDraft(to: store.settings); store.error = nil }
            .onChange(of: hasChanges) { _, value in store.settingsHaveChanges = value }
            .onChange(of: store.settings) { _, value in
                if draft == base, validCustomIdleLock { resetDraft(to: value) }
                store.settingsHaveChanges = hasChanges
            }
            .onDisappear { store.settingsHaveChanges = false }
    }

    private func resetDraft(to preferences: Preferences) {
        draft = preferences
        base = preferences
        customIdleLockInput = nil
    }
}
