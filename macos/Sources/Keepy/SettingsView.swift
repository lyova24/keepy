import SwiftUI
import ServiceManagement

struct GeneralSettingsView: View {
    @EnvironmentObject var shortcuts: TrayShortcutSettings
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var updates: UpdateController
    @ViewState private var draft = Preferences()
    @ViewState private var saving = false
    @ViewState private var base = Preferences()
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
                    Stepper("Lock after \(draft.autoLockSeconds / 60) minutes of inactivity", value: $draft.autoLockSeconds, in: 60...86400, step: 60)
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
                Button("Cancel") { draft = store.settings; base = store.settings; store.error = nil }
                    .disabled(draft == store.settings || saving)
                if saving { ProgressView().controlSize(.small) }
                Button("Save") { saving = true; Task { if await store.saveSettings(draft,expected:base) {base=draft}; saving = false } }.disabled(draft == store.settings || saving || !store.serviceAvailable)
            }.padding(16)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
            .onAppear { draft = store.settings; base = store.settings; store.error = nil }
            .onChange(of: draft) { _, value in store.settingsHaveChanges = value != store.settings }
            .onChange(of: store.settings) { _, value in
                if draft == base {draft=value;base=value}
                store.settingsHaveChanges = draft != value
            }
            .onDisappear { store.settingsHaveChanges = false }
    }
}
