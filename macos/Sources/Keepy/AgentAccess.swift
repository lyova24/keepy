import SwiftUI
import AppKit

struct AgentScope: Decodable {
    var operation: String
    var resources: [String]
}

struct AgentRequest: Decodable, Identifiable {
    var requestId: String
    var vaultId: String
    var scope: AgentScope
    var label: String
    var lifetimeSeconds: Int
    var state: String
    var expiresAt: Double
    var approvalChannel: String?

    var id: String { requestId }
    var wholeVault: Bool { scope.resources == [vaultId] }
    var isPending: Bool { state == "pending" }
    var isActive: Bool { state == "approved" }

    var consent: (title: String, explanation: String, approve: String)? {
        switch scope.operation {
        case "metadata":
            return ("Browse vault structure",
                    "Share names, paths, types, and identifiers. Credential values and SSH details stay private.",
                    "Allow browsing")
        case "read" where wholeVault:
            return ("Read all credentials",
                    "Share every credential value in this vault, including saved SSH private keys.",
                    "Allow reading entire vault")
        case "read":
            return ("Read selected fields",
                    "Share values for the requested fields, including saved private keys for SSH credentials.",
                    "Allow reading selected fields")
        case "write":
            return ("Read and modify entire vault",
                    "Share and allow changes to all vault data, including saved SSH private keys. Access is limited to vault data.",
                    "Allow reading and writing")
        default:
            return nil
        }
    }

    var statusTitle: String {
        switch state {
        case "pending": return "Awaiting decision"
        case "approved": return "Access active"
        case "revoked": return "Access revoked"
        default: return state.capitalized
        }
    }
}

extension AppStore {
    var hasPendingAgentRequests: Bool { agentRequests.contains(where: \.isPending) }
    var hasActiveAgentAccess: Bool { agentRequests.contains(where: \.isActive) }
    var hasCurrentAgentAccess: Bool { hasPendingAgentRequests || hasActiveAgentAccess }

    func refreshAgentAccess() async throws {
        guard serviceAvailable else { return }
        let data = try await core.request("access_ui_poll")
        guard serviceAvailable else { return }
        let next = try CoreClient.decoder.decode([AgentRequest].self, from: data).filter { $0.approvalChannel != "cli" }
        agentRequests = next

        let pending = Set(next.lazy.filter(\.isPending).map(\.id))
        presentedAgentRequests.formIntersection(pending)
        if showingAgentAccess {
            presentedAgentRequests = pending
            return
        }
        guard !pending.isSubset(of: presentedAgentRequests), !hasPendingEdits, !settingsPresented,
              !touchIDInProgress, deleteTarget == nil, error == nil else { return }

        presentedAgentRequests = pending
        showingAgentAccess = true
        NSApp.activate(ignoringOtherApps: true)
        NSApp.windows.first(where: { $0.identifier?.rawValue == "main" })?.makeKeyAndOrderFront(nil)
    }

    func decideAgentAccess(_ id: String, approve: Bool) async {
        await submitAgentAction("access_decide", ["request_id": id, "approve": approve])
    }

    func revokeAgentAccess(_ id: String) async {
        await submitAgentAction("access_revoke", ["request_id": id])
    }

    private func submitAgentAction(_ command: String, _ arguments: [String: Any]) async {
        guard serviceAvailable, !busy else { return }
        busy = true
        defer { busy = false }
        error = nil
        do {
            _ = try await core.request(command, arguments)
            try await refreshAgentAccess()
        } catch { fail(error) }
    }
}

struct AgentAccessView: View {
    @EnvironmentObject var store: AppStore

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Agent Access").font(.title2.bold())
            if store.agentRequests.isEmpty {
                ContentUnavailableView("No agent access", systemImage: "person.crop.circle",
                                       description: Text("Requests sent to Keepy appear here."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 12) {
                        ForEach(store.agentRequests) { request in AgentAccessRow(request: request) }
                    }
                }
            }
            if let error = store.error {
                Text(verbatim: error).foregroundStyle(.red).textSelection(.enabled)
            }
            HStack {
                if store.hasActiveAgentAccess {
                    Text("Locking or switching the approving vault ends access.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Close") { store.showingAgentAccess = false }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 560, height: 480)
        .onAppear {
            store.presentedAgentRequests.formUnion(store.agentRequests.lazy.filter(\.isPending).map(\.id))
        }
    }
}

private struct AgentAccessRow: View {
    @EnvironmentObject var store: AppStore
    let request: AgentRequest
    @ViewState private var password = ""

    private var targetUnlocked: Bool { store.vault?.id == request.vaultId }
    private var deadline: Date { Date(timeIntervalSince1970: request.expiresAt) }
    private var targetName: String {
        store.vaults.first(where: { $0.id == request.vaultId })?.name ?? "Unknown vault"
    }

    var body: some View {
        let paths = fieldPaths
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = Int(ceil(deadline.timeIntervalSince(context.date)))
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: targetName).font(.headline)
                    Spacer(minLength: 0)
                    Text(request.statusTitle).font(.caption.weight(.medium)).foregroundStyle(.secondary)
                }
                if let consent = request.consent {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(consent.title).fontWeight(.semibold)
                        Text(consent.explanation).foregroundStyle(.secondary)
                    }
                } else {
                    Text("Unsupported access request").fontWeight(.semibold)
                }
                if request.isPending || request.isActive {
                    timing(remaining)
                }
                if !request.label.isEmpty {
                    Text(verbatim: "Unverified agent: \(request.label)").foregroundStyle(.secondary)
                }
                if !paths.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(paths.indices, id: \.self) { index in
                            if let path = paths[index] { Text(verbatim: path).textSelection(.enabled) }
                            else { Text("Requested field is missing").foregroundStyle(.red) }
                        }
                    }
                }
                details
                if remaining > 0 && (request.isPending || request.isActive) {
                    actions(fieldsAvailable: paths.allSatisfy { $0 != nil })
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay {
                RoundedRectangle(cornerRadius: 10).strokeBorder(.primary.opacity(0.08)).allowsHitTesting(false)
            }
        }
    }

    private func timing(_ remaining: Int) -> some View {
        let duration = Duration.seconds(max(0, remaining)).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .abbreviated))
        return VStack(alignment: .leading, spacing: 3) {
            if remaining <= 0 {
                Text(request.isPending ? "Request expired" : "Access ended")
            } else if request.isPending {
                let grant = Duration.seconds(request.lifetimeSeconds).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .abbreviated))
                Text("Respond in \(duration) · Access for \(grant)")
            } else {
                Text("Access ends in \(duration)")
            }
        }.font(.callout).monospacedDigit()
    }

    private var details: some View {
        DisclosureGroup("Details") {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: "Request ID: \(request.id)")
                Text(verbatim: "Vault ID: \(request.vaultId)")
                if !request.wholeVault {
                    Text(verbatim: "Field IDs: " + request.scope.resources.joined(separator: "\n"))
                }
            }
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 4)
        }
    }

    private var fieldPaths: [String?] {
        guard !request.wholeVault, targetUnlocked, let vault = store.vault else { return [] }
        func path(to id: String, in nodes: [VaultNode], prefix: [String] = []) -> String? {
            for node in nodes {
                let segments = prefix + [node.name]
                if let field = node.fields?.first(where: { $0.id == id }) {
                    return (segments + [field.label]).joined(separator: " / ")
                }
                if let child = path(to: id, in: node.children ?? [], prefix: segments) { return child }
            }
            return nil
        }
        return request.scope.resources.map { path(to: $0, in: vault.nodes) }
    }

    @ViewBuilder private func actions(fieldsAvailable: Bool) -> some View {
        if !targetUnlocked && request.consent != nil {
            if store.vault != nil {
                Text("Unlocking this vault closes \(store.vaultName) and ends its active grants.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                Text(request.isPending ? "Unlock the vault to review and approve this request." : "Unlock the vault to revoke access.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            AgentUnlockForm(password: $password, busy: store.busy,
                            buttonTitle: store.vault == nil ? "Unlock vault" : "Switch and unlock", unlock: unlock)
        }
        HStack {
            if request.isPending {
                Button("Deny", role: .destructive) { Task { await store.decideAgentAccess(request.id, approve: false) } }
                Spacer()
                if targetUnlocked, let consent = request.consent {
                    Button(consent.approve) { Task { await store.decideAgentAccess(request.id, approve: true) } }
                        .buttonStyle(.borderedProminent)
                        .disabled(!fieldsAvailable)
                }
            } else if targetUnlocked {
                Spacer()
                Button("Revoke access", role: .destructive) { Task { await store.revokeAgentAccess(request.id) } }
            }
        }
        .disabled(store.busy)
    }

    private func unlock() {
        guard !store.busy, deadline > .now, !password.isEmpty else { return }
        let input = password
        password = ""
        store.error = nil
        store.selectedVaultId = request.vaultId
        Task { _ = await store.authenticate(password: input) }
    }
}

struct AgentUnlockForm: View {
    @Binding var password: String
    var busy: Bool
    var buttonTitle = "Unlock vault"
    var unlock: () -> Void

    var body: some View {
        HStack {
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .onSubmit { if !password.isEmpty && !busy { unlock() } }
            Button(buttonTitle, action: unlock).disabled(password.isEmpty || busy)
        }
        .disabled(busy)
    }
}
