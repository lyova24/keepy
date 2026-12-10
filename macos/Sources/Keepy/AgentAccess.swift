import SwiftUI
import AppKit

struct AgentScope: Decodable { var operation: String; var resources: [String] }
struct AgentRequest: Decodable, Identifiable {
    var requestId: String; var vaultId: String; var scope: AgentScope
    var label: String; var lifetimeSeconds: Int; var state: String; var expiresAt: Double
    var approvalChannel: String?
    var id: String { requestId }
    var wholeVault: Bool { scope.resources == [vaultId] }
    var permissions: String {
        if scope.operation == "metadata" { return "Browse names, types and UUIDs only. No credential values, SSH details, writes or OS actions." }
        if scope.operation == "write" { return "Read and modify ALL data in this vault, including private SSH keys. No security settings or OS actions." }
        return wholeVault ? "Read ALL credential values in this vault, including saved private SSH keys." : "Read ONLY the field UUIDs below, including saved private keys for SSH credentials. No writes or OS actions."
    }
}
extension AppStore {
    func refreshAgentAccess() async throws {
        guard serviceAvailable else { return }
        let data = try await core.request("access_ui_poll")
        guard serviceAvailable else { return }
        let next = try CoreClient.decoder.decode([AgentRequest].self, from:data).filter { $0.approvalChannel != "cli" }
        let known = Set(agentRequests.map(\.id))
        agentRequests = next
        if next.contains(where: { $0.state == "pending" && !known.contains($0.id) }), !hasPendingEdits {
            showingAgentAccess = true
            NSApp.activate(ignoringOtherApps:true)
            NSApp.windows.first(where: { $0.identifier?.rawValue == "main" })?.makeKeyAndOrderFront(nil)
        }
    }
    func decideAgentAccess(_ id: String, approve: Bool) async {
        do { _ = try await core.request("access_decide",["request_id":id,"approve":approve]); try await refreshAgentAccess() }
        catch { fail(error) }
    }
    func revokeAgentAccess(_ id: String) async {
        do { _ = try await core.request("access_revoke",["request_id":id]); try await refreshAgentAccess() }
        catch { fail(error) }
    }
}
struct AgentAccessView: View {
    @EnvironmentObject var store: AppStore
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            Text("Agent Access").font(.title2.bold())
            Text("Agent labels are unverified text. Unlocking alone never grants access. Review the exact scope and duration before approving.").foregroundStyle(.secondary)
            ScrollView {
                LazyVStack(alignment:.leading,spacing:12) {
                    if store.agentRequests.isEmpty { Text("No access requests or active grants.").foregroundStyle(.secondary) }
                    ForEach(store.agentRequests) { request in AgentAccessRow(request:request).environmentObject(store) }
                }
            }
            if let error=store.error { Text(verbatim:error).foregroundStyle(.red).textSelection(.enabled) }
            HStack { Text("Locking or switching the approving vault revokes its grants.").font(.caption).foregroundStyle(.secondary); Spacer(); Button("Close") { store.showingAgentAccess=false }.keyboardShortcut(.cancelAction) }
        }.padding(22).frame(width:620,height:600)
    }
}
struct AgentAccessRow: View {
    @EnvironmentObject var store: AppStore
    let request: AgentRequest
    @ViewState private var password=""
    var body: some View {
        VStack(alignment:.leading,spacing:9) {
            HStack { Text(request.state.capitalized).font(.headline); Spacer(); Text("Up to \(request.lifetimeSeconds) seconds").monospacedDigit() }
            Text(verbatim:"Agent label (unverified): \(request.label)")
            Text(verbatim:"Vault: \(store.vaults.first(where:{$0.id==request.vaultId})?.name ?? request.vaultId)")
            Text(verbatim:request.permissions).fontWeight(.semibold)
            if !request.wholeVault { Text(verbatim:resourceDescriptions.joined(separator:"\n")).font(.system(.caption,design:.monospaced)).textSelection(.enabled) }
            Text(verbatim:"Request: \(request.id)").font(.system(.caption,design:.monospaced)).textSelection(.enabled)
            Text("\(request.state=="pending" ? "Approval deadline" : "Access deadline"): \(Date(timeIntervalSince1970:request.expiresAt).formatted(date:.omitted,time:.standard))").font(.caption).foregroundStyle(.secondary)
            if ["pending","approved"].contains(request.state) {
                if store.vault?.id != request.vaultId {
                    AgentUnlockForm(password:$password,busy:store.busy,unlock:unlock)
                }
                HStack {
                    if request.state == "pending" {
                        Button("Deny",role:.destructive) { Task { await store.decideAgentAccess(request.id,approve:false) } }
                        Spacer()
                        Button(request.scope.operation == "write" ? "Approve read and write" : "Approve read access") { Task { await store.decideAgentAccess(request.id,approve:true) } }
                            .disabled(store.vault?.id != request.vaultId || store.busy)
                    } else {
                        Button("Revoke access",role:.destructive) { Task { await store.revokeAgentAccess(request.id) } }.disabled(store.vault?.id != request.vaultId)
                    }
                }
            }
        }.padding(14).background(Color(nsColor:.controlBackgroundColor),in:RoundedRectangle(cornerRadius:10))
    }
    private var resourceDescriptions:[String] {
        func label(_ nodes:[VaultNode],_ id:String,_ path:[String]=[])->String? {
            for node in nodes {
                let path=path+[node.name]
                if let field=node.fields?.first(where:{$0.id==id}) {return (path+[field.label]).joined(separator:" / ")}
                if let found=label(node.children ?? [],id,path) {return found}
            }
            return nil
        }
        return request.scope.resources.map { id in
            let name=store.vault?.id==request.vaultId ? label(store.vault?.nodes ?? [],id) : nil
            return name.map { "\($0) — \(id)" } ?? id
        }
    }
    private func unlock() {
        let input=password; password=""; store.error=nil; store.selectedVaultId=request.vaultId
        Task { _ = await store.authenticate(password:input) }
    }
}

struct AgentUnlockForm: View {
    @Binding var password:String
    var busy:Bool
    var unlock:()->Void
    var body:some View {
        VStack(alignment:.leading,spacing:8) {
            SecureField("Master password — entered only into Keepy",text:$password).onSubmit(unlock)
            Button("Unlock requested vault in Keepy",action:unlock).disabled(password.isEmpty || busy)
        }
    }
}
