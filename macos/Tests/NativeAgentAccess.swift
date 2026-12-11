import SwiftUI
import AppKit
import Foundation

private final class MachineAgent: @unchecked Sendable {
    let process=Process(), input=Pipe(), output=Pipe()
    let queue=DispatchQueue(label:"keepy.synthetic-agent")
    init(executable:URL) throws {
        process.executableURL=executable;process.arguments=["session"]
        process.standardInput=input;process.standardOutput=output;process.standardError=FileHandle.nullDevice
        try process.run()
    }
    func send(_ command:String,_ params:[String:Any],auth:[String:Any]?=nil) async throws -> [String:Any] {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                do {
                    var request:[String:Any]=["version":1,"id":1,"command":command,"params":params]
                    if let auth {request["vault_id"]=auth["vault_id"];request["session"]=auth["session"]}
                    var bytes=try JSONSerialization.data(withJSONObject:request);bytes.append(10)
                    precondition(!String(data:bytes,encoding:.utf8)!.contains("synthetic-human-password"),"Master password must never enter the agent pipe")
                    try input.fileHandleForWriting.write(contentsOf:bytes)
                    var response=Data()
                    while !response.contains(10) {
                        let chunk=output.fileHandleForReading.availableData
                        guard !chunk.isEmpty else {throw CoreError(message:"Synthetic agent disconnected")}
                        response.append(chunk)
                    }
                    continuation.resume(returning:try JSONSerialization.jsonObject(with:response) as! [String:Any])
                } catch {continuation.resume(throwing:error)}
            }
        }
    }
    deinit {try? input.fileHandleForWriting.close();if process.isRunning {process.terminate()};process.waitUntilExit()}
}
enum NativeAgentAccess {
    @MainActor static func run(executable:URL) async throws {
        let store=AppStore(core:CoreClient(executable:executable),pasteboard:NSPasteboard(name:.init("keepy-agent-\(UUID().uuidString)")))
        let created=await store.authenticate(name:"Agent consent \(UUID().uuidString)",password:"synthetic-human-password")
        precondition(created)
        let saved=await store.mutate("add_entry",["name":"Build fixture","fields":[["label":"Token","kind":"secret","masked":true,"value":"synthetic-consented"]]])
        precondition(saved)
        let vault=store.vault!,entry=vault.nodes[0],field=entry.fields![0]
        try await store.refreshAgentAccess()
        let agent=try MachineAgent(executable:executable.deletingLastPathComponent().appendingPathComponent("keepy-cli"))
        let params:[String:Any]=["approval_channel":"gui","vault_id":vault.id,"scope":["operation":"read","resources":[field.id]],"lifetime_seconds":300,"label":"Synthetic build agent"]
        store.edit(entry)
        precondition(store.editor != nil)
        let pending=try await agent.send("access_request",params)["result"] as! [String:Any]
        let id=pending["request_id"] as! String
        try await store.refreshAgentAccess()
        precondition(store.agentRequests.contains {$0.id==id && $0.state=="pending"})
        precondition(store.hasCurrentAgentAccess && !store.showingAgentAccess, "Pending request interrupted an editor")
        store.editor = nil
        try await store.refreshAgentAccess()
        precondition(store.showingAgentAccess, "Pending request was lost while the editor was open")
        store.showingAgentAccess = false
        try await store.refreshAgentAccess()
        precondition(!store.showingAgentAccess, "Dismissed request reopened the panel")
        store.lock();await store.refresh()
        try await snapshot("pending-unlock",store:store)
        try await snapshotView("masked-password",view:AnyView(AgentUnlockForm(password:.constant("synthetic-human-password"),busy:false,unlock:{}).padding(22).frame(width:620,height:180)))
        store.selectedVaultId=vault.id
        let wrong=await store.authenticate(password:"wrong")
        precondition(!wrong)
        try await snapshot("authentication-error",store:store)
        store.error=nil
        let unlocked=await store.authenticate(password:"synthetic-human-password")
        precondition(unlocked)
        let stillPending = try await agent.send("access_status", ["request_id": id])["result"] as! [String: Any]
        precondition(stillPending["state"] as? String == "pending", "Unlocking the vault approved the request")
        try await snapshot("review-read-scope",store:store)
        await store.decideAgentAccess(id,approve:true)
        let approved=try await agent.send("access_status",["request_id":id])["result"] as! [String:Any]
        precondition(approved["state"] as? String == "approved")
        try await snapshot("active-grant",store:store)
        let read=try await agent.send("field_value",["entry_id":entry.id,"id":field.id],auth:approved)
        precondition((read["result"] as? [String:Any])?["value"] as? String == "synthetic-consented")
        await store.revokeAgentAccess(id)
        let rejected=try await agent.send("field_value",["entry_id":entry.id,"id":field.id],auth:approved)
        precondition(rejected["ok"] as? Bool == false)
        try await snapshot("revoked",store:store)
        let next=try await agent.send("access_request",params)["result"] as! [String:Any]
        let deniedID=next["request_id"] as! String
        await store.decideAgentAccess(deniedID,approve:false)
        let denied=try await agent.send("access_status",["request_id":deniedID])["result"] as! [String:Any]
        precondition(denied["state"] as? String == "denied")
        store.agentRequests=store.agentRequests.filter {$0.id==deniedID}
        try await snapshot("denied",store:store)
        let writeParams:[String:Any]=["approval_channel":"gui","vault_id":vault.id,"scope":["operation":"write","resources":[vault.id]],"lifetime_seconds":300,"label":"Synthetic writer"]
        let writePending=try await agent.send("access_request",writeParams)["result"] as! [String:Any]
        let writeID=writePending["request_id"] as! String
        try await store.refreshAgentAccess()
        store.agentRequests=store.agentRequests.filter {$0.id==writeID}
        try await snapshot("review-write-scope",store:store)
        await store.decideAgentAccess(writeID,approve:true)
        let writeGrant=try await agent.send("access_status",["request_id":writeID])["result"] as! [String:Any]
        let written=try await agent.send("group_create",["name":"Approved native writer"],auth:writeGrant)
        precondition(written["ok"] as? Bool == true)
        // #80: a GUI draft must not erase a concurrent authorized agent commit.
        await verifyConcurrentDraft(store:store,agent:agent,grant:writeGrant,entry:entry,executable:executable)
        store.lock();await store.refresh()
        let expired=try await agent.send("access_status",["request_id":writeID])["result"] as! [String:Any]
        precondition(expired["state"] as? String == "expired")
        store.agentRequests=store.agentRequests.filter {$0.id==writeID}
        try await snapshot("expired",store:store)
        await store.shutdown()
        print("Native agent access passed: independent subprocess, masked user authentication, scope review, explicit approval, permitted read, revoke and deny.")
    }
    @MainActor private static func verifyConcurrentDraft(store:AppStore,agent:MachineAgent,grant:[String:Any],entry:VaultNode,executable:URL) async {
        store.showingAgentAccess=false; store.edit(store.vault!.node(entry.id)!)
        let route=store.editor!
        let window=NSWindow(contentRect:NSRect(x:0,y:0,width:620,height:600),styleMask:[.titled],backing:.buffered,defer:false)
        window.isReleasedWhenClosed=false
        let host=NSHostingView(rootView:EditorView(route:route).environmentObject(store).frame(width:620,height:600).background(Color(nsColor:.windowBackgroundColor)).preferredColorScheme(.light))
        window.contentView=host;window.orderFront(nil);defer {window.close()}
        do {
            try await Task.sleep(for:.milliseconds(200))
            let added=try await agent.send("field_create",["entry_id":entry.id,"patch":["label":"Concurrent agent field","kind":"text","value":"synthetic-new-field"]],auth:grant)
            precondition(added["ok"] as? Bool == true)
            await store.refresh()
            let saved=await store.mutate("update_entry",["entry_id":entry.id,"name":"Stale draft","fields":entry.fields!.map {FieldDraft($0).payload}])
            precondition(!saved && store.editor?.id==route.id)
            precondition(store.vault!.node(entry.id)!.fields!.count==2)
            try await Task.sleep(for:.milliseconds(100))
            try captureExisting("stale-editor-conflict",host:host)
            store.editor=nil;store.error=nil
            let fresh=store.vault!.node(entry.id)!;store.edit(fresh)
            var drafts=fresh.fields!.map(FieldDraft.init)
            for index in drafts.indices where drafts[index].masked { drafts[index].value=try await store.fieldString("reveal_field",entry:entry.id,field:drafts[index].id) }
            let retried=await store.mutate("update_entry",["entry_id":entry.id,"name":"Fresh editor","fields":drafts.map(\.payload)])
            precondition(retried && store.vault!.node(entry.id)!.fields!.count==2)
            store.editor=nil
            let base=store.settings
            let writer=CoreClient(executable:executable)
            let seconds=base.clipboardClearSeconds==5 ? 10 : 5
            _ = try await writer.request("patch_security_settings",["clipboard_clear_seconds":seconds])
            var draft=base;draft.appearance=base.appearance=="dark" ? "light" : "dark"
            let staleSettings=await store.saveSettings(draft,expected:base)
            precondition(!staleSettings)
            await store.refresh()
            precondition(store.settings.clipboardClearSeconds==seconds)
            await writer.stop()
            store.error=nil
            print("Native concurrent drafts passed: preserved editor, conflict feedback, fresh retry and shared preference conflict.")
        } catch {preconditionFailure("Synthetic concurrency verification failed: \(error)")}
    }
    @MainActor private static func captureExisting(_ name:String,host:NSView) throws {
        guard let path=ProcessInfo.processInfo.environment["KEEPY_AGENT_SNAPSHOTS"] else {return}
        let directory=URL(fileURLWithPath:path);try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
        host.layoutSubtreeIfNeeded()
        let bitmap=host.bitmapImageRepForCachingDisplay(in:host.bounds)!
        host.cacheDisplay(in:host.bounds,to:bitmap)
        try bitmap.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent(name+".png"))
    }
    @MainActor static func snapshot(_ name:String,store:AppStore) async throws {
        try await snapshotView(name,view:AnyView(AgentAccessView().environmentObject(store)))
    }
    @MainActor static func snapshotView(_ name:String,view:AnyView) async throws {
        guard let path=ProcessInfo.processInfo.environment["KEEPY_AGENT_SNAPSHOTS"] else {return}
        let directory=URL(fileURLWithPath:path);try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
        let window=NSWindow(contentRect:NSRect(x:0,y:0,width:620,height:600),styleMask:[.titled],backing:.buffered,defer:false)
        window.isReleasedWhenClosed=false;window.title="Synthetic Keepy consent preview"
        let host=NSHostingView(rootView:view.background(Color(nsColor:.windowBackgroundColor)).preferredColorScheme(.light))
        window.contentView=host;window.orderFront(nil);defer {window.close()}
        try await Task.sleep(for:.milliseconds(100));host.layoutSubtreeIfNeeded()
        let bitmap=host.bitmapImageRepForCachingDisplay(in:host.bounds)!
        host.cacheDisplay(in:host.bounds,to:bitmap)
        try bitmap.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent(name+".png"))
    }
}
