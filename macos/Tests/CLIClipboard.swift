import AppKit
import Foundation

final class Client {
    let process = Process(), input = Pipe(), output = Pipe()
    init(_ path: String, _ args: [String], _ environment: [String:String]) throws {
        process.executableURL = URL(fileURLWithPath:path); process.arguments = args
        process.environment = environment; process.standardInput = input; process.standardOutput = output
        process.standardError = FileHandle.nullDevice; try process.run()
    }
    func send(_ request: [String:Any]) throws -> [String:Any] {
        try sendInOrder([request])[0]
    }
    func sendInOrder(_ requests: [[String:Any]]) throws -> [[String:Any]] {
        var data = Data()
        for request in requests {
            data.append(try JSONSerialization.data(withJSONObject:request)); data.append(10)
        }
        try input.fileHandleForWriting.write(contentsOf:data)
        return try requests.map { _ in
            var reply = Data()
            while let byte = try output.fileHandleForReading.read(upToCount:1), !byte.isEmpty {
                if byte[0] == 10 { break }; reply.append(byte)
            }
            return try JSONSerialization.jsonObject(with:reply) as! [String:Any]
        }
    }
    func close() { try? input.fileHandleForWriting.close(); process.waitUntilExit() }
}
let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true)
defer { try? FileManager.default.removeItem(at:root) }
let board = NSPasteboard(name:NSPasteboard.Name("keepy-cli-test-\(UUID().uuidString)"))
defer { board.releaseGlobally() }
var environment = ProcessInfo.processInfo.environment
environment["KEEPY_DATA_DIR"] = root.path; environment["KEEPY_PASTEBOARD"] = board.name.rawValue
let binary = CommandLine.arguments[1]
let gui = try Client(URL(fileURLWithPath:binary).deletingLastPathComponent().appendingPathComponent("keepy-core").path, [], environment)
func core(_ command: String, _ params: [String:Any] = [:]) throws -> Any {
    var args = params; args["id"] = 1; args["command"] = command
    let response = try gui.send(args); precondition(response["error"] == nil)
    return response["result"]!
}
let vault = try core("create_vault", ["name":"Clipboard fixture","password":"password123"]) as! [String:Any]
let otherVault = try core("create_vault", ["name":"Another vault","password":"password123"]) as! [String:Any]
_ = try core("update_settings",["settings":["autostart":false,"auto_lock_seconds":60,"clipboard_clear_seconds":5,"appearance":"system","liquid_glass":false]])
let agent = try Client(binary,["session"],environment)
let login = try agent.send(["version":1,"id":1,"command":"vault_unlock","params":["vault_id":vault["id"]!,"password":"password123"]])
var auth = login["result"] as! [String:Any]
func query(_ command:String,_ params:[String:Any] = [:]) throws -> [String:Any] {
    let response = try agent.send(["version":1,"id":2,"command":command,"params":params,"vault_id":auth["vault_id"]!,"session":auth["session"]!])
    precondition(response["ok"] as? Bool == true,"Command failed: \(command)")
    return response
}
let added = try query("entry_create",["name":"Fixture","fields":[["label":"Secret","kind":"secret","masked":true,"value":"synthetic-copy"]]])["result"] as! [String:Any]
let tree = try query("tree")["result"] as! [String:Any]
let field = (tree["items"] as! [[String:Any]]).first { $0["type"] as? String == "field" }!
let reference:[String:Any] = ["entry_id":added["id"]!,"id":field["id"]!]
board.clearContents(); board.setString("unrelated",forType:.string)
_ = try query("field_value",reference)
precondition(board.string(forType:.string) == "unrelated")
let copied = try query("field_copy",reference)
let encodedCopy = try JSONSerialization.data(withJSONObject:copied)
precondition(!String(data:encodedCopy,encoding:.utf8)!.contains("synthetic-copy"))
precondition(board.string(forType:.string) == "synthetic-copy")
Thread.sleep(forTimeInterval:5.5)
precondition(board.string(forType:.string) == nil)
_ = try query("field_copy",reference)
let lockReplies = try agent.sendInOrder([
    ["version":1,"id":6,"command":"vault_lock"],
    ["version":1,"id":7,"command":"field_copy","params":reference,"vault_id":auth["vault_id"]!,"session":auth["session"]!]
])
precondition(lockReplies[0]["ok"] as? Bool == true)
precondition((lockReplies[1]["error"] as? [String:Any])?["code"] as? String == "unauthorized_session")
precondition(board.string(forType:.string) == nil)
auth = try agent.send(["version":1,"id":3,"command":"vault_unlock","params":["vault_id":vault["id"]!,"password":"password123"]])["result"] as! [String:Any]
_ = try query("field_copy",reference)
let switchReplies = try agent.sendInOrder([
    ["version":1,"id":8,"command":"vault_select","params":["vault_id":otherVault["id"]!]],
    ["version":1,"id":9,"command":"field_copy","params":reference,"vault_id":auth["vault_id"]!,"session":auth["session"]!]
])
precondition(switchReplies[0]["ok"] as? Bool == true)
precondition((switchReplies[1]["error"] as? [String:Any])?["code"] as? String == "unauthorized_session")
precondition(board.string(forType:.string) == nil)
auth = try agent.send(["version":1,"id":10,"command":"vault_unlock","params":["vault_id":vault["id"]!,"password":"password123"]])["result"] as! [String:Any]
_ = try query("field_copy",reference)
board.clearContents(); board.setString("another-app",forType:.string)
_ = try query("vault_lock")
precondition(board.string(forType:.string) == "another-app")
// The auth generation changed; use the new login receipt for subsequent requests.
let relogin = try agent.send(["version":1,"id":4,"command":"vault_unlock","params":["vault_id":vault["id"]!,"password":"password123"]])["result"] as! [String:Any]
let final = try agent.send(["version":1,"id":5,"command":"field_copy","params":reference,"vault_id":relogin["vault_id"]!,"session":relogin["session"]!])
precondition(final["ok"] as? Bool == true)
agent.close()
let deadline = Date().addingTimeInterval(3)
while board.string(forType:.string) != nil && Date() < deadline { Thread.sleep(forTimeInterval:0.05) }
precondition(board.string(forType:.string) == nil)
gui.close()
print("CLI clipboard passed: explicit copy, redaction, independent reads, timeout, foreign writes, lock, vault switch, queued stale requests and client exit.")
