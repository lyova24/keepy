import AppKit
import Foundation

// A private pipe owns this lease. EOF (including broker failure) clears it early.
guard let line = readLine(), let data = line.data(using: .utf8),
      let request = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let value = request["value"] as? String else { exit(2) }
if request["action"] as? String == "open_url" {
    guard let parts = URLComponents(string:value), ["http","https"].contains(parts.scheme ?? ""),
          let host = parts.host, !host.isEmpty, let url = parts.url,
          NSWorkspace.shared.open(url) else { exit(5) }
    FileHandle.standardOutput.write(Data("{\"ok\":true}\n".utf8)); exit(0)
}
guard let seconds = request["seconds"] as? Int, (5...3600).contains(seconds) else { exit(2) }
let board = ProcessInfo.processInfo.environment["KEEPY_PASTEBOARD"].map { NSPasteboard(name: NSPasteboard.Name($0)) } ?? .general
board.clearContents()
guard board.setString(value, forType: .string) else { exit(5) }
let ownership = board.changeCount
FileHandle.standardOutput.write(Data("{\"ok\":true}\n".utf8))
let ended = DispatchSemaphore(value: 0)
DispatchQueue.global().async { _ = readLine(); ended.signal() }
_ = ended.wait(timeout: .now() + .seconds(seconds))
if board.changeCount == ownership { board.clearContents() }
