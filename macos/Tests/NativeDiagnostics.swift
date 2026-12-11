import Foundation

@MainActor enum NativeDiagnostics {
    static func run() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("keepy-diagnostics-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = AppDiagnostics(directory: root.appendingPathComponent("journal"))
        let secret = "SYNTHETIC_DO_NOT_LOG"

        let quick = CoreRequestWatch(journal: journal, operation: "bootstrap", threshold: .milliseconds(50))
        quick.finish()

        let monitor = MainRunLoopWatchdog(journal: journal, interval: .milliseconds(30), thresholdMs: 180)
        try await Task.sleep(for: .milliseconds(120))
        blockMainRunLoop()
        try await Task.sleep(for: .milliseconds(120))
        withExtendedLifetime(monitor) {}

        let fakeCore = root.appendingPathComponent("fake-core")
        try """
            #!/bin/sh
            IFS= read -r request
            attempts=0
            while [ ! -f "$0.release" ] && [ "$attempts" -lt 100 ]; do
                /bin/sleep 0.05
                attempts=$((attempts + 1))
            done
            printf '%s\\n' '\(secret)' 'KEEPY_DIAG service_protocol_io \(secret)' 'KEEPY_DIAG service_protocol_io 32' >&2
            printf '%s\\n' 'KEEPY_DIAG service_transport_broker_write 32' 'KEEPY_DIAG service_transport_broker_read' 'KEEPY_DIAG service_transport_client_read \(secret)' >&2
            printf '%s\\n' '{"id":1,"error":"\(secret)","error_code":"validation_failed","service_event":"service_startup_config","os_code":99}'
            IFS= read -r request
            printf '%s\\n' '{"id":2,"error":"\(secret)","error_code":"service_unavailable","service_event":"service_startup_config","os_code":13}'
            exit 7
            """.write(to: fakeCore, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fakeCore.path)
        let core = CoreClient(executable: fakeCore, journal: journal, requestWatchThreshold: .milliseconds(100))
        let request = Task { try await core.request("bootstrap", ["synthetic_request": secret]) }
        for _ in 0..<40 {
            await journal.flush()
            let text = try String(contentsOf: journal.currentFile, encoding: .utf8)
            if text.contains("request_stalled") { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        let stalled = try String(contentsOf: journal.currentFile, encoding: .utf8)
        try Data().write(to: fakeCore.appendingPathExtension("release"))
        precondition(stalled.contains("request_stalled") && !stalled.contains("request_resumed"),
                     "A blocked request must be recorded before the service replies")
        do {
            _ = try await request.value
            preconditionFailure("The synthetic core must reject the request")
        } catch {
            precondition(error.localizedDescription == secret, "UI errors retain their existing message")
        }
        do {
            _ = try await core.request("bootstrap")
            preconditionFailure("The synthetic broker must report unavailable service")
        } catch let error as CoreError {
            precondition(error.serviceUnavailable && error.code == .serviceUnavailable)
        }
        journal.record(.app, .operationFailed, operation: secret)
        var rows: [[String: Any]] = []
        for _ in 0..<40 {
            await journal.flush()
            let text = try String(contentsOf: journal.currentFile, encoding: .utf8)
            precondition(!text.contains(secret), "Diagnostic output must exclude request data, UI error text and free-form stderr")
            rows = try text.split(separator: "\n").map { line in
                let row = try JSONSerialization.jsonObject(with: Data(line.utf8))
                return row as! [String: Any]
            }
            if rows.contains(where: { $0["event"] as? String == "service_transport_broker_read" }) &&
                rows.contains(where: { $0["event"] as? String == "core_exited" }) { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let events = rows.compactMap { $0["event"] as? String }
        precondition(events.filter { $0 == "request_stalled" }.count == 1 && events.contains("request_resumed"))
        precondition(events.filter { $0 == "main_run_loop_stalled" }.count == 1 && events.contains("main_run_loop_resumed"))
        precondition(rows.contains { $0["event"] as? String == "request_rejected" && $0["code"] as? String == "validation_failed" })
        precondition(rows.contains { $0["event"] as? String == "core_exited" && $0["number"] as? Int == 7 })
        precondition(rows.filter { $0["event"] as? String == "service_protocol_io" }.count == 1)
        precondition(rows.contains { $0["event"] as? String == "service_transport_broker_write" && $0["number"] as? Int == 32 })
        precondition(rows.contains { $0["event"] as? String == "service_transport_broker_read" && $0["number"] == nil })
        precondition(!events.contains("service_transport_client_read"))
        let brokerEvents = rows.filter { $0["event"] as? String == "service_startup_config" }
        precondition(brokerEvents.count == 1 && brokerEvents.first?["number"] as? Int == 13,
                     "A broker startup event must accompany an unavailable-service response")

        let rotating = AppDiagnostics(directory: root.appendingPathComponent("rotation"), maxBytes: 512)
        for number in 0..<40 { rotating.record(.app, .operationFailed, number: number) }
        await rotating.flush()
        let files = try FileManager.default.contentsOfDirectory(at: rotating.directory, includingPropertiesForKeys: nil)
        let logs = files.filter { $0.pathExtension == "jsonl" }
        precondition(logs.count == 2, "Rotation must retain one previous journal")
        for file in logs {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            precondition(((attributes[.size] as? NSNumber)?.intValue ?? 513) <= 512)
            precondition((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        }
        print("Native diagnostics passed: fallible requests, exit status, redaction, stalls, recovery, permissions, and bounded rotation.")
    }

    private static func blockMainRunLoop() { Thread.sleep(forTimeInterval: 0.4) }
}
