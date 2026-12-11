import Foundation

struct CoreError: LocalizedError {
    var message: String
    var serviceUnavailable = false
    var code: AppDiagnostics.Code = .unexpected
    var rejected = false
    var diagnosticRecorded = false
    var errorDescription: String? { message }
}

// A serial pipe keeps secret arguments out of argv, files, sockets and logs.
final class CoreClient: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.keepy.core")
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let stderr = Pipe()
    private let journal: AppDiagnostics
    private let requestWatchThreshold: DispatchTimeInterval
    private let lifecycle = CoreLifecycle()
    private var buffer = Data()
    private var sequence = 0
    private var startupError: Error?
    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder(); decoder.keyDecodingStrategy = .convertFromSnakeCase; return decoder
    }()
    init(executable: URL? = nil, journal: AppDiagnostics = .shared, requestWatchThreshold: DispatchTimeInterval = .seconds(10)) {
        self.journal = journal
        self.requestWatchThreshold = requestWatchThreshold
        process.executableURL = executable ?? Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("keepy-core")
        process.standardInput = input; process.standardOutput = output
        process.standardError = stderr
        let diagnostics = CoreDiagnosticInput(journal: journal)
        stderr.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            else { diagnostics.consume(data) }
        }
        process.terminationHandler = { [journal, lifecycle] process in
            if !lifecycle.isStopping || process.terminationStatus != 0 {
                journal.record(.core, process.terminationReason == .uncaughtSignal ? .coreSignaled : .coreExited,
                               number: Int(process.terminationStatus))
            }
            DispatchQueue.main.async { NotificationCenter.default.post(name: .coreStopped, object: nil) }
        }
        do { try process.run() }
        catch {
            stderr.fileHandleForReading.readabilityHandler = nil
            journal.record(.core, .coreLaunchFailed, number: (error as NSError).code)
            startupError = CoreError(message: "The vault service could not start.", serviceUnavailable: true,
                                     diagnosticRecorded: true)
        }
    }
    func request(_ command: String, _ arguments: [String: Any] = [:]) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                let watch = CoreRequestWatch(journal: journal, operation: command, threshold: requestWatchThreshold)
                defer { watch.finish() }
                do {
                    if let startupError { throw startupError }
                    guard process.isRunning else {
                        throw CoreError(message: "The vault service stopped.", serviceUnavailable: true, code: .unavailable)
                    }
                    sequence += 1
                    var request = arguments; request["id"] = sequence; request["command"] = command
                    if command == "bootstrap" { request["desktop"] = true }
                    var encoded = try JSONSerialization.data(withJSONObject: request)
                    encoded.append(10)
                    defer { encoded.resetBytes(in: 0..<encoded.count) }
                    do { try input.fileHandleForWriting.write(contentsOf: encoded) }
                    catch { throw CoreError(message: "The vault service disconnected.", serviceUnavailable: true, code: .disconnected) }
                    while !buffer.contains(10) {
                        let data = output.fileHandleForReading.availableData
                        guard !data.isEmpty else {
                            throw CoreError(message: "The vault service disconnected.", serviceUnavailable: true, code: .disconnected)
                        }
                        buffer.append(data)
                        guard buffer.count <= 72 * 1024 * 1024 else {
                            throw CoreError(message: "Vault response is too large.", serviceUnavailable: true, code: .responseTooLarge)
                        }
                    }
                    let end = buffer.firstIndex(of: 10)!
                    var line = Data(buffer[..<end]); buffer.removeSubrange(...end)
                    defer { line.resetBytes(in: 0..<line.count) }
                    guard let response = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any], response["id"] as? Int == sequence else {
                        throw CoreError(message: "Invalid vault service response.", serviceUnavailable: true, code: .invalidResponse)
                    }
                    if let error = response["error"] as? String {
                        let code = (response["error_code"] as? String).flatMap(AppDiagnostics.Code.init(rawValue:)) ?? .unexpected
                        // The detached broker reports only this fixed startup event over the GUI pipe.
                        if code == .serviceUnavailable, response["service_event"] as? String == AppDiagnostics.Event.serviceStartupConfig.rawValue {
                            journal.record(.core, .serviceStartupConfig, number: (response["os_code"] as? Int32).map(Int.init))
                        }
                        throw CoreError(message: error, serviceUnavailable: code == .serviceUnavailable, code: code, rejected: true)
                    }
                    let result = response["result"] ?? NSNull()
                    continuation.resume(returning: try JSONSerialization.data(withJSONObject: result, options: [.fragmentsAllowed]))
                } catch var failure as CoreError {
                    if !failure.diagnosticRecorded && failure.code != .sshPassphraseRequired {
                        journal.record(.core, failure.rejected ? .requestRejected : .requestFailed, code: failure.code, operation: command)
                    }
                    failure.diagnosticRecorded = true
                    continuation.resume(throwing: failure)
                } catch {
                    journal.record(.core, .requestFailed, code: .encodingFailed, operation: command, number: (error as NSError).code)
                    continuation.resume(throwing: CoreError(message: "Could not encode the vault request or response.",
                                                            diagnosticRecorded: true))
                }
            }
        }
    }
    func stop() async {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                lifecycle.beginStopping()
                try? input.fileHandleForWriting.close()
                let deadline = Date().addingTimeInterval(3)
                while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
                if process.isRunning {
                    journal.record(.core, .coreShutdownStalled, durationMs: 3_000)
                    process.terminate()
                }
                buffer.resetBytes(in: 0..<buffer.count); buffer.removeAll()
                continuation.resume()
            }
        }
    }

    // Keep dedicated Keychain material out of view models and published state.
    func unlockBiometric(vaultID: String, ticket: String, credential: Data) async throws -> Data {
        guard credential.count <= 4096,
              let value = try JSONSerialization.jsonObject(with: credential) as? [String: Any] else {
            throw TouchIDError.missing
        }
        return try await request("unlock_biometric", ["vault_id": vaultID, "ticket": ticket, "credential": value])
    }

}

private final class CoreLifecycle: @unchecked Sendable {
    private let lock = NSLock()
    private var stopping = false
    var isStopping: Bool { lock.withLock { stopping } }
    func beginStopping() { lock.withLock { stopping = true } }
}

extension Notification.Name { static let coreStopped = Notification.Name("KeepyCoreStopped") }
