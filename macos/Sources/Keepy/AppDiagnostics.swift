import AppKit
import CoreFoundation
import Darwin
import Foundation
import OSLog

// Journal fields carry event identifiers and numbers. UI error strings and request data stay out of this type.
final class AppDiagnostics: @unchecked Sendable {
    enum Component: String, Encodable { case app, core, updater, touchID = "touch_id", tray }
    enum Level: String, Encodable { case error, warning, info }
    enum Event: String, Encodable {
        case operationFailed = "operation_failed"
        case coreLaunchFailed = "core_launch_failed"
        case coreExited = "core_exited"
        case coreSignaled = "core_signaled"
        case coreShutdownStalled = "core_shutdown_stalled"
        case requestFailed = "request_failed"
        case requestRejected = "request_rejected"
        case requestStalled = "request_stalled"
        case requestResumed = "request_resumed"
        case mainRunLoopStalled = "main_run_loop_stalled"
        case mainRunLoopResumed = "main_run_loop_resumed"
        case restartFailed = "restart_failed"
        case updateFailed = "update_failed"
        case shortcutFailed = "shortcut_failed"
        case serviceStartupStorage = "service_startup_storage"
        case serviceStartupLock = "service_startup_lock"
        case serviceStartupConfig = "service_startup_config"
        case serviceStartupConnect = "service_startup_connect"
        case serviceProtocolIO = "service_protocol_io"
        case serviceTransportClientRead = "service_transport_client_read"
        case serviceTransportClientWrite = "service_transport_client_write"
        case serviceTransportBrokerRead = "service_transport_broker_read"
        case serviceTransportBrokerWrite = "service_transport_broker_write"
        case serviceBrokerClientSetup = "service_broker_client_setup"
        case serviceBrokerAccept = "service_broker_accept"
        case servicePanic = "service_panic"

        var level: Level {
            switch self {
            case .coreShutdownStalled, .requestStalled, .mainRunLoopStalled: .warning
            case .requestResumed, .mainRunLoopResumed: .info
            default: .error
            }
        }
    }
    enum Code: String, Encodable {
        case unexpected, unavailable, disconnected, invalidResponse = "invalid_response"
        case responseTooLarge = "response_too_large", encodingFailed = "encoding_failed"
        case decodingFailed = "decoding_failed", keychainFailed = "keychain_failed"
        case serviceUnavailable = "service_unavailable", invalidRequest = "invalid_request"
        case responseEncodingFailed = "response_encoding_failed", stateUnavailable = "state_unavailable"
        case vaultLocked = "vault_locked", vaultNotFound = "vault_not_found"
        case duplicateVaultName = "duplicate_vault_name", invalidVaultInput = "invalid_vault_input"
        case vaultMetadataMismatch = "vault_metadata_mismatch", biometricRequestInvalid = "biometric_request_invalid"
        case biometricCredentialInvalid = "biometric_credential_invalid", storageError = "storage_error"
        case storageBusy = "storage_busy", storageInvalidSettings = "storage_invalid_settings"
        case storageInvalidConfig = "storage_invalid_config", authenticationFailed = "authentication_failed"
        case vaultCryptoError = "vault_crypto_error", validationFailed = "validation_failed"
        case sshKeyInUse = "ssh_key_in_use", importFailed = "import_failed", invalidURL = "invalid_url"
        case sshFieldInvalid = "ssh_field_invalid", sshPassphraseRequired = "ssh_passphrase_required"
        case sshPassphraseInvalid = "ssh_passphrase_invalid", sshSessionActive = "ssh_session_active"
        case sshSessionFailed = "ssh_session_failed"
        case vaultChanged = "vault_changed", accessDenied = "access_denied"
    }
    private struct Entry: Encodable, Sendable {
        let timestamp: Date
        let version: String
        let component: Component
        let event: Event
        let level: Level
        let code: Code?
        let operation: String?
        let number: Int?
        let durationMs: UInt64?
    }

    static let shared = AppDiagnostics()
    private static let operations: Set<String> = [
        "access_decide", "access_revoke", "access_ui_poll", "add_entry", "add_group", "add_ssh_key", "begin_biometric_unlock", "biometric_binding",
        "bootstrap", "change_master_password", "connect_ssh", "copy_field", "create_vault",
        "delete_node", "delete_ssh_key", "disconnect_ssh", "enroll_biometric", "import_yaml_file",
        "lock_vault", "move_field", "move_node", "open_url", "rename_node", "rename_ssh_key",
        "rename_vault", "reorder_field", "reveal_field", "revoke_biometric", "set_field_tags",
        "set_node_tags", "set_tag_names", "set_tray_tags", "touch", "unlock_biometric", "unlock_vault",
        "update_entry", "update_settings", "update_ssh_key",
    ]
    private let queue = DispatchQueue(label: "dev.keepy.diagnostics", qos: .utility)
    private let fallback = Logger(subsystem: "dev.keepy.desktop", category: "Diagnostics")
    private let encoder = JSONEncoder()
    let directory: URL
    private let maxBytes: Int
    private let version: String
    private var writeFailed = false
    var currentFile: URL { directory.appendingPathComponent("execution.jsonl") }
    private var previousFile: URL { directory.appendingPathComponent("execution.previous.jsonl") }

    init(directory: URL? = nil, maxBytes: Int = 1024 * 1024) {
        let environment = ProcessInfo.processInfo.environment
        if let directory {
            self.directory = directory
        } else if let root = environment["KEEPY_DATA_DIR"], !root.isEmpty {
            self.directory = URL(fileURLWithPath: root, isDirectory: true).appendingPathComponent("Logs", isDirectory: true)
        } else {
            self.directory = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Logs/Keepy", isDirectory: true)
        }
        self.maxBytes = maxBytes
        version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development"
        encoder.dateEncodingStrategy = .iso8601
        encoder.keyEncodingStrategy = .convertToSnakeCase
    }

    func record(_ component: Component, _ event: Event, code: Code? = nil, operation: String? = nil,
                number: Int? = nil, durationMs: UInt64? = nil) {
        let entry = Entry(timestamp: Date(), version: version, component: component, event: event, level: event.level, code: code,
                          operation: operation.flatMap { Self.operations.contains($0) ? $0 : nil },
                          number: number, durationMs: durationMs)
        queue.async { [self] in
            do {
                var bytes = try encoder.encode(entry)
                bytes.append(10)
                try append(bytes)
                writeFailed = false
            } catch {
                // Preserve safe diagnostics in the system log if writing the journal is impossible.
                if !writeFailed {
                    fallback.error("journal_write_failed \((error as NSError).code, privacy: .public)")
                    writeFailed = true
                }
                let status = number.map(String.init) ?? "-"
                let duration = durationMs.map(String.init) ?? "-"
                fallback.log(level: event.level == .error ? .error : .default,
                             "\(component.rawValue, privacy: .public) \(event.rawValue, privacy: .public) \(code?.rawValue ?? "-", privacy: .public) operation=\(entry.operation ?? "-", privacy: .public) number=\(status, privacy: .public) duration_ms=\(duration, privacy: .public)")
            }
        }
    }

    func recordFailure(_ failure: Error, component: Component = .app) {
        if failure is CancellationError || (failure as? CoreError)?.diagnosticRecorded == true { return }
        if case TouchIDError.cancelled = failure { return }
        if case TouchIDError.keychain(let status) = failure {
            record(component, .operationFailed, code: .keychainFailed, number: Int(status))
            return
        }
        let code: Code = failure is DecodingError ? .decodingFailed : .unexpected
        record(component, .operationFailed, code: code, number: (failure as NSError).code)
    }

    @MainActor func show() async {
        let file = await withCheckedContinuation { (continuation: CheckedContinuation<URL?, Never>) in
            queue.async { [self] in
                do {
                    try prepareDirectory()
                    continuation.resume(returning: FileManager.default.fileExists(atPath: currentFile.path) ? currentFile : directory)
                } catch {
                    record(.app, .operationFailed, number: (error as NSError).code)
                    continuation.resume(returning: nil)
                }
            }
        }
        if let file {
            if file == directory { NSWorkspace.shared.open(file) }
            else { NSWorkspace.shared.activateFileViewerSelecting([file]) }
        }
    }

    func flush(waitUpTo timeout: DispatchTimeInterval? = nil) async {
        let signal = AsyncStream<Void> { continuation in
            queue.async { continuation.finish() }
            if let timeout {
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { continuation.finish() }
            }
        }
        for await _ in signal {}
    }

    private func prepareDirectory() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw fileError() }
        defer { close(fd) }
        guard fchmod(fd, 0o700) == 0 else { throw fileError() }
    }

    private func openFile(_ file: URL) throws -> FileHandle {
        let fd = open(file.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw fileError() }
        var attributes = stat()
        guard fstat(fd, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
              attributes.st_uid == geteuid(), attributes.st_nlink == 1, fchmod(fd, 0o600) == 0 else {
            close(fd)
            throw CocoaError(.fileWriteNoPermission)
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    private func append(_ bytes: Data) throws {
        try prepareDirectory()
        let lock = try openFile(directory.appendingPathComponent(".execution.lock"))
        guard flock(lock.fileDescriptor, LOCK_EX | LOCK_NB) == 0 else { throw fileError() }
        defer { flock(lock.fileDescriptor, LOCK_UN) }
        var current = try openFile(currentFile)
        var size = try current.seekToEnd()
        if size > 0 && size + UInt64(bytes.count) > UInt64(maxBytes) {
            try current.close()
            guard rename(currentFile.path, previousFile.path) == 0 else { throw fileError() }
            current = try openFile(currentFile)
            size = 0
        }
        do { try current.write(contentsOf: bytes) }
        catch {
            // An out-of-space write can leave a partial record. Keep the last complete line readable.
            try? current.truncate(atOffset: size)
            throw error
        }
    }

    private func fileError() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

// Native panels and menu tracking can run nested main run loops. Probe their common modes as well.
final class MainRunLoopWatchdog: @unchecked Sendable {
    private let journal: AppDiagnostics
    private let queue = DispatchQueue(label: "dev.keepy.watchdog", qos: .utility)
    private let timer: DispatchSourceTimer
    private let threshold: UInt64
    private var outstanding: UInt64?
    private var reported = false

    init(journal: AppDiagnostics = .shared, interval: DispatchTimeInterval = .seconds(2), thresholdMs: UInt64 = 10_000) {
        self.journal = journal
        self.threshold = thresholdMs
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler { [weak self] in self?.probe() }
        timer.schedule(deadline: .now(), repeating: interval, leeway: .milliseconds(50))
        timer.activate()
    }

    deinit { timer.cancel() }

    private func probe() {
        let now = DispatchTime.now().uptimeNanoseconds
        if let outstanding {
            let elapsed = (now - outstanding) / 1_000_000
            if !reported && elapsed >= threshold {
                reported = true
                journal.record(.app, .mainRunLoopStalled, durationMs: elapsed)
            }
            return
        }
        guard let mode = CFRunLoopMode.commonModes, let runLoop = CFRunLoopGetMain() else { return }
        outstanding = now
        CFRunLoopPerformBlock(runLoop, mode.rawValue) { [weak self] in
            self?.queue.async { [weak self] in self?.receivedProbe() }
        }
        CFRunLoopWakeUp(runLoop)
    }

    private func receivedProbe() {
        if reported, let outstanding {
            journal.record(.app, .mainRunLoopResumed, durationMs: (DispatchTime.now().uptimeNanoseconds - outstanding) / 1_000_000)
        }
        reported = false
        outstanding = nil
    }
}

// Each serial core client has at most one watched request, even if callers queue more work during a stall.
final class CoreRequestWatch: @unchecked Sendable {
    private static let queue = DispatchQueue(label: "dev.keepy.core-watchdog", qos: .utility)
    private let lock = NSLock()
    private let started = DispatchTime.now()
    private let journal: AppDiagnostics
    private let operation: String
    private var finished = false
    private var reported = false

    init(journal: AppDiagnostics, operation: String, threshold: DispatchTimeInterval) {
        self.journal = journal
        self.operation = operation
        Self.queue.asyncAfter(deadline: started + threshold) { [weak self] in self?.reportStall() }
    }

    private var durationMs: UInt64 { (DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000 }

    private func reportStall() {
        lock.withLock {
            guard !finished else { return }
            reported = true
            journal.record(.core, .requestStalled, operation: operation, durationMs: durationMs)
        }
    }

    func finish() {
        lock.withLock {
            guard !finished else { return }
            finished = true
            if reported { journal.record(.core, .requestResumed, operation: operation, durationMs: durationMs) }
        }
    }
}

final class CoreDiagnosticInput: @unchecked Sendable {
    private let journal: AppDiagnostics
    private let lock = NSLock()
    private var line = Data()
    private var oversized = false

    init(journal: AppDiagnostics) { self.journal = journal }

    func consume(_ data: Data) {
        lock.withLock {
            for byte in data {
                if byte == 10 {
                    if !oversized { recordLine() }
                    line.removeAll(keepingCapacity: true)
                    oversized = false
                } else if !oversized {
                    if line.count < 128 { line.append(byte) }
                    else { oversized = true }
                }
            }
        }
    }

    private func recordLine() {
        guard let message = String(data: line, encoding: .ascii) else { return }
        let fields = message.split(separator: " ")
        guard (2...3).contains(fields.count), fields[0] == "KEEPY_DIAG",
              let event = AppDiagnostics.Event(rawValue: String(fields[1])) else { return }
        switch event {
        case .serviceStartupStorage, .serviceStartupLock, .serviceStartupConfig, .serviceStartupConnect,
             .serviceProtocolIO, .serviceTransportClientRead, .serviceTransportClientWrite, .serviceTransportBrokerRead,
             .serviceTransportBrokerWrite, .serviceBrokerClientSetup, .serviceBrokerAccept, .servicePanic:
            let number = fields.count == 3 ? Int32(fields[2]) : nil
            guard fields.count == 2 || number != nil else { return }
            journal.record(.core, event, number: number.map(Int.init))
        default: break
        }
    }
}
