//
//  USBDebugServer.swift
//  lara-f2
//
//  Authenticated localhost HTTP debug bridge.
//  Reach it over USB with `iproxy 4712 4712` (usbmuxd forwards to 127.0.0.1:4712
//  on the device). Off by default; LAN binding is opt-in. All filesystem access
//  goes through lara's SBX/VFS primitives, so Initialize System must be run first.
//

import Foundation
import Network
import Combine
import Security
import CryptoKit
import UIKit
import JavaScriptCore
import CoreFoundation
import Darwin

final class USBDebugServer: ObservableObject {
    static let shared = USBDebugServer()

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.roooot.lara.usbdebug", qos: .userInitiated)
    private var activeConnections: [ObjectIdentifier: ConnectionState] = [:]
    private let confirmLock = NSLock()
    private var pendingConfirms: [String: PendingConfirm] = [:]
    // vnodebychdir() calls chdir() (process-global); serialize kernel stat lookups.
    private let kernelStatLock = NSLock()
    // RemoteCall daemon session (SpringBoard session lives in laramgr.sbProc).
    private let rcSessionLock = NSLock()
    private let rcOpLock = NSLock()
    private var rcDaemonProc: RemoteCall?
    private var rcExtraSessions: [String: RemoteCall] = [:]
    private let scriptLock = NSLock()
    private let stateLock = NSLock()
    private var runningSnap = false
    private var lastErrorSnap: String?
    private var daemonOwnedSnap = false
    // Listener ownership: the UI/debug-server setting owns "user"; daemon mode
    // owns "daemon". The listener stays up while any owner is present.
    private var activeOwners: Set<String> = []

    struct PendingConfirm {
        let token: String
        let digest: String
        let danger: String
        let warning: String
        let expires: Date
    }

    static func mutationsAllowed() -> Bool {
        UserDefaults.standard.bool(forKey: USBDebugDefaults.mutateKey)
    }

    @Published private(set) var isRunning = false
    @Published private(set) var lastError: String?
    @Published private(set) var isDaemonOwned = false

    private final class ConnectionState {
        var buffer = Data()
    }

    private init() {
        // Tear down the RemoteCall daemon session when the app leaves the foreground,
        // so a synthetic thread is not left parked in remotemanagementd. Only keep it
        // when daemon mode is genuinely keeping the process alive (audio healthy).
        NotificationCenter.default.addObserver(forName: UIApplication.didEnterBackgroundNotification,
                                               object: nil, queue: nil) { [weak self] _ in
            if LaraDaemon.shared.isKeepingProcessAlive { return }
            self?.destroyDaemonSession()
        }
        NotificationCenter.default.addObserver(forName: UIApplication.willTerminateNotification,
                                               object: nil, queue: nil) { [weak self] _ in
            self?.destroyDaemonSessionsSerialized()
        }
    }

    func stateSnapshot() -> (running: Bool, lastError: String?, daemonOwned: Bool) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (runningSnap, lastErrorSnap, daemonOwnedSnap)
    }

    private func setRunningState(_ value: Bool) {
        stateLock.lock()
        runningSnap = value
        stateLock.unlock()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isRunning != value else { return }
            self.isRunning = value
        }
    }

    private func setLastError(_ value: String?) {
        stateLock.lock()
        lastErrorSnap = value
        stateLock.unlock()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.lastError != value else { return }
            self.lastError = value
        }
    }

    private func setDaemonOwned(_ value: Bool) {
        stateLock.lock()
        daemonOwnedSnap = value
        stateLock.unlock()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isDaemonOwned != value else { return }
            self.isDaemonOwned = value
        }
    }

    private func takeDaemonSessions() -> [RemoteCall] {
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        var all: [RemoteCall] = []
        if let proc = rcDaemonProc { all.append(proc) }
        all.append(contentsOf: rcExtraSessions.values)
        rcDaemonProc = nil
        rcExtraSessions.removeAll()
        return all
    }

    private func destroyDaemonSession() {
        let all = takeDaemonSessions()
        guard !all.isEmpty else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else {
                for p in all { p.destroy() }
                return
            }
            self.withRCOp {
                for p in all { p.destroy() }
            }
            print("[usbdebug] destroyed \(all.count) daemon RC session(s) on background/stop")
        }
    }

    static func randomHex(_ byteCount: Int) -> String? {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func currentToken() -> String {
        let defaults = UserDefaults.standard
        if let existing = defaults.string(forKey: USBDebugDefaults.tokenKey), !existing.isEmpty {
            return existing
        }
        guard let token = randomHex(USBDebugDefaults.authTokenBytes) else {
            print("[usbdebug] SecRandomCopyBytes failed; refusing to generate an auth token")
            return ""
        }
        defaults.set(token, forKey: USBDebugDefaults.tokenKey)
        return token
    }

    static func regenerateToken() -> String {
        guard let token = randomHex(USBDebugDefaults.authTokenBytes) else {
            print("[usbdebug] SecRandomCopyBytes failed; keeping existing auth token")
            return UserDefaults.standard.string(forKey: USBDebugDefaults.tokenKey) ?? ""
        }
        UserDefaults.standard.set(token, forKey: USBDebugDefaults.tokenKey)
        return token
    }

    static func configuredPort() -> UInt16 {
        let raw = UserDefaults.standard.integer(forKey: USBDebugDefaults.portKey)
        return raw > 0 && raw <= 65535 ? UInt16(raw) : USBDebugDefaults.port
    }

    static func allowLAN() -> Bool {
        UserDefaults.standard.bool(forKey: USBDebugDefaults.lanKey)
    }

    func start(owner: String = USBDebugDefaults.userOwner) {
        queue.async { self.startLocked(owner: owner) }
    }

    func stop(owner: String = USBDebugDefaults.userOwner) {
        queue.async { self.stopLocked(owner: owner) }
    }

    func destroyDaemonSessionsNow() {
        queue.async { self.destroyDaemonSession() }
    }

    private func startLocked(owner: String) {
        activeOwners.insert(owner)
        setDaemonOwned(activeOwners.contains(USBDebugDefaults.daemonOwner))
        if listener != nil { return }
        let port = NWEndpoint.Port(rawValue: USBDebugServer.configuredPort())
            ?? NWEndpoint.Port(rawValue: USBDebugDefaults.port)!
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let allowLAN = USBDebugServer.allowLAN()
        if !allowLAN {
            params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: port)
        }
        do {
            let listener: NWListener
            if allowLAN {
                listener = try NWListener(using: params, on: port)
            } else {
                listener = try NWListener(using: params)
            }
            self.listener = listener
            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.setRunningState(true)
                    self.setLastError(nil)
                    print("[usbdebug] listening on \(USBDebugServer.allowLAN() ? "0.0.0.0" : "127.0.0.1"):\(port.rawValue)")
                case .failed(let err):
                    self.listener?.cancel()
                    self.listener = nil
                    self.activeOwners.removeAll()
                    self.setDaemonOwned(false)
                    self.setRunningState(false)
                    self.setLastError(err.localizedDescription)
                    print("[usbdebug] listener failed: \(err)")
                default:
                    break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                self?.handle(connection)
            }
            listener.start(queue: queue)
        } catch {
            activeOwners.removeAll()
            setDaemonOwned(false)
            setRunningState(false)
            setLastError(error.localizedDescription)
            print("[usbdebug] could not create listener: \(error)")
        }
    }

    private func stopLocked(owner: String) {
        activeOwners.remove(owner)
        setDaemonOwned(activeOwners.contains(USBDebugDefaults.daemonOwner))
        guard activeOwners.isEmpty else { return }
        listener?.cancel()
        listener = nil
        setRunningState(false)
        setLastError(nil)
        destroyDaemonSession()
    }

    private func handle(_ connection: NWConnection) {
        if activeConnections.count >= USBDebugLimits.maxConnections {
            connection.start(queue: queue)
            sendAndClose(connection, status: "503 Service Unavailable")
            return
        }
        let id = ObjectIdentifier(connection)
        let state = ConnectionState()
        activeConnections[id] = state
        connection.stateUpdateHandler = { [weak self] newState in
            switch newState {
            case .cancelled, .failed(_):
                self?.activeConnections.removeValue(forKey: id)
            default:
                break
            }
        }
        connection.start(queue: queue)
        receive(on: connection, state: state)
    }

    private enum ParseResult {
        case incomplete
        case request(Request)
        case error(Int, String, String)
    }

    private static let headerTerminator = Data("\r\n\r\n".utf8)

    private func receive(on connection: NWConnection, state: ConnectionState) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: USBDebugLimits.receiveChunkBytes) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if let data = data, !data.isEmpty {
                state.buffer.append(data)
                if let headerEnd = state.buffer.range(of: USBDebugServer.headerTerminator) {
                    if headerEnd.lowerBound > USBDebugLimits.maxHeaderBytes {
                        self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                        return
                    }
                } else if state.buffer.count > USBDebugLimits.maxHeaderBytes {
                    self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                    return
                }
                if state.buffer.count > USBDebugLimits.maxHeaderBytes + USBDebugLimits.maxBodyBytes + 4 {
                    self.sendAndClose(connection, status: "413 Payload Too Large")
                    return
                }
                switch self.parseRequest(state.buffer) {
                case .request(let request):
                    state.buffer.removeAll(keepingCapacity: true)
                    self.dispatch(request, on: connection)
                    return
                case .error(let status, let reason, let message):
                    state.buffer.removeAll(keepingCapacity: true)
                    self.sendResponse(.text(status, reason, message), on: connection)
                    return
                case .incomplete:
                    break
                }
            }
            if isComplete || error != nil {
                connection.cancel()
                return
            }
            self.receive(on: connection, state: state)
        }
    }

    private func sendAndClose(_ connection: NWConnection, status: String) {
        let msg = "HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        connection.send(content: Data(msg.utf8), completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private func sendResponse(_ response: Response, on connection: NWConnection) {
        self.queue.async {
            var header = "HTTP/1.1 \(response.status) \(response.reason)\r\n"
                + "Content-Type: \(response.contentType)\r\n"
                + "Content-Length: \(response.body.count)\r\n"
                + "Cache-Control: no-store\r\n"
                + "Connection: close\r\n"
            for (k, v) in response.extraHeaders {
                let safeKey = k.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
                let safe = v.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ")
                header += "\(safeKey): \(safe)\r\n"
            }
            header += "\r\n"
            var out = Data(header.utf8)
            out.append(response.body)
            connection.send(content: out, completion: .contentProcessed { _ in
                connection.cancel()
            })
        }
    }

    private struct Request {
        let method: String
        let target: String
        let headers: [String: String]
        let body: Data

        func header(_ name: String) -> String? {
            headers[name.lowercased()]
        }
    }

    private func parseRequest(_ buffer: Data) -> ParseResult {
        guard let headerEnd = buffer.range(of: USBDebugServer.headerTerminator) else { return .incomplete }
        if headerEnd.lowerBound > USBDebugLimits.maxHeaderBytes {
            return .error(431, "Request Header Fields Too Large", "Headers exceed 64 KiB")
        }
        let headerData = buffer.subdata(in: 0..<headerEnd.lowerBound)
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            return .error(400, "Bad Request", "Headers are not valid UTF-8")
        }
        var lines = headerText.components(separatedBy: "\r\n")
        guard let first = lines.first, !first.isEmpty else {
            return .error(400, "Bad Request", "Missing request line")
        }
        lines.removeFirst()
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else {
            return .error(400, "Bad Request", "Malformed request line")
        }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])
        guard !target.isEmpty else {
            return .error(400, "Bad Request", "Missing request target")
        }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else {
                return .error(400, "Bad Request", "Malformed header line")
            }
            let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces).lowercased()
            guard !key.isEmpty else {
                return .error(400, "Bad Request", "Empty header name")
            }
            if headers[key] != nil {
                return .error(400, "Bad Request", "Duplicate header field: \(key)")
            }
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers[key] = value
        }
        if let transferEncoding = headers["transfer-encoding"], !transferEncoding.isEmpty {
            return .error(400, "Bad Request", "Transfer-Encoding is not supported")
        }
        var contentLength = 0
        if let rawLength = headers["content-length"] {
            guard let parsedLength = Int(rawLength), parsedLength >= 0 else {
                return .error(400, "Bad Request", "Invalid Content-Length")
            }
            contentLength = parsedLength
        }
        let targetPath = target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? ""
        let bodyCap = targetPath == "/v1/rpc" ? USBDebugLimits.maxRPCBodyBytes : USBDebugLimits.maxBodyBytes
        guard contentLength <= bodyCap else {
            return .error(413, "Payload Too Large", "Body exceeds \(bodyCap) byte limit")
        }
        let bodyStart = headerEnd.upperBound
        guard bodyStart <= buffer.count else { return .incomplete }
        guard buffer.count - bodyStart >= contentLength else { return .incomplete }
        let body = buffer.subdata(in: bodyStart..<(bodyStart + contentLength))
        return .request(Request(method: method, target: target, headers: headers, body: body))
    }

    // MARK: - Routing

    private func dispatch(_ req: Request, on connection: NWConnection) {
        DispatchQueue.global(qos: .userInitiated).async {
            let response = self.route(req)
            self.sendResponse(response, on: connection)
        }
    }

    private struct Response {
        let status: Int
        let reason: String
        let contentType: String
        let body: Data
        var extraHeaders: [String: String] = [:]

        static func json(_ status: Int, _ reason: String, _ object: Any,
                         headers: [String: String] = [:]) -> Response {
            do {
                guard JSONSerialization.isValidJSONObject(object) else {
                    throw NSError(domain: "USBDebugServer", code: 1,
                                  userInfo: [NSLocalizedDescriptionKey: "response is not valid JSON"])
                }
                let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
                return Response(status: status, reason: reason, contentType: USBDebugDefaults.contentTypeJSON,
                                body: data, extraHeaders: headers)
            } catch {
                print("[usbdebug] response JSON serialization failed: \(error)")
                let fallback = Data("{\"error\":\"response serialization failed\"}".utf8)
                return Response(status: 500, reason: "Internal Server Error",
                                contentType: USBDebugDefaults.contentTypeJSON, body: fallback, extraHeaders: headers)
            }
        }

        static func text(_ status: Int, _ reason: String, _ message: String,
                         headers: [String: String] = [:]) -> Response {
            Response(status: status, reason: reason, contentType: USBDebugDefaults.contentTypeText,
                     body: Data(message.utf8), extraHeaders: headers)
        }

        static func bytes(_ data: Data, headers: [String: String] = [:]) -> Response {
            Response(status: 200, reason: "OK", contentType: USBDebugDefaults.contentTypeBinary,
                     body: data, extraHeaders: headers)
        }

        static func ok(_ object: Any, headers: [String: String] = [:]) -> Response {
            .json(200, "OK", object, headers: headers)
        }

        static func okText(_ message: String, headers: [String: String] = [:]) -> Response {
            .text(200, "OK", message, headers: headers)
        }

        static func badRequest(_ message: String) -> Response {
            .text(400, "Bad Request", message)
        }

        static func forbidden(_ message: String) -> Response {
            .text(403, "Forbidden", message)
        }

        static func notFound(_ message: String) -> Response {
            .text(404, "Not Found", message)
        }

        static func conflict(_ message: String) -> Response {
            .text(409, "Conflict", message)
        }

        static func payloadTooLarge(_ message: String) -> Response {
            .text(413, "Payload Too Large", message)
        }

        static func unprocessable(_ message: String) -> Response {
            .text(422, "Unprocessable Entity", message)
        }

        static func serviceUnavailable(_ message: String) -> Response {
            .text(503, "Service Unavailable", message)
        }

        static func serverError(_ message: String) -> Response {
            .text(500, "Error", message)
        }

        static func from(_ err: FSError, headers: [String: String] = [:]) -> Response {
            .text(err.status, err.reason, err.message, headers: headers)
        }
    }

    private func authorized(_ req: Request) -> Bool {
        guard let supplied = req.header(USBDebugDefaults.tokenHeader), !supplied.isEmpty else { return false }
        let expected = USBDebugServer.currentToken()
        let a = Array(supplied.utf8)
        let b = Array(expected.utf8)
        guard a.count == b.count, !a.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    private struct MgrSnapshot {
        let dsready: Bool
        let vfsready: Bool
        let sbxready: Bool
        let rcready: Bool
        let hasOffsets: Bool
        let sbProc: RemoteCall?
    }

    private func mgrSnapshot() -> MgrSnapshot {
        let read: () -> MgrSnapshot = {
            let mgr = laramgr.shared
            return MgrSnapshot(dsready: mgr.dsready, vfsready: mgr.vfsready,
                               sbxready: mgr.sbxready, rcready: mgr.rcready,
                               hasOffsets: mgr.hasOffsets, sbProc: mgr.sbProc)
        }
        if Thread.isMainThread { return read() }
        return DispatchQueue.main.sync(execute: read)
    }

    private func logSnapshot() -> [String] {
        if Thread.isMainThread { return globallogger.logs }
        return DispatchQueue.main.sync { globallogger.logs }
    }

    private func mainSync<T>(_ body: () -> T) -> T {
        if Thread.isMainThread { return body() }
        return DispatchQueue.main.sync(execute: body)
    }

    private func clampedInt(_ raw: String?, default defaultValue: Int, lower: Int, upper: Int) -> Int {
        min(max(Int(raw ?? "") ?? defaultValue, lower), upper)
    }

    private func withPath(_ query: [String: String], _ body: (String) -> Response) -> Response {
        guard let target = query["path"], isValidPath(target) else {
            return .badRequest("Missing or invalid ?path=")
        }
        return body(target)
    }

    private func withRCTarget(_ query: [String: String], _ body: (String, String) -> Response) -> Response {
        withPath(query) { target in
            let procName = query["process"] ?? USBDebugTarget.daemon
            guard USBDebugTarget.allowedProcesses.contains(procName) else {
                return .badRequest("process must be remotemanagementd or SpringBoard")
            }
            return body(target, procName)
        }
    }

    private func dangerManifest() -> [String: Any] {
        [
            "level": "CRITICAL",
            "banner": "DANGER: this bridge can read and overwrite system files through kernel VFS primitives. A wrong path or value can boot-loop the device or erase data. Use only on a device you own, inspect previews, and verify after every write.",
            "mutationsAllowed": USBDebugServer.mutationsAllowed(),
            "requiredFlow": [
                "1. Call any mutating endpoint WITHOUT ?confirm=1 to receive a 409 preview with danger warning, SHA-256 digest, and short-lived confirmToken.",
                "2. Re-read/diff the target and verify the warning and digest.",
                "3. Repeat the EXACT same request with ?confirm=1 and header X-Lara-Confirm-Token: <token> within \(Int(USBDebugDefaults.confirmTTL)) seconds.",
            ],
            "rpcPolicy": [
                "POST /v1/rpc is not covered by the HTTP preview-token flow.",
                "daemon.enable and daemon.disable require 'Allow Dangerous Writes'.",
                "ui.* and app.* methods require 'Allow UI Automation RPC' plus an active ui.session (ui.session.begin); each accepted call needs sessionId and refreshes the lease.",
            ],
            "endpoints": [
                ["method": "PUT", "path": "/file", "danger": "CRITICAL",
                 "warning": "In-place kernel VFS overwrite; target must already exist and new data must be <= original size. Backs up original to Documents/USBDebugBackups/."],
                ["method": "POST", "path": "/plist", "danger": "CRITICAL",
                 "warning": "Edits a plist key in place via VFS; invalid key/type can break system daemons. Read first, back up, re-read after."],
                ["method": "POST", "path": "/cmd", "danger": "CRITICAL",
                 "warning": "Allowlisted live system actions (exploit, VFS, SBX, Screen Time disable/enable, respring); may kill daemons or panic."],
                ["method": "GET", "path": "/listdir", "danger": "READ-ONLY",
                 "warning": "Kernel namecache directory listing; does not open files, so EPERM-denied entries are listed by name/type only."],
                ["method": "GET", "path": "/stat", "danger": "READ-ONLY",
                 "warning": "Stat + kernel APFS uid/gid/mode via namecache vnode; does not open the file, so EPERM-denied files can still be identified."],
                ["method": "POST", "path": "/rc/file", "danger": "CRITICAL",
                 "warning": "RemoteCall read/write executed inside the target process (remotemanagementd/SpringBoard sessions only); PUT is two-step with backup + hash verify. Reads are intrusive (synthetic thread parked in target)."],
                ["method": "POST", "path": "/rc/delete|/rc/mkdir", "danger": "CRITICAL",
                 "warning": "RemoteCall unlink/mkdir executed inside the target process; two-step."],
                ["method": "POST", "path": "/cmd rcinit_*/rcdestroy/signal_*", "danger": "CRITICAL",
                 "warning": "RemoteCall session init/teardown hijacks a target thread briefly; signal sends POSIX signal to remotemanagementd. All two-step."],
                ["method": "POST", "path": "/script", "danger": "CRITICAL",
                 "warning": "Arbitrary JavaScript execution in lara with VFS/plist/RemoteCall/kernel/native-call access. Two-step gated; script runs with full lara privileges."],
            ],
        ]
    }

    private func route(_ req: Request) -> Response {
        guard authorized(req) else {
            return .text(401, "Unauthorized", "Missing or invalid X-Lara-Token. Check Settings → USB / Remote Debug.")
        }

        let url = URL(string: req.target) ?? URL(fileURLWithPath: "/")
        let path = url.path
        let query = queryItems(url)

        // Every mutating operation is gated: (1) explicit opt-in in Settings,
        // (2) preview-only by default, (3) exact-payload confirmation token within TTL.
        if let danger = dangerInfo(req, path, query) {
            guard USBDebugServer.mutationsAllowed() else {
                return .forbidden(
                    "DANGER: dangerous writes are DISABLED. Enable 'Allow Dangerous Writes' in lara-f2 Settings → USB / Remote Debug first.\n"
                    + "No changes were made.\n\(danger.warning)\n")
            }
            if query["confirm"] != "1" {
                return prepareConfirmation(req, level: danger.level, warning: danger.warning)
            }
            let (ok, errResponse) = consumeConfirmation(
                req, confirmToken: req.header(USBDebugDefaults.confirmHeader) ?? "")
            if !ok { return errResponse! }
            print("[usbdebug] CONFIRMED \(danger.level): \(req.method) \(path)")
        }

        let sensitiveWarning = sensitiveReadWarning(query["path"])
        let readHeaders = sensitiveWarning.map { [USBDebugDefaults.dangerHeader: $0] } ?? [:]

        switch (req.method, path) {
        case ("GET", "/v1/status"):
            return .ok(v1StatusObject())

        case ("GET", "/v1/capabilities"):
            return .ok(v1CapabilitiesObject())

        case ("POST", "/v1/rpc"):
            return handleV1RPC(req)

        case ("GET", "/status"):
            let snap = mgrSnapshot()
            return .ok([
                "dsready": snap.dsready,
                "vfsready": snap.vfsready,
                "sbxready": snap.sbxready,
                "rcready": snap.rcready,
                "hasOffsets": snap.hasOffsets,
                "port": USBDebugServer.configuredPort(),
                "lan": USBDebugServer.allowLAN(),
                "vfs_isready": vfs_isready(),
                "dangerMode": true,
                "mutationsAllowed": USBDebugServer.mutationsAllowed(),
                "twoStepConfirmation": true,
                "rcDaemonAlive": rcSession(process: USBDebugTarget.daemon) != nil,
                "daemon": LaraDaemon.shared.status(),
                "uiAutomation": lara_automation_is_available(),
                "uiAutomationStatus": automationStatusObject(),
                "uiSession": UIAutomationSessionManager.shared.statusObject(),
            ])

        case ("GET", "/danger"):
            return .ok(dangerManifest())

        case ("GET", "/logs"):
            let n: Int
            if let rawLines = query["lines"] {
                guard let parsed = Int(rawLines), parsed >= 0, parsed <= USBDebugLimits.maxLogLines else {
                    return .badRequest("lines must be an integer 0...\(USBDebugLimits.maxLogLines)")
                }
                n = parsed
            } else {
                n = USBDebugLimits.defaultLogLines
            }
            let all = logSnapshot()
            let tail = Array(all.suffix(max(0, min(n, all.count))))
            return .okText(tail.joined(separator: "\n") + "\n")

        case ("GET", "/listdir"):
            return withPath(query) { target in
                let limit = clampedInt(query["limit"], default: USBDebugLimits.defaultDirectoryLimit,
                                       lower: 1, upper: USBDebugLimits.maxDirectoryLimit)
                return handleListDir(target, limit: limit, headers: readHeaders)
            }

        case ("GET", "/stat"):
            return withPath(query) { target in
                return handleStat(target, headers: readHeaders)
            }

        case ("GET", "/diag"):
            return diagResponse()

        case ("GET", "/tree"):
            return withPath(query) { target in
                let depth = clampedInt(query["depth"], default: USBDebugLimits.defaultTreeDepth,
                                       lower: 0, upper: USBDebugLimits.maxTreeDepth)
                let maxEntries = clampedInt(query["max"], default: USBDebugLimits.defaultTreeMaxEntries,
                                            lower: 1, upper: USBDebugLimits.maxTreeEntries)
                return handleTree(target, depth: depth, max: maxEntries, headers: readHeaders)
            }

        case ("GET", "/backups"):
            return backupsResponse()

        case ("GET", "/rc/file"):
            return withRCTarget(query) { target, procName in
                let maxBytes = clampedInt(query["max"], default: USBDebugLimits.defaultRCReadBytes,
                                          lower: 1, upper: USBDebugLimits.maxRCReadBytes)
                var headers = readHeaders
                headers[USBDebugDefaults.dangerHeader] = "CRITICAL: intrusive RemoteCall read executed inside \(procName); a synthetic thread is parked in the target for the session"
                return handleRCRead(procName, target, maxBytes: maxBytes, headers: headers)
            }

        case ("PUT", "/rc/file"):
            return withRCTarget(query) { target, procName in
                guard req.body.count <= USBDebugLimits.maxRCTargetBytes else {
                    return .payloadTooLarge("RC write capped at 64 MiB")
                }
                return handleRCWrite(procName, target, req.body)
            }

        case ("POST", "/rc/delete"):
            return withRCTarget(query) { target, procName in
                return handleRCFsOp(procName, target, op: "unlink")
            }

        case ("POST", "/rc/mkdir"):
            return withRCTarget(query) { target, procName in
                return handleRCFsOp(procName, target, op: "mkdir")
            }

        case ("GET", "/file"):
            return withPath(query) { target in
                if query["offset"] != nil || query["length"] != nil {
                    let off = Int64(query["offset"] ?? "0") ?? 0
                    let len = Int64(query["length"] ?? "0") ?? 0
                    guard off >= 0, len > 0, len <= Int64(USBDebugLimits.maxRCTargetBytes) else {
                        return .badRequest("Invalid offset/length (length cap 64 MiB)")
                    }
                    switch readFileRange(target, offset: off, length: len) {
                    case .success(let data): return .bytes(data, headers: readHeaders)
                    case .failure(let err): return .from(err)
                    }
                }
                switch readFile(target) {
                case .success(let data): return .bytes(data, headers: readHeaders)
                case .failure(let err): return .from(err)
                }
            }

        case ("PUT", "/file"):
            return withPath(query) { target in
                switch writeFile(target, req.body) {
                case .success: return .okText("DANGER COMPLETED: wrote \(req.body.count) bytes to \(target)\n")
                case .failure(let err): return .from(err)
                }
            }

        case ("GET", "/plist"):
            return withPath(query) { target in
                switch readPlist(target) {
                case .success(let obj):
                    if JSONSerialization.isValidJSONObject(obj) {
                        return .json(200, "OK", obj, headers: readHeaders)
                    }
                    return .okText(String(describing: obj), headers: readHeaders)
                case .failure(let err): return .from(err)
                }
            }

        case ("POST", "/plist"):
            return withPath(query) { target in
                let op = query["op"] ?? "set"
                let keyPath = query["key"] ?? ""
                guard !keyPath.isEmpty else {
                    return .badRequest("Missing ?key=")
                }
                var value: Any? = nil
                if op == "set" {
                    let type = query["type"] ?? "string"
                    let raw = query["value"] ?? ""
                    switch type {
                    case "bool": value = (raw.lowercased() == "true" || raw == "1")
                    case "int": value = Int(raw) ?? 0
                    default: value = raw
                    }
                }
                switch mutatePlist(target, keyPath: keyPath, op: op, value: value) {
                case .success: return .okText("DANGER COMPLETED: \(op) \(keyPath) in \(target)\n")
                case .failure(let err): return .from(err)
                }
            }

        case ("POST", "/script"):
            var source: String? = nil
            if let scriptPath = query["path"], !scriptPath.isEmpty {
                guard isValidPath(scriptPath) else {
                    return .badRequest("Invalid ?path=")
                }
                switch readFile(scriptPath) {
                case .success(let data):
                    source = String(data: data, encoding: .utf8)
                case .failure(let err):
                    return .from(err)
                }
            } else {
                source = String(data: req.body, encoding: .utf8)
            }
            guard let code = source, !code.isEmpty else {
                return .badRequest("Empty script (supply JS body or ?path=)")
            }
            let rawTimeout = Double(query["timeout"] ?? "") ?? USBDebugLimits.scriptDefaultTimeout
            let timeout = rawTimeout.isFinite
                ? min(max(rawTimeout, USBDebugLimits.scriptMinTimeout), USBDebugLimits.scriptMaxTimeout)
                : USBDebugLimits.scriptDefaultTimeout
            let keepRC = (query["keeprc"] == "1" || query["keeprc"] == "true")
            return runScript(code, timeout: timeout, keepRC: keepRC)

        case ("POST", "/cmd"):
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let action = obj["action"] as? String else {
                return .badRequest("Expected JSON {\"action\": \"...\"}")
            }
            return runCommand(action, obj: obj)

        default:
            return .notFound("Unknown endpoint \(req.method) \(path)\n")
        }
    }

    // MARK: - Danger / two-step confirmation

    private func dangerInfo(_ req: Request, _ path: String, _ query: [String: String]) -> (level: String, warning: String)? {
        switch (req.method, path) {
        case ("PUT", "/file"):
            let target = query["path"] ?? "(unknown)"
            return ("CRITICAL", "DANGER: in-place kernel VFS overwrite of \(target). New bytes must be <= original size; a wrong path or truncated content can corrupt system configuration or cause a boot loop. The original is backed up to Documents/USBDebugBackups/ first. Verify the target by reading it before confirming.")
        case ("POST", "/plist"):
            let target = query["path"] ?? "(unknown)"
            let key = query["key"] ?? "(unknown)"
            let op = query["op"] ?? "set"
            return ("CRITICAL", "DANGER: \(op) key '\(key)' in \(target) via VFS overwrite. A wrong key, type, or file can break Screen Time, configuration profiles, or SpringBoard. GET /plist first, verify the exact key path, and re-read after writing before rebooting.")
        case ("POST", "/cmd"):
            let action = (try? JSONSerialization.jsonObject(with: req.body) as? [String: Any])?["action"] as? String ?? "(unknown)"
            let detail: String
            switch action {
            case "screentime_disable": detail = "kills ScreenTimeAgent/UsageTrackingAgent, deletes ScreenTimeAgent prefs, and edits launchd disabled.plist (reboot required)"
            case "screentime_enable": detail = "restores ScreenTimeAgent prefs and re-enables daemons in launchd disabled.plist (reboot required)"
            case "rcinit_springboard": detail = "hijacks a SpringBoard thread to create a RemoteCall synthetic worker session (brief main-thread park; crash falls back to launchd respawn)"
            case "rcinit_remotemanagementd": detail = "hijacks a remotemanagementd thread to create a RemoteCall session in that daemon (brief park; crash falls back to launchd respawn)"
            case "rcdestroy": detail = "tears down RemoteCall sessions and restores target thread state"
            case "signal_remotemanagementd": detail = "sends a POSIX signal to remotemanagementd (STOP freezes the daemon incl. its RC synthetic thread; KILL forces launchd respawn)"
            case "respring": detail = "restarts SpringBoard; unsaved UI state is lost"
            case "run": detail = "runs the kernel exploit (can panic on unsupported builds)"
            case "vfsinit": detail = "patches kernel vm_map protections in-process"
            case "sbxescape": detail = "relinks the process sandbox extension to '/'"
            default: detail = "changes live device state"
            }
            return ("CRITICAL", "DANGER: command '\(action)' will \(detail). Only run on a device you own; check /status first.")
        case ("POST", "/script"):
            let bytes = req.body.count
            return ("CRITICAL", "DANGER: arbitrary JavaScript execution inside lara (\(bytes)-byte script). The script has full process privileges: VFS overwrites, plist mutation, RemoteCall in SpringBoard/daemons, kernel R/W, native symbol calls. It can modify system files and cause a boot loop or panic. Ensure Dangerous Writes is intentional, review the script, and keep backups.")
        case ("PUT", "/rc/file"):
            let target = query["path"] ?? "(unknown)"
            let procName = query["process"] ?? USBDebugTarget.daemon
            return ("CRITICAL", "DANGER: RemoteCall write of \(req.body.count) bytes to \(target) executed inside \(procName). The original is read back and backed up to Documents/USBDebugBackups/ first, and the result is read back and hash-verified. Writing a live SQLite/WAL database this way can corrupt it — read it via /rc/file first and prefer Settings-UI flips for configuration.")
        case ("POST", "/rc/delete"):
            let target = query["path"] ?? "(unknown)"
            let procName = query["process"] ?? USBDebugTarget.daemon
            return ("CRITICAL", "DANGER: RemoteCall unlink of \(target) executed inside \(procName). Irreversible in-place deletion in the target's context.")
        case ("POST", "/rc/mkdir"):
            let target = query["path"] ?? "(unknown)"
            let procName = query["process"] ?? USBDebugTarget.daemon
            return ("CRITICAL", "DANGER: RemoteCall mkdir of \(target) (0755) executed inside \(procName).")
        default:
            return nil
        }
    }

    private func sensitiveReadWarning(_ target: String?) -> String? {
        guard let target else { return nil }
        guard USBDebugDefaults.sensitiveReadMarkers.contains(where: { target.contains($0) }) else { return nil }
        return "DANGER: SENSITIVE READ of \(target). Contains system restrictions/configuration; do not paste into untrusted channels."
    }

    private func requestDigest(_ req: Request) -> String {
        let url = URL(string: req.target) ?? URL(fileURLWithPath: "/")
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let queryItems = comps?.queryItems ?? []
        let items = queryItems
            .filter { $0.name != "confirm" }
            .map { "\($0.name)=\($0.value ?? "")" }
            .sorted()
        var data = Data((req.method + " " + url.path + "?" + items.joined(separator: "&") + "\n").utf8)
        data.append(req.body)
        if req.method == "POST", url.path == "/script",
           let scriptPath = queryItems.first(where: { $0.name == "path" })?.value,
           !scriptPath.isEmpty, isValidPath(scriptPath) {
            if case .success(let scriptData) = readFile(scriptPath) {
                data.append(Data("\nSCRIPT_FILE\n".utf8))
                data.append(scriptData)
            }
        }
        return sha256Hex(data)
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func redactedTarget(_ target: String) -> String {
        guard let comps = URLComponents(string: target), let queryItems = comps.queryItems, !queryItems.isEmpty else {
            return target
        }
        let redacted = queryItems.map { item in
            "\(item.name)=<redacted>"
        }.joined(separator: "&")
        return (comps.path.isEmpty ? "/" : comps.path) + "?" + redacted
    }

    private func prepareConfirmation(_ req: Request, level: String, warning: String) -> Response {
        let digest = requestDigest(req)
        guard let confirmToken = USBDebugServer.randomHex(USBDebugDefaults.confirmTokenBytes) else {
            print("[usbdebug] SecRandomCopyBytes failed; refusing to create confirmation token")
            return .text(500, "Internal Server Error", "Could not generate a confirmation token; nothing was executed.")
        }
        confirmLock.lock()
        let now = Date()
        pendingConfirms = pendingConfirms.filter { $0.value.expires > now }
        pendingConfirms[confirmToken] = PendingConfirm(
            token: confirmToken, digest: digest, danger: level, warning: warning,
            expires: now.addingTimeInterval(USBDebugDefaults.confirmTTL))
        confirmLock.unlock()
        // Query values can contain plist values or sensitive paths; log only names + digest.
        print("[usbdebug] PREVIEW ONLY (\(level)) \(req.method) \(redactedTarget(req.target)) digest=\(digest)")
        return .json(409, "Confirmation Required", [
            "requiresConfirmation": true,
            "danger": level,
            "warning": warning,
            "digest": digest,
            "confirmToken": confirmToken,
            "expiresInSeconds": Int(USBDebugDefaults.confirmTTL),
            "howToConfirm": "Repeat the EXACT same request with ?confirm=1 and header X-Lara-Confirm-Token: \(confirmToken). NO CHANGES WERE MADE.",
        ], headers: [USBDebugDefaults.dangerHeader: "\(level): preview only, no changes made"])
    }

    private func consumeConfirmation(_ req: Request, confirmToken: String) -> (Bool, Response?) {
        confirmLock.lock()
        defer { confirmLock.unlock() }
        guard let pending = pendingConfirms[confirmToken] else {
            return (false, .conflict(
                "DANGER: missing or unknown confirmation token. Nothing was executed. Re-run without confirm to get a fresh preview."))
        }
        guard pending.expires > Date() else {
            pendingConfirms.removeValue(forKey: confirmToken)
            return (false, .conflict("DANGER: confirmation expired. Nothing was executed. Re-run preview."))
        }
        guard pending.digest == requestDigest(req) else {
            pendingConfirms.removeValue(forKey: confirmToken)
            return (false, .conflict(
                "DANGER: payload changed after preview (digest mismatch). Nothing was executed. Re-run preview and verify the exact command."))
        }
        pendingConfirms.removeValue(forKey: confirmToken)
        return (true, nil)
    }

    private func queryItems(_ url: URL) -> [String: String] {
        var out: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
            out[item.name] = item.value ?? ""
        }
        return out
    }

    private func isValidPath(_ path: String) -> Bool {
        guard path.hasPrefix("/") else { return false }
        let parts = path.split(separator: "/")
        return !parts.contains("..")
    }

    // MARK: - Filesystem helpers

    private struct FSError: Error {
        let status: Int
        let reason: String
        let message: String

        static func badRequest(_ message: String) -> FSError {
            FSError(status: 400, reason: "Bad Request", message: message)
        }

        static func forbidden(_ message: String) -> FSError {
            FSError(status: 403, reason: "Forbidden", message: message)
        }

        static func notFound(_ message: String) -> FSError {
            FSError(status: 404, reason: "Not Found", message: message)
        }

        static func payloadTooLarge(_ message: String) -> FSError {
            FSError(status: 413, reason: "Payload Too Large", message: message)
        }

        static func unprocessable(_ message: String) -> FSError {
            FSError(status: 422, reason: "Unprocessable Entity", message: message)
        }

        static func serverError(_ message: String) -> FSError {
            FSError(status: 500, reason: "Error", message: message)
        }

        static func serviceUnavailable(_ message: String) -> FSError {
            FSError(status: 503, reason: "Service Unavailable", message: message)
        }
    }

    private func appWritable(_ path: String) -> Bool {
        USBDebugPaths.isAppWritable(path)
    }

    /// Reads a file through the kernel VFS. Returns nil when VFS is unavailable or
    /// the read fails, so callers fall back to the ordinary filesystem.
    private func vfsReadAll(_ path: String) -> Data? {
        var result = Data()
        let chunkSize = USBDebugLimits.fileChunkBytes
        var offset: off_t = 0
        while true {
            var buf = [UInt8](repeating: 0, count: chunkSize)
            let n = vfs_read(path, &buf, chunkSize, offset)
            if n < 0 { return nil }
            if n == 0 { return result }
            result.append(buf, count: Int(n))
            if n < chunkSize { return result }
            offset += n
        }
    }

    private func vfsReadRange(_ path: String, offset: Int64, length: Int64) -> Data? {
        var result = Data()
        var remaining = length
        var cur = offset
        let chunkSize = Int64(USBDebugLimits.fileChunkBytes)
        while remaining > 0 {
            let want = Int(min(chunkSize, remaining))
            var buf = [UInt8](repeating: 0, count: want)
            let n = vfs_read(path, &buf, want, off_t(cur))
            if n < 0 { break }
            if n == 0 { return result }
            result.append(buf, count: Int(n))
            cur += n
            remaining -= n
            if n < Int64(want) { return result }
        }
        return result.isEmpty ? nil : result
    }

    private func readFile(_ path: String) -> Result<Data, FSError> {
        if appWritable(path) {
            do { return .success(try Data(contentsOf: URL(fileURLWithPath: path))) }
            catch { return .failure(.notFound("\(error)")) }
        }
        guard vfs_isready() || laramgr.shared.sbxready else {
            return .failure(.serviceUnavailable("VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready(), let data = vfsReadAll(path) {
            return .success(data)
        }
        do {
            return .success(try Data(contentsOf: URL(fileURLWithPath: path)))
        } catch {
            return .failure(.forbidden("Cannot read \(path): \(error) (SBX escape may be needed)"))
        }
    }

    private func backup(_ path: String, original: Data) {
        let dir = USBDebugPaths.backupsDirectory
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let name = (path as NSString).lastPathComponent
        let ms = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let suffix = USBDebugServer.randomHex(USBDebugDefaults.backupSuffixBytes) ?? UUID().uuidString.prefix(8)
        let dest = dir.appendingPathComponent("\(ms)_\(suffix)_\(name)")
        do {
            try original.write(to: dest)
            print("[usbdebug] backup -> \(dest.path)")
        } catch {
            print("[usbdebug] backup FAILED -> \(dest.path): \(error)")
        }
    }

    private func padWithNewlines(_ data: Data, to size: Int) -> Data {
        var padded = data
        while padded.count < size { padded.append(0x0A) }
        return padded
    }

    private func writeFile(_ path: String, _ data: Data) -> Result<Void, FSError> {
        if appWritable(path) {
            do {
                try data.write(to: URL(fileURLWithPath: path), options: .atomic)
                return .success(())
            } catch {
                return .failure(.serverError("\(error)"))
            }
        }
        guard vfs_isready() else {
            return .failure(.serviceUnavailable("VFS not ready. Run Exploit, then Initialize System first."))
        }
        guard case .success(let original) = readFile(path) else {
            return .failure(.forbidden("Cannot read target before overwrite"))
        }
        guard data.count <= original.count else {
            return .failure(.payloadTooLarge(
                "vfs_overwritefile cannot grow a file (\(data.count) > \(original.count)). For plists use POST /plist, which pads and compacts automatically."))
        }
        backup(path, original: original)
        let tmp = USBDebugPaths.temporaryDirectory + "\(USBDebugPaths.tempFilePrefix)\(UUID().uuidString).tmp"
        var padded = data
        // vfs_overwritefile zeroes the tail, so pad with newlines for plists/text to keep parsers happy.
        if path.hasSuffix(".plist") {
            padded = padWithNewlines(padded, to: original.count)
        }
        do { try padded.write(to: URL(fileURLWithPath: tmp)) }
        catch { return .failure(.serverError("temp write failed: \(error)")) }
        let rc = vfs_overwritefile(path, tmp)
        try? FileManager.default.removeItem(atPath: tmp)
        guard rc == 0 else {
            return .failure(.serverError("vfs_overwritefile returned \(rc)"))
        }
        return .success(())
    }

    private func readPlist(_ path: String) -> Result<Any, FSError> {
        switch readFile(path) {
        case .failure(let err): return .failure(err)
        case .success(let data):
            do {
                var fmt = PropertyListSerialization.PropertyListFormat.xml
                let obj = try PropertyListSerialization.propertyList(from: data,
                                                                     options: [.mutableContainersAndLeaves],
                                                                     format: &fmt)
                return .success(obj)
            } catch {
                return .failure(.unprocessable("Not a plist: \(error)"))
            }
        }
    }

    private func encodePlist(_ root: Any, maxBytes: Int?) -> Data? {
        var out = try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
        if let maxBytes, out == nil || out!.count > maxBytes {
            out = try? PropertyListSerialization.data(fromPropertyList: root, format: .binary, options: 0)
        }
        return out
    }

    private func mutatePlist(_ path: String, keyPath: String, op: String, value: Any?) -> Result<Void, FSError> {
        guard case .success(let rootAny) = readPlist(path) else {
            return .failure(.unprocessable("Cannot read plist \(path)"))
        }
        guard case .success(let original) = readFile(path) else {
            return .failure(.unprocessable("Cannot read raw bytes"))
        }
        let keys = keyPath.split(separator: ".").map(String.init)
        guard let leaf = keys.last else {
            return .failure(.badRequest("Empty key path"))
        }
        var container = rootAny as? NSMutableDictionary
        for key in keys.dropLast() {
            guard let next = container?[key] as? NSMutableDictionary else {
                return .failure(.notFound("No dict at \(key) in \(keyPath)"))
            }
            container = next
        }
        guard let targetDict = container else {
            return .failure(.notFound("Root is not a dictionary"))
        }
        if op == "remove" {
            targetDict.removeObject(forKey: leaf)
        } else if op == "set" {
            targetDict[leaf] = value ?? NSNull()
        } else {
            return .failure(.badRequest("Unknown op \(op)"))
        }
        guard let finalData = encodePlist(rootAny, maxBytes: original.count),
              finalData.count <= original.count else {
            return .failure(.payloadTooLarge("Edited plist exceeds original size; cannot overwrite in place."))
        }
        return writeFile(path, padWithNewlines(finalData, to: original.count))
    }

    // MARK: - Kernel namecache listing / stat (read-only, no open())

    private static let vfsEntryKinds: [Int: String] = [
        0: "unknown", 1: "fifo", 2: "char", 4: "dir",
        6: "block", 8: "file", 10: "symlink", 12: "socket",
    ]

    private func vfsEntriesJSON(_ entries: UnsafeMutablePointer<vfs_entry_t>,
                                _ count: Int32, _ limit: Int) -> [[String: Any]] {
        var out: [[String: Any]] = []
        let n = min(Int(count), limit)
        for i in 0..<n {
            let e = entries[i]
            let name = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
            }
            let t = Int(e.d_type)
            out.append(["name": name, "type": t,
                        "kind": USBDebugServer.vfsEntryKinds[t] ?? "unknown",
                        "isDir": t == 4])
        }
        return out
    }

    private func directoryResponse(path: String, count: Int, limit: Int, source: String,
                                   entries: [[String: Any]], headers: [String: String]) -> Response {
        .ok([
            "path": path,
            "count": count,
            "truncated": count > limit,
            "source": source,
            "entries": entries,
        ], headers: headers)
    }

    private func handleListDir(_ target: String, limit: Int, headers: [String: String]) -> Response {
        guard vfs_isready() else {
            return .serviceUnavailable("VFS not ready. Run Exploit, then Initialize System first.")
        }

        // 1) SBX/FileManager listing: works for mobile-owned dirs after SBX escape,
        //    where kernel namecache resolvepath often fails on deep components
        //    (e.g. 'mobile' not in ncache under /private/var).
        if let urls = try? FileManager.default.contentsOfDirectory(
            at: URL(fileURLWithPath: target),
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []) {
            var out: [[String: Any]] = []
            for u in urls.prefix(limit) {
                let vals = try? u.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                let isDir = vals?.isDirectory == true
                let t = vals?.isSymbolicLink == true ? 10 : (isDir ? 4 : 8)
                let kind = USBDebugServer.vfsEntryKinds[t] ?? "unknown"
                out.append(["name": u.lastPathComponent, "type": t, "kind": kind, "isDir": isDir])
            }
            return directoryResponse(path: target, count: urls.count, limit: limit,
                                     source: "sbx-contentsOfDirectory", entries: out, headers: headers)
        }

        // 2) Kernel namecache listing by path (vfs_listdir / resolvepath).
        var ptr: UnsafeMutablePointer<vfs_entry_t>?
        var count: Int32 = 0
        var r = vfs_listdir(target, &ptr, &count)
        if r == 0, let entries = ptr {
            defer { vfs_freelisting(entries) }
            let out = vfsEntriesJSON(entries, count, limit)
            return directoryResponse(path: target, count: Int(count), limit: limit,
                                     source: "kernel-vfs_listdir", entries: out, headers: headers)
        }

        // 3) Kernel listing by chdir-resolved vnode: bypasses the namecache
        //    chain walk (and sandbox) for deep/sandbox-denied directories.
        kernelStatLock.lock()
        let dirV = vnodebychdir(target)
        kernelStatLock.unlock()
        if dirV != 0 && dirV != UInt64.max {
            r = vfs_listdir_vnode(dirV, target, &ptr, &count)
            if r == 0, let entries = ptr {
                defer { vfs_freelisting(entries) }
                let out = vfsEntriesJSON(entries, count, limit)
                return directoryResponse(path: target, count: Int(count), limit: limit,
                                         source: "kernel-chdir-vnode", entries: out, headers: headers)
            }
        }

        return .notFound("listdir failed for \(target) (sbx contentsOfDirectory failed; vfs_listdir r=\(r))")
    }

    private func handleStat(_ target: String, headers: [String: String]) -> Response {
        var info: [String: Any] = ["path": target, "vfsReady": vfs_isready()]

        // Kernel size via namecache resolvepath (no open).
        let ksize = vfs_filesize(target)
        info["kernelSize"] = Int(ksize)

        // Foundation attributes (stat-based; does not need read permission on the file).
        if let attrs = try? FileManager.default.attributesOfItem(atPath: target) {
            info["exists"] = true
            if let v = attrs[.posixPermissions] as? NSNumber {
                info["posixPermissions"] = String(format: "%04o", v.intValue)
            }
            if let v = attrs[.size] as? NSNumber { info["fmSize"] = v.int64Value }
            if let v = attrs[.type] as? FileAttributeType { info["type"] = v.rawValue }
            if let v = attrs[.ownerAccountName] as? String { info["ownerName"] = v }
            if let v = attrs[.groupOwnerAccountName] as? String { info["groupName"] = v }
            if let v = attrs[.modificationDate] as? Date {
                info["modificationDate"] = ISO8601DateFormatter().string(from: v)
            }
        } else {
            info["exists"] = false
        }

        // Kernel APFS uid/gid/mode via namecache vnode (no open):
        // vnodebychdir(parent) -> vn_childvnode(...) -> vn_fsnode(...) -> apfs_get*
        kernelStatLock.lock()
        var childV: UInt64 = 0
        if target == "/" {
            childV = vnodebychdir("/")
        } else {
            let ns = target as NSString
            let parent = ns.deletingLastPathComponent
            let base = ns.lastPathComponent
            let dirV = vnodebychdir(parent)
            if dirV != 0 && dirV != UInt64.max {
                childV = vn_childvnode(dirV, base, 0)
            }
        }
        kernelStatLock.unlock()

        if childV != 0 && childV != UInt64.max {
            info["kernelFound"] = true
            let vs = vfs_vnodefilesize(childV)
            if vs >= 0 { info["kernelSize"] = Int(vs) }
            let fsnode = vn_fsnode(childV)
            if fsnode != 0 && fsnode != UInt64.max {
                info["uid"] = Int(apfs_getuid(fsnode))
                info["gid"] = Int(apfs_getgid(fsnode))
                let m = apfs_getmode(fsnode)
                info["mode"] = String(format: "%04o", m)
                info["modeDecimal"] = Int(m)
            }
        } else {
            info["kernelFound"] = false
        }

        return .ok(info, headers: headers)
    }

    // MARK: - Range reads, diag, backups, tree

    private func sliceData(_ data: Data, offset: Int64, length: Int64) -> Data {
        if offset >= Int64(data.count) { return Data() }
        let end = min(Int64(data.count), offset + length)
        return data.subdata(in: Int(offset)..<Int(end))
    }

    private func readFileRange(_ path: String, offset: Int64, length: Int64) -> Result<Data, FSError> {
        if appWritable(path) {
            do { return .success(sliceData(try Data(contentsOf: URL(fileURLWithPath: path)),
                                           offset: offset, length: length)) }
            catch { return .failure(.notFound("\(error)")) }
        }
        guard vfs_isready() || laramgr.shared.sbxready else {
            return .failure(.serviceUnavailable("VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready(), let data = vfsReadRange(path, offset: offset, length: length) {
            return .success(data)
        }
        do {
            return .success(sliceData(try Data(contentsOf: URL(fileURLWithPath: path)),
                                      offset: offset, length: length))
        } catch {
            return .failure(.forbidden("Cannot read \(path): \(error) (SBX escape may be needed)"))
        }
    }

    private func diagResponse() -> Response {
        let snap = mgrSnapshot()
        var u = utsname()
        uname(&u)
        let machine = withUnsafePointer(to: u.machine) { p in
            p.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
        let info = Bundle.main.infoDictionary
        rcSessionLock.lock()
        let daemonProc = rcDaemonProc
        rcSessionLock.unlock()
        let daemonName = daemonProc?.processName ?? ""
        return .ok([
            "version": (info?["CFBundleShortVersionString"] as? String) ?? "?",
            "build": (info?["CFBundleVersion"] as? String) ?? "?",
            "os": ProcessInfo.processInfo.operatingSystemVersionString,
            "machine": machine,
            "uptimeSeconds": Int(ProcessInfo.processInfo.systemUptime),
            "dsready": snap.dsready,
            "vfsready": snap.vfsready,
            "sbxready": snap.sbxready,
            "rcready": snap.rcready,
            "vfsIsready": vfs_isready(),
            "rcDaemonProcess": daemonName.isEmpty ? NSNull() : daemonName,
            "rcDaemonAlive": daemonProc?.isTargetAlive ?? false,
            "mutationsAllowed": USBDebugServer.mutationsAllowed(),
            "lan": USBDebugServer.allowLAN(),
            "port": Int(USBDebugServer.configuredPort()),
        ])
    }

    private func backupsResponse() -> Response {
        let dir = USBDebugPaths.backupsDirectory
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else {
            return .ok(["count": 0, "backups": [Any]()])
        }
        var arr: [[String: Any]] = []
        for name in names.sorted() {
            let p = dir.appendingPathComponent(name).path
            var sz: Int64 = -1
            if let attrs = try? FileManager.default.attributesOfItem(atPath: p),
               let n = attrs[.size] as? NSNumber {
                sz = n.int64Value
            }
            arr.append(["name": name, "size": Int(sz)])
        }
        return .ok(["count": arr.count, "backups": arr])
    }

    private func handleTree(_ target: String, depth: Int, max: Int,
                            headers: [String: String]) -> Response {
        var entries: [[String: Any]] = []
        var truncated = false
        func walk(dir: String, remaining: Int) {
            if entries.count >= max { truncated = true; return }
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { return }
            for name in names.sorted() {
                if entries.count >= max { truncated = true; return }
                let full = dir == "/" ? "/" + name : dir + "/" + name
                var isDir = ObjCBool(false)
                let exists = FileManager.default.fileExists(atPath: full, isDirectory: &isDir)
                entries.append(["path": full, "isDir": exists && isDir.boolValue])
                if exists && isDir.boolValue && remaining > 0 {
                    walk(dir: full, remaining: remaining - 1)
                }
            }
        }
        if (try? FileManager.default.contentsOfDirectory(atPath: target)) == nil {
            return .notFound("SBX contentsOfDirectory failed for \(target) (sandbox-denied dirs cannot be tree-walked; try /listdir, which falls back to kernel enumeration)")
        }
        walk(dir: target, remaining: depth)
        return .ok([
            "path": target,
            "depth": depth,
            "count": entries.count,
            "truncated": truncated,
            "entries": entries,
        ], headers: headers)
    }

    // MARK: - RemoteCall sessions and in-target file I/O

    @discardableResult
    private func withRCOp<T>(_ body: () -> T) -> T {
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        return body()
    }

    private func rcSession(process: String) -> RemoteCall? {
        if process == USBDebugTarget.springBoard {
            guard let p = mgrSnapshot().sbProc, p.isTargetAlive, !p.isBroken else { return nil }
            return p
        }
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        let p = (process == USBDebugTarget.daemon) ? rcDaemonProc : rcExtraSessions[process]
        guard let p, p.isTargetAlive, !p.isBroken else { return nil }
        return p
    }

    private func rcInvoke(_ proc: RemoteCall, name: String,
                          pointer: UnsafeMutableRawPointer?, args: [UInt64]) -> UInt64 {
        var argsCopy = args
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                proc.doStable(withTimeout: USBDebugLimits.rcCallTimeout,
                              functionName: UnsafeMutablePointer(mutating: cName),
                              functionPointer: pointer,
                              args: buffer.baseAddress,
                              argCount: UInt(args.count))
            })
        }
    }

    private func rcCallRaw(_ proc: RemoteCall, _ name: String, _ args: [UInt64] = []) -> UInt64 {
        // Resolve shared-cache symbols for the TARGET process: lara's dlsym
        // result adjusted by the target's dyld shared-cache slide delta.
        let resolved = name.withCString { rc_target_address_for_symbol(proc, $0) }
        let pointer: UnsafeMutableRawPointer? = resolved != 0
            ? UnsafeMutableRawPointer(bitPattern: UInt(resolved)) : nil
        return rcInvoke(proc, name: name, pointer: pointer, args: args)
    }

    private func rcCallPointer(_ proc: RemoteCall, _ addr: UInt64, _ args: [UInt64] = []) -> UInt64 {
        rcInvoke(proc, name: "callAddr_" + String(addr, radix: 16),
                 pointer: UnsafeMutableRawPointer(bitPattern: UInt(addr)), args: args)
    }

    private func rcErrno(_ proc: RemoteCall) -> Int32 {
        let p = rcCallRaw(proc, "__error", [])
        guard p != 0 else { return 0 }
        let v = proc.remoteRead64(from: p)
        return Int32(bitPattern: UInt32(truncatingIfNeeded: v))
    }

    private func rcStagePath(_ proc: RemoteCall, _ path: String) -> Result<UInt64, FSError> {
        let scratch = proc.trojanMem
        guard scratch != 0 else {
            return .failure(.serverError("RemoteCall trojanMem unavailable"))
        }
        guard path.withCString({ proc.remote_write(scratch, string: $0) }) else {
            return .failure(.serverError("failed to stage path in target"))
        }
        return .success(scratch)
    }

    private func rcReadFile(_ proc: RemoteCall, _ path: String, maxBytes: Int) -> Result<Data, FSError> {
        let scratch: UInt64
        switch rcStagePath(proc, path) {
        case .success(let ptr): scratch = ptr
        case .failure(let err): return .failure(err)
        }
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [scratch, USBDebugTarget.openReadOnly, 0]))
        guard fd >= 0 else {
            return .failure(.forbidden("RC open failed for \(path) errno=[\(rcErrno(proc))] in \(proc.processName ?? "?")"))
        }
        defer { _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)]) }
        let chunk = USBDebugLimits.fileChunkBytes
        let buf = rcCallRaw(proc, "mmap", [0, UInt64(chunk),
                                           USBDebugTarget.mmapProtReadWrite,
                                           USBDebugTarget.mmapFlagsPrivateAnon, UInt64.max, 0])
        guard buf != 0 && buf != UInt64.max else {
            return .failure(.serverError("RC mmap failed errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "munmap", [buf, UInt64(chunk)]) }

        var result = Data()
        while result.count < maxBytes {
            let want = min(chunk, maxBytes - result.count)
            let n = Int64(bitPattern: rcCallRaw(proc, "read", [UInt64(bitPattern: fd), buf, UInt64(want)]))
            if n < 0 {
                return .failure(.serverError("RC read failed after \(result.count) bytes errno=[\(rcErrno(proc))]"))
            }
            if n == 0 { break }
            var local = [UInt8](repeating: 0, count: Int(n))
            let ok = local.withUnsafeMutableBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return proc.remoteRead(buf, to: base, size: UInt64(n))
            }
            guard ok else {
                return .failure(.serverError("RC copy-out (remoteRead) failed"))
            }
            result.append(local, count: local.count)
            if n < Int64(want) { break }
        }
        return .success(result)
    }

    private func rcWriteFile(_ proc: RemoteCall, _ path: String, _ data: Data) -> Result<Void, FSError> {
        let scratch: UInt64
        switch rcStagePath(proc, path) {
        case .success(let ptr): scratch = ptr
        case .failure(let err): return .failure(err)
        }
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [scratch,
                                                            USBDebugTarget.openWriteCreateTruncate,
                                                            USBDebugTarget.fileMode]))
        guard fd >= 0 else {
            return .failure(.forbidden("RC open-for-write failed for \(path) errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)]) }

        let chunk = USBDebugLimits.fileChunkBytes
        let allocSize = max(data.count, chunk)
        let buf = rcCallRaw(proc, "mmap", [0, UInt64(allocSize),
                                           USBDebugTarget.mmapProtReadWrite,
                                           USBDebugTarget.mmapFlagsPrivateAnon, UInt64.max, 0])
        guard buf != 0 && buf != UInt64.max else {
            return .failure(.serverError("RC mmap failed errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "munmap", [buf, UInt64(allocSize)]) }

        var stageOK = true
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress, data.count > 0 else { return }
            var off = 0
            while off < data.count {
                let len = min(chunk, data.count - off)
                if !proc.remote_write(buf + UInt64(off), from: base.advanced(by: off), size: UInt64(len)) {
                    stageOK = false
                    break
                }
                off += len
            }
        }
        guard stageOK else {
            return .failure(.serverError("RC staging write (remote_write) failed"))
        }

        var written = 0
        while written < data.count {
            let len = min(chunk, data.count - written)
            let n = Int64(bitPattern: rcCallRaw(proc, "write",
                                                [UInt64(bitPattern: fd), buf + UInt64(written), UInt64(len)]))
            if n <= 0 {
                return .failure(.serverError("RC write failed after \(written)/\(data.count) bytes errno=[\(rcErrno(proc))]"))
            }
            written += Int(n)
        }
        _ = rcCallRaw(proc, "fsync", [UInt64(bitPattern: fd)])
        return .success(())
    }

    private struct RCWriteOutcome {
        let backupNote: String
        let verified: Bool
    }

    /// Reads a backup, overwrites the target, and hash-verifies the result.
    /// Caller must hold rcOpLock.
    private func rcWriteFileBackedUp(_ proc: RemoteCall, _ target: String,
                                     _ data: Data) -> Result<RCWriteOutcome, FSError> {
        var backupNote = "no prior file; no backup"
        switch rcReadFile(proc, target, maxBytes: USBDebugLimits.maxRCTargetBytes) {
        case .success(let orig):
            backup(target, original: orig)
            backupNote = "backed up \(orig.count) bytes"
        case .failure(let err):
            if err.message.contains("errno=[2]") {
                backupNote = "no prior file (ENOENT); no backup"
            } else {
                return .failure(FSError(status: err.status, reason: err.reason,
                                        message: "Backup read failed, refusing to overwrite \(target): \(err.message)"))
            }
        }
        switch rcWriteFile(proc, target, data) {
        case .failure(let err):
            return .failure(err)
        case .success:
            var verified = false
            if case .success(let back) = rcReadFile(proc, target, maxBytes: max(data.count, 1)),
               back.count == data.count {
                verified = (sha256Hex(back) == sha256Hex(data))
            }
            return .success(RCWriteOutcome(backupNote: backupNote, verified: verified))
        }
    }

    /// Runs a RemoteCall filesystem syscall. Caller must hold rcOpLock.
    private func rcFsOp(_ proc: RemoteCall, _ target: String, op: String) -> Result<Void, FSError> {
        let scratch: UInt64
        switch rcStagePath(proc, target) {
        case .success(let ptr): scratch = ptr
        case .failure(let err): return .failure(err)
        }
        let args: [UInt64] = op == "mkdir" ? [scratch, USBDebugTarget.directoryMode] : [scratch]
        let r = Int64(bitPattern: rcCallRaw(proc, op, args))
        guard r == 0 else {
            return .failure(.serverError("RC \(op) failed for \(target) errno=[\(rcErrno(proc))]"))
        }
        return .success(())
    }

    private func handleRCRead(_ procName: String, _ target: String, maxBytes: Int,
                              headers: [String: String]) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .conflict("No live RemoteCall session for \(procName). Init SpringBoard first (POST /cmd rcinit_springboard), then \(procName == USBDebugTarget.daemon ? "POST /cmd rcinit_remotemanagementd" : "it is the SpringBoard session").")
        }
        return withRCOp {
            switch rcReadFile(proc, target, maxBytes: maxBytes) {
            case .success(let data): return .bytes(data, headers: headers)
            case .failure(let err): return .from(err, headers: headers)
            }
        }
    }

    private func handleRCWrite(_ procName: String, _ target: String, _ data: Data) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .conflict("No live RemoteCall session for \(procName); init it first (POST /cmd, two-step).")
        }
        return withRCOp {
            switch rcWriteFileBackedUp(proc, target, data) {
            case .failure(let err):
                return .from(err)
            case .success(let outcome):
                return .okText("DANGER COMPLETED: RC wrote \(data.count) bytes to \(target) inside \(procName); \(outcome.backupNote); verified=\(outcome.verified ? 1 : 0)\n")
            }
        }
    }

    private func handleRCFsOp(_ procName: String, _ target: String, op: String) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .conflict("No live RemoteCall session for \(procName); init it first (POST /cmd, two-step).")
        }
        return withRCOp {
            switch rcFsOp(proc, target, op: op) {
            case .success:
                return .okText("DANGER COMPLETED: RC \(op) \(target) inside \(procName)\n")
            case .failure(let err):
                return .from(err)
            }
        }
    }

    private func rcInitSpringBoard() -> Response {
        let mgr = laramgr.shared
        if mgr.rcready {
            return .ok(["ok": true, "already": true, "rcready": true],
                       headers: [USBDebugDefaults.dangerHeader: "CRITICAL: RemoteCall session already active"])
        }
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        mgr.rcinit(process: USBDebugTarget.springBoard, migbypass: false) { success in
            ok = success
            sem.signal()
        }
        if sem.wait(timeout: .now() + USBDebugLimits.rcInitTimeout) == .timedOut {
            return .text(504, "Gateway Timeout",
                         "RC init (SpringBoard) timed out after \(Int(USBDebugLimits.rcInitTimeout))s; check /status and app logs")
        }
        return .json(ok ? 200 : 500, ok ? "OK" : "Error",
                     ["ok": ok, "rcready": mgr.rcready, "error": mgr.rcLastError ?? ""])
    }

    private func rcInitDaemon() -> Response {
        guard laramgr.shared.sbProc != nil else {
            return .conflict("SpringBoard RemoteCall session required first (POST /cmd rcinit_springboard, two-step)")
        }
        let result = rcInitProcessInternal(process: USBDebugTarget.daemon,
                                           service: USBDebugTarget.daemonService,
                                           framework: nil,
                                           notifyName: USBDebugTarget.daemonNotify)
        let ok = (result["ok"] as? Bool) ?? false
        return .json(ok ? 200 : 500, ok ? "OK" : "Error", result)
    }

    private func rcSignalDaemon(_ sig: Int32) -> Response {
        guard sig == SIGKILL || sig == SIGTERM || sig == SIGSTOP || sig == SIGCONT else {
            return .badRequest("signal must be SIGKILL(9), SIGTERM(15), SIGSTOP(17) or SIGCONT(19)")
        }
        guard let proc = rcSession(process: USBDebugTarget.daemon) else {
            return .conflict("A live remotemanagementd RemoteCall session is required (POST /cmd rcinit_remotemanagementd) to learn its PID safely")
        }
        let pid = proc.pid
        let r = kill(pid, sig)
        if r == 0 {
            return .ok(["ok": true, "pid": Int(pid), "signal": Int(sig)])
        }
        return .json(500, "Error", ["ok": false, "pid": Int(pid), "signal": Int(sig), "errno": Int(errno)])
    }

    // MARK: - Allowlisted commands

    private func runCommand(_ action: String, obj: [String: Any]) -> Response {
        let mgr = laramgr.shared
        switch action {
        case "run":
            mgr.run()
        case "vfsinit":
            mgr.vfsinit()
        case "sbxescape":
            mgr.sbxescape()
        case "screentime_disable":
            let ok = screentime_disable(true, true, false, false)
            return .json(ok ? 200 : 500, ok ? "OK" : "Error", ["ok": ok, "rebootRequired": true])
        case "screentime_enable":
            let ok = screentime_enable()
            return .json(ok ? 200 : 500, ok ? "OK" : "Error", ["ok": ok, "rebootRequired": true])
        case "respring":
            mgr.respring()
        case "rcinit_springboard":
            return rcInitSpringBoard()
        case "rcinit_remotemanagementd":
            return rcInitDaemon()
        case "rcgetpid_remotemanagementd":
            guard let proc = rcSession(process: USBDebugTarget.daemon) else {
                return .conflict("No live remotemanagementd RC session; init it first (two-step)")
            }
            let got = withRCOp { rcCallRaw(proc, "getpid", []) }
            return .ok(["ok": true, "pid": Int(proc.pid), "getpid": Int(got), "alive": proc.isTargetAlive])
        case "rcdestroy":
            destroyDaemonSessionsSerialized()
            mgr.rcdestroy()
            return .json(202, "Accepted", ["ok": true, "action": action])
        case "signal_remotemanagementd":
            let sig = (obj["signal"] as? NSNumber)?.int32Value ?? 0
            return rcSignalDaemon(sig)
        default:
            return .badRequest("Unknown action \(action). Allowed: run, vfsinit, sbxescape, screentime_disable, screentime_enable, respring, rcinit_springboard, rcinit_remotemanagementd, rcgetpid_remotemanagementd, rcdestroy, signal_remotemanagementd")
        }
        return .json(202, "Accepted", ["ok": true, "action": action])
    }
}

// MARK: - Script runtime (JavaScriptCore FFI over lara's capabilities)

private typealias USBNativeFn8 = @convention(c) (UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64) -> UInt64

private enum RPCErrorCode {
    static let parseError = -32700
    static let invalidRequest = -32600
    static let methodNotFound = -32601
    static let invalidParams = -32602
    static let internalError = -32603
    static let permissionDenied = -32001
    static let providerUnavailable = -32002
    static let invalidSession = -32003

    static let descriptions: [(Int, String)] = [
        (parseError, "parse error"),
        (invalidRequest, "invalid request"),
        (methodNotFound, "method not found"),
        (invalidParams, "invalid params"),
        (internalError, "internal error"),
        (permissionDenied, "permission denied (UI automation or dangerous writes toggle off)"),
        (providerUnavailable, "provider unavailable / action failed"),
        (invalidSession, "UI session missing, expired, or invalid"),
    ]
}

private struct USBRPCMethodSpec {
    let name: String
    let mutating: Bool
    let requiresUIAutomation: Bool
    let requiresSession: Bool
    let requiresDangerousWrites: Bool
    let params: [String]

    var object: [String: Any] {
        [
            "name": name,
            "mutating": mutating,
            "requiresUIAutomation": requiresUIAutomation,
            "requiresSession": requiresSession,
            "requiresDangerousWrites": requiresDangerousWrites,
            "params": params,
        ]
    }

    init(_ name: String, mutating: Bool = false, ui: Bool = false, session: Bool = false,
         danger: Bool = false, params: [String] = []) {
        self.name = name
        self.mutating = mutating
        self.requiresUIAutomation = ui
        self.requiresSession = session
        self.requiresDangerousWrites = danger
        self.params = params
    }
}

private let usbRPCMethodSpecs: [USBRPCMethodSpec] = [
    USBRPCMethodSpec("system.status"),
    USBRPCMethodSpec("system.capabilities"),
    USBRPCMethodSpec("system.logs", params: ["lines"]),
    USBRPCMethodSpec("device.state"),
    USBRPCMethodSpec("daemon.status"),
    USBRPCMethodSpec("daemon.enable", mutating: true, danger: true),
    USBRPCMethodSpec("daemon.disable", mutating: true, danger: true),
    USBRPCMethodSpec("ui.capabilities"),
    USBRPCMethodSpec("ui.session.begin", mutating: true, ui: true, params: ["ttlSeconds"]),
    USBRPCMethodSpec("ui.session.end", mutating: true, params: ["sessionId"]),
    USBRPCMethodSpec("ui.session.status"),
    USBRPCMethodSpec("ui.tap", mutating: true, ui: true, session: true, params: ["x", "y", "sessionId"]),
    USBRPCMethodSpec("ui.longPress", mutating: true, ui: true, session: true,
                     params: ["x", "y", "duration", "sessionId"]),
    USBRPCMethodSpec("ui.swipe", mutating: true, ui: true, session: true,
                     params: ["x1", "y1", "x2", "y2", "duration", "sessionId"]),
    USBRPCMethodSpec("ui.typeText", mutating: true, ui: true, session: true,
                     params: ["text", "sessionId"]),
    USBRPCMethodSpec("ui.pressHome", mutating: true, ui: true, session: true, params: ["sessionId"]),
    USBRPCMethodSpec("ui.setClipboard", mutating: true, ui: true, session: true,
                     params: ["text", "sessionId"]),
    USBRPCMethodSpec("ui.getClipboard", ui: true, session: true, params: ["sessionId"]),
    USBRPCMethodSpec("ui.screenshot", ui: true, session: true, params: ["format", "quality", "maxWidth", "sessionId"]),
    USBRPCMethodSpec("app.launch", mutating: true, ui: true, session: true,
                     params: ["bundleId", "sessionId"]),
    USBRPCMethodSpec("app.openURL", mutating: true, ui: true, session: true,
                     params: ["url", "sessionId"]),
]

private func scriptJSON(_ obj: Any) -> String {
    if let d = try? JSONSerialization.data(withJSONObject: obj, options: []),
       let s = String(data: d, encoding: .utf8) {
        return s
    }
    return "{\"ok\":false,\"error\":\"json encode failed\"}"
}

private func scriptError(_ message: String) -> String {
    scriptJSON(["ok": false, "error": message])
}

private func scriptHex(_ v: UInt64) -> String {
    "0x" + String(v, radix: 16)
}

private func scriptParseU64(_ s: String) -> UInt64? {
    let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
    if t.lowercased().hasPrefix("0x") {
        return UInt64(t.dropFirst(2), radix: 16)
    }
    return UInt64(t)
}

private func scriptParseArgs(_ json: String) -> [UInt64]? {
    guard let arr = try? JSONSerialization.jsonObject(with: Data(json.utf8), options: [.fragmentsAllowed]) as? [Any] else {
        return nil
    }
    var out: [UInt64] = []
    for item in arr {
        if let s = item as? String {
            guard let v = scriptParseU64(s) else { return nil }
            out.append(v)
        } else if let n = item as? NSNumber {
            out.append(n.uint64Value)
        } else {
            return nil
        }
    }
    return out
}

extension USBDebugServer {
    private func automationStatusObject() -> [String: Any] {
        let raw = lara_automation_status_json()
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ["available": false, "authorized": false, "symbolsLoaded": false,
                    "error": "automation status unavailable"]
        }
        return obj
    }

    private func screenshotStatusObject() -> [String: Any] {
        let raw = lara_screenshot_status_json()
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ["available": false, "supported": false,
                    "error": "screenshot status unavailable"]
        }
        return obj
    }

    private func v1StatusObject() -> [String: Any] {
        let snap = mgrSnapshot()
        let status = automationStatusObject()
        let shotStatus = screenshotStatusObject()
        let shotAvailable = shotStatus["available"] as? Bool ?? false
        return [
            "apiVersion": USBDebugDefaults.apiVersion,
            "time": ISO8601DateFormatter().string(from: Date()),
            "device": deviceStateObject(),
            "daemon": LaraDaemon.shared.status(),
            "uiSession": UIAutomationSessionManager.shared.statusObject(),
            "exploit": [
                "dsready": snap.dsready,
                "vfsready": snap.vfsready,
                "sbxready": snap.sbxready,
                "rcready": snap.rcready,
                "hasOffsets": snap.hasOffsets,
            ],
            "transport": [
                "port": Int(USBDebugServer.configuredPort()),
                "lan": USBDebugServer.allowLAN(),
                "dangerousWrites": USBDebugServer.mutationsAllowed(),
                "uiAutomationEnabled": LaraDaemon.isUIAutomationEnabled,
            ],
            "capabilities": [
                "touchInjection": status["available"] as? Bool ?? false,
                "keyboardInjection": status["keyboardAvailable"] as? Bool ?? false,
                "hidLoaded": status["symbolsLoaded"] as? Bool ?? false,
                "hidAuthorized": status["authorized"] as? Bool ?? false,
                "appControl": status["appControlAvailable"] as? Bool ?? false,
                "appOpenURL": status["openURLSupported"] as? Bool ?? false,
                "clipboard": true,
                "clipboardRead": true,
                "screenshot": shotAvailable,
                "uiSession": true,
            ],
            "uiAutomation": status,
            "screenshotStatus": shotStatus,
        ]
    }

    private func v1CapabilitiesObject() -> [String: Any] {
        let errorCodes = Dictionary(uniqueKeysWithValues: RPCErrorCode.descriptions.map {
            (String($0.0), $0.1)
        })
        return [
            "apiVersion": USBDebugDefaults.apiVersion,
            "transport": ["http": "/v1/rpc",
                          "authHeader": "X-Lara-Token",
                          "maxBodyBytes": USBDebugLimits.maxRPCBodyBytes],
            "methods": usbRPCMethodSpecs.map { $0.object },
            "uiSession": [
                "requiredForUIAndAppMethods": true,
                "defaultTtlSeconds": UIAutomationSessionManager.defaultTTL,
                "minTtlSeconds": UIAutomationSessionManager.minTTL,
                "maxTtlSeconds": UIAutomationSessionManager.maxTTL,
                "refreshedOnAcceptedRequest": true,
                "screenAwakeKeys": UIAutomationSessionManager.screenAwakeKeys,
            ],
            "errorCodes": errorCodes,
            "notes": "Coordinates are screen points in the current orientation and are converted to fixed-portrait digitizer space. UI/app methods require the UI Automation toggle plus an active UI session (ui.session.begin) and sessionId/session on each call. ui.getClipboard and ui.screenshot also require a session (screenshots are privacy-sensitive); ui.screenshot returns base64 PNG/JPEG with width/height/bytes/sha256 and may fail honestly when locked, in the background, or when private capture symbols are unavailable (check ui.capabilities.screenshot). daemon.enable/disable require Allow Dangerous Writes. HID injection additionally requires the com.apple.private.hid.client.event-dispatch entitlement; check ui.capabilities/uiAutomationStatus for actual availability.",
        ]
    }

    private func foregroundWindowScene() -> UIWindowScene? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        if let active = scenes.first(where: { $0.activationState == .foregroundActive }) { return active }
        if let inactive = scenes.first(where: { $0.activationState == .foregroundInactive }) { return inactive }
        return scenes.first(where: { $0.activationState == .background }) ?? scenes.first
    }

    private func deviceStateObject() -> [String: Any] {
        let read: () -> [String: Any] = {
            let device = UIDevice.current
            let scene = self.foregroundWindowScene()
            let screen = scene?.screen ?? UIScreen.main
            let fixed = screen.fixedCoordinateSpace.bounds
            var out: [String: Any] = [
                "model": device.model,
                "name": device.name,
                "systemName": device.systemName,
                "systemVersion": device.systemVersion,
                "screenWidth": Double(screen.bounds.width),
                "screenHeight": Double(screen.bounds.height),
                "fixedScreenWidth": Double(fixed.width),
                "fixedScreenHeight": Double(fixed.height),
                "screenScale": Double(screen.scale),
                "brightness": Double(screen.brightness),
                "appState": self.appStateString(UIApplication.shared.applicationState),
            ]
            if let scene {
                out["interfaceOrientation"] = self.orientationString(scene.interfaceOrientation)
            }
            let wasMonitoring = device.isBatteryMonitoringEnabled
            device.isBatteryMonitoringEnabled = true
            out["batteryLevel"] = Double(device.batteryLevel)
            out["batteryState"] = self.batteryStateString(device.batteryState)
            device.isBatteryMonitoringEnabled = wasMonitoring
            return out
        }
        return mainSync(read)
    }

    private func appStateString(_ state: UIApplication.State) -> String {
        switch state {
        case .active: return "active"
        case .inactive: return "inactive"
        case .background: return "background"
        @unknown default: return "unknown"
        }
    }

    private func batteryStateString(_ state: UIDevice.BatteryState) -> String {
        switch state {
        case .unknown: return "unknown"
        case .unplugged: return "unplugged"
        case .charging: return "charging"
        case .full: return "full"
        @unknown default: return "unknown"
        }
    }

    private func orientationString(_ o: UIInterfaceOrientation) -> String {
        switch o {
        case .portrait: return "portrait"
        case .portraitUpsideDown: return "portraitUpsideDown"
        case .landscapeLeft: return "landscapeLeft"
        case .landscapeRight: return "landscapeRight"
        @unknown default: return "unknown"
        }
    }

    private enum RPCParamResult<T> {
        case success(T)
        case failure(String)
    }

    private enum RPCSessionParamResult {
        case success(String?)
        case failure(Int, String)
    }

    private func rpcSuccessObject(id: Any, result: Any) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    private func rpcErrorObject(id: Any, code: Int, message: String, data: Any? = nil) -> [String: Any] {
        var err: [String: Any] = ["code": code, "message": message]
        if let data { err["data"] = data }
        return ["jsonrpc": "2.0", "id": id, "error": err]
    }

    private func rpcNumberParam(_ params: [String: Any], _ key: String) -> RPCParamResult<Double?> {
        guard let raw = params[key] else { return .success(nil) }
        if raw is NSNull { return .failure("\(key) must be a finite number") }
        guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else {
            return .failure("\(key) must be a finite number")
        }
        let value = n.doubleValue
        guard value.isFinite else { return .failure("\(key) must be a finite number") }
        return .success(value)
    }

    private func rpcRequiredNumber(_ params: [String: Any], _ key: String) -> RPCParamResult<Double> {
        switch rpcNumberParam(params, key) {
        case .failure(let message): return .failure(message)
        case .success(let value):
            if let value { return .success(value) }
            return .failure("\(key) is required")
        }
    }

    private func rpcStringParam(_ params: [String: Any], _ key: String, maxBytes: Int? = nil) -> RPCParamResult<String> {
        guard let raw = params[key] else { return .failure("\(key) is required") }
        if raw is NSNull { return .failure("\(key) must be a string") }
        guard let value = raw as? String else { return .failure("\(key) must be a string") }
        if let maxBytes, value.utf8.count > maxBytes {
            return .failure("\(key) exceeds \(maxBytes) byte limit")
        }
        return .success(value)
    }

    private func rpcOptionalStringParam(_ params: [String: Any], _ key: String, maxBytes: Int? = nil) -> RPCParamResult<String?> {
        guard let raw = params[key] else { return .success(nil) }
        if raw is NSNull { return .failure("\(key) must be a string") }
        guard let value = raw as? String else { return .failure("\(key) must be a string") }
        if let maxBytes, value.utf8.count > maxBytes {
            return .failure("\(key) exceeds \(maxBytes) byte limit")
        }
        return .success(value)
    }

    private func rpcSessionParam(_ params: [String: Any], required: Bool) -> RPCSessionParamResult {
        let raw = params["sessionId"] ?? params["session"]
        guard let raw, !(raw is NSNull) else {
            if required {
                return .failure(RPCErrorCode.invalidSession, "UI session required; call ui.session.begin and pass sessionId")
            }
            return .success(nil)
        }
        guard let value = raw as? String else {
            return .failure(RPCErrorCode.invalidParams, "sessionId must be a non-empty string")
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            if required {
                return .failure(RPCErrorCode.invalidSession, "UI session required; call ui.session.begin and pass sessionId")
            }
            return .failure(RPCErrorCode.invalidParams, "sessionId must be a non-empty string")
        }
        return .success(trimmed)
    }

    private func automationAllowed() -> Bool {
        LaraDaemon.isUIAutomationEnabled
    }

    private func geometryForStatus(_ status: [String: Any]) -> (valid: Bool, width: Double, height: Double) {
        guard let geo = status["geometry"] as? [String: Any],
              (geo["valid"] as? Bool) == true,
              let width = (geo["screenWidth"] as? NSNumber)?.doubleValue,
              let height = (geo["screenHeight"] as? NSNumber)?.doubleValue,
              width > 0, height > 0 else {
            return (false, 0, 0)
        }
        return (true, width, height)
    }

    private func pointInBounds(_ x: Double, _ y: Double, _ geo: (valid: Bool, width: Double, height: Double)) -> Bool {
        geo.valid && x >= 0 && x <= geo.width && y >= 0 && y <= geo.height
    }

    private func touchProviderError(_ status: [String: Any]) -> String {
        let checked = status["entitlementChecked"] as? Bool ?? false
        let authorized = status["authorized"] as? Bool ?? false
        if !checked {
            return "UI input unavailable: could not verify com.apple.private.hid.client.event-dispatch entitlement"
        }
        if !authorized {
            return "UI input unavailable: missing com.apple.private.hid.client.event-dispatch entitlement"
        }
        return "UI input provider unavailable (HID symbols or client missing)"
    }

    private var rpcNoContentResponse: Response {
        Response(status: 204, reason: "No Content",
                 contentType: USBDebugDefaults.contentTypeJSON, body: Data())
    }

    private func handleV1RPC(_ req: Request) -> Response {
        if req.body.count > USBDebugLimits.maxRPCBodyBytes {
            let error = rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                       message: "Request too large (max \(USBDebugLimits.maxRPCBodyBytes) bytes)")
            return .json(413, "Payload Too Large", error)
        }
        guard let raw = try? JSONSerialization.jsonObject(with: req.body, options: [.fragmentsAllowed]) else {
            return .ok(rpcErrorObject(id: NSNull(), code: RPCErrorCode.parseError,
                                      message: "Parse error: invalid JSON"))
        }
        if let batch = raw as? [Any] {
            if batch.isEmpty {
                return .ok(rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                          message: "Invalid Request: empty batch"))
            }
            if batch.count > USBDebugLimits.maxRPCBatch {
                return .ok(rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                          message: "Invalid Request: batch limit is \(USBDebugLimits.maxRPCBatch)"))
            }
            var responses: [[String: Any]] = []
            for item in batch {
                if let obj = item as? [String: Any] {
                    if let response = rpcHandleRequestObject(obj) {
                        responses.append(response)
                    }
                } else {
                    responses.append(rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                                    message: "Invalid Request: batch entry must be an object"))
                }
            }
            if responses.isEmpty {
                return rpcNoContentResponse
            }
            return .ok(responses)
        }
        guard let obj = raw as? [String: Any] else {
            return .ok(rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                      message: "Invalid Request: body must be a JSON object or batch array"))
        }
        if let response = rpcHandleRequestObject(obj) {
            return .ok(response)
        }
        return rpcNoContentResponse
    }

    private func rpcHandleRequestObject(_ obj: [String: Any]) -> [String: Any]? {
        let idPresent = obj["id"] != nil
        var responseId: Any = NSNull()
        if let rawId = obj["id"] {
            if rawId is NSNull {
                responseId = NSNull()
            } else if let stringId = rawId as? String {
                responseId = stringId
            } else if let numberId = rawId as? NSNumber, CFGetTypeID(numberId) != CFBooleanGetTypeID() {
                responseId = numberId
            } else {
                return rpcErrorObject(id: NSNull(), code: RPCErrorCode.invalidRequest,
                                      message: "Invalid Request: id must be string, number, or null")
            }
        }
        guard let jsonrpc = obj["jsonrpc"] as? String, jsonrpc == "2.0" else {
            if !idPresent { return nil }
            return rpcErrorObject(id: responseId, code: RPCErrorCode.invalidRequest,
                                  message: "Invalid Request: jsonrpc must be \"2.0\"")
        }
        guard let method = obj["method"] as? String, !method.isEmpty else {
            if !idPresent { return nil }
            return rpcErrorObject(id: responseId, code: RPCErrorCode.invalidRequest,
                                  message: "Invalid Request: missing method")
        }
        var params: [String: Any] = [:]
        if let rawParams = obj["params"] {
            guard let objectParams = rawParams as? [String: Any] else {
                if !idPresent { return nil }
                return rpcErrorObject(id: responseId, code: RPCErrorCode.invalidParams,
                                      message: "Invalid params: params must be an object")
            }
            params = objectParams
        }
        let response = rpcExecute(method: method, params: params, id: responseId)
        return idPresent ? response : nil
    }

    private func rpcExecute(method: String, params: [String: Any], id: Any) -> [String: Any] {
        switch method {
        case "system.status":
            return rpcSuccessObject(id: id, result: v1StatusObject())
        case "system.capabilities":
            return rpcSuccessObject(id: id, result: v1CapabilitiesObject())
        case "system.logs":
            let requested: Double
            switch rpcNumberParam(params, "lines") {
            case .failure(let message):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 0, value <= Double(USBDebugLimits.maxLogLines),
                          value.rounded(.towardZero) == value else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "lines must be an integer 0...\(USBDebugLimits.maxLogLines)")
                    }
                    requested = value
                } else {
                    requested = Double(USBDebugLimits.defaultRPCLogLines)
                }
            }
            let n = Int(requested)
            let logs = logSnapshot()
            let tail = Array(logs.suffix(max(0, min(n, logs.count))))
            return rpcSuccessObject(id: id, result: ["lines": tail, "count": tail.count])
        case "daemon.status":
            return rpcSuccessObject(id: id, result: LaraDaemon.shared.status())
        case "daemon.enable", "daemon.disable":
            guard USBDebugServer.mutationsAllowed() else {
                return rpcErrorObject(id: id, code: RPCErrorCode.permissionDenied,
                    message: "Dangerous writes are disabled; enable Allow Dangerous Writes in Settings → USB / Remote Debug first")
            }
            LaraDaemon.shared.setEnabled(method == "daemon.enable")
            return rpcSuccessObject(id: id, result: LaraDaemon.shared.status())
        case "device.state":
            return rpcSuccessObject(id: id, result: deviceStateObject())
        case "ui.capabilities":
            var out = automationStatusObject()
            let shotStatus = screenshotStatusObject()
            out["enabled"] = automationAllowed()
            out["sessionRequired"] = true
            out["coordinateSpace"] = "screenPointsConvertedToFixedPortrait"
            out["screenshotAvailable"] = shotStatus["available"] as? Bool ?? false
            out["screenshot"] = shotStatus
            out["session"] = UIAutomationSessionManager.shared.statusObject()
            return rpcSuccessObject(id: id, result: out)
        case "ui.session.begin":
            guard automationAllowed() else {
                return rpcErrorObject(id: id, code: RPCErrorCode.permissionDenied,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
            }
            let ttl: Double
            switch rpcNumberParam(params, "ttlSeconds") {
            case .failure(let message):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= UIAutomationSessionManager.minTTL,
                          value <= UIAutomationSessionManager.maxTTL else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                            message: "ttlSeconds must be between \(Int(UIAutomationSessionManager.minTTL)) and \(Int(UIAutomationSessionManager.maxTTL))")
                    }
                    ttl = value
                } else {
                    ttl = UIAutomationSessionManager.defaultTTL
                }
            }
            switch UIAutomationSessionManager.shared.begin(ttlSeconds: ttl) {
            case .success(let result):
                return rpcSuccessObject(id: id, result: [
                    "sessionId": result.sessionId,
                    "expiresAt": ISO8601DateFormatter().string(from: result.expiresAt),
                    "lastActivityAt": ISO8601DateFormatter().string(from: result.lastActivityAt),
                    "ttlSeconds": result.ttlSeconds,
                    "screenPower": [
                        "applied": result.screenPowerApplied,
                        "error": result.screenPowerError.map { $0 as Any } ?? NSNull(),
                    ] as [String: Any],
                ])
            case .failure(.invalidTTL):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Invalid ttlSeconds")
            case .failure(.randomFailure):
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Could not generate session id")
            case .failure(.invalidSession):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "Invalid UI session")
            }
        case "ui.session.end":
            let sessionId: String?
            switch rpcOptionalStringParam(params, "sessionId") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): sessionId = value
            }
            var chosen = sessionId
            if chosen == nil {
                switch rpcOptionalStringParam(params, "session") {
                case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
                case .success(let value): chosen = value
                }
            }
            switch UIAutomationSessionManager.shared.end(sessionId: chosen) {
            case .success(let ended):
                return rpcSuccessObject(id: id, result: [
                    "ended": ended,
                    "session": UIAutomationSessionManager.shared.statusObject(),
                ])
            case .failure(.invalidSession):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session is invalid or does not match the active session")
            case .failure(.invalidTTL):
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Unexpected session error")
            case .failure(.randomFailure):
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Unexpected session error")
            }
        case "ui.session.status":
            return rpcSuccessObject(id: id, result: UIAutomationSessionManager.shared.statusObject())
        case "ui.tap", "ui.longPress", "ui.swipe", "ui.typeText", "ui.pressHome",
             "ui.setClipboard", "ui.getClipboard", "ui.screenshot", "app.launch", "app.openURL":
            guard automationAllowed() else {
                return rpcErrorObject(id: id, code: RPCErrorCode.permissionDenied,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
            }
            let sessionId: String
            switch rpcSessionParam(params, required: true) {
            case .failure(let code, let message):
                return rpcErrorObject(id: id, code: code, message: message)
            case .success(let value):
                guard let value else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                          message: "UI session required; call ui.session.begin")
                }
                sessionId = value
            }
            return rpcExecuteUIMethod(method: method, params: params, id: id, sessionId: sessionId)
        default:
            return rpcErrorObject(id: id, code: RPCErrorCode.methodNotFound, message: "Method not found: \(method)")
        }
    }

    private func rpcExecuteUIMethod(method: String, params: [String: Any], id: Any, sessionId: String) -> [String: Any] {
        guard UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        let status = automationStatusObject()
        let geo = geometryForStatus(status)
        let maxTextBytes = USBDebugLimits.maxTextBytes
        let maxClipboardBytes = USBDebugLimits.maxClipboardBytes

        // Validate all parameters before refreshing the session lease so invalid
        // requests do not keep an idle session alive.
        switch method {
        case "ui.tap":
            let x: Double, y: Double
            switch rpcRequiredNumber(params, "x") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): x = value
            }
            switch rpcRequiredNumber(params, "y") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): y = value
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) else {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = lara_automation_tap(x, y)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "UI input provider unavailable")
        case "ui.longPress":
            let x: Double, y: Double, duration: Double
            switch rpcRequiredNumber(params, "x") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): x = value
            }
            switch rpcRequiredNumber(params, "y") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): y = value
            }
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                duration = value ?? USBDebugLimits.defaultLongPressDuration
                guard duration >= USBDebugLimits.minLongPressDuration, duration <= USBDebugLimits.maxLongPressDuration else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "duration must be between \(USBDebugLimits.minLongPressDuration) and \(USBDebugLimits.maxLongPressDuration) seconds")
                }
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) else {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = lara_automation_long_press(x, y, duration)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "UI input provider unavailable")
        case "ui.swipe":
            let x1: Double, y1: Double, x2: Double, y2: Double, duration: Double
            switch rpcRequiredNumber(params, "x1") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): x1 = value
            }
            switch rpcRequiredNumber(params, "y1") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): y1 = value
            }
            switch rpcRequiredNumber(params, "x2") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): x2 = value
            }
            switch rpcRequiredNumber(params, "y2") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): y2 = value
            }
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                duration = value ?? USBDebugLimits.defaultSwipeDuration
                guard duration >= USBDebugLimits.minSwipeDuration, duration <= USBDebugLimits.maxSwipeDuration else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "duration must be between \(USBDebugLimits.minSwipeDuration) and \(USBDebugLimits.maxSwipeDuration) seconds")
                }
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) else {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x1, y1, geo) && pointInBounds(x2, y2, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = lara_automation_swipe(x1, y1, x2, y2, duration)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "UI input provider unavailable")
        case "ui.typeText":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxTextBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): text = value
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: true) else {
                return providerError
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = text.withCString { lara_automation_type_text($0) }
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                       message: "UI keyboard provider unavailable or text is not valid UTF-8")
        case "ui.pressHome":
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: true) else {
                return providerError
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = lara_automation_press_home()
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "UI input provider unavailable")
        case "ui.setClipboard":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxClipboardBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): text = value
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = text.withCString { lara_automation_set_clipboard($0) }
            return ok ? rpcSuccessObject(id: id, result: ["ok": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Could not set clipboard")
        case "ui.getClipboard":
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            return rpcSuccessObject(id: id, result: ["text": lara_automation_get_clipboard() ?? ""])
        case "ui.screenshot":
            var shotFormat = "png"
            switch rpcOptionalStringParam(params, "format", maxBytes: 16) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !normalized.isEmpty else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "format must be 'png' or 'jpeg'")
                    }
                    if normalized == "png" || normalized == "jpeg" {
                        shotFormat = normalized
                    } else if normalized == "jpg" {
                        shotFormat = "jpeg"
                    } else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "format must be 'png' or 'jpeg'")
                    }
                }
            }
            var shotQuality = 0.8
            switch rpcNumberParam(params, "quality") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 0.0 && value <= 1.0 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "quality must be between 0 and 1")
                    }
                    shotQuality = value
                }
            }
            var shotMaxWidth = 0.0
            switch rpcNumberParam(params, "maxWidth") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 16.0 && value <= 8192.0,
                          value.rounded(.towardZero) == value else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "maxWidth must be an integer between 16 and 8192")
                    }
                    shotMaxWidth = value
                }
            }
            let shotStatus = screenshotStatusObject()
            guard (shotStatus["available"] as? Bool) == true else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                    message: "Screenshot capture unavailable: no supported capture API found",
                    data: ["screenshot": shotStatus])
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            var shotError: NSError?
            guard let shot = lara_screenshot_capture(shotFormat, shotQuality, shotMaxWidth, &shotError) else {
                let message = shotError?.localizedDescription ?? "Screenshot capture failed"
                var data: [String: Any] = ["screenshot": screenshotStatusObject()]
                if let attempts = shotError?.userInfo["attempts"] {
                    data["attempts"] = attempts
                }
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: message, data: data)
            }
            var result = shot
            guard let payload = result.removeValue(forKey: "data") as? Data else {
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Screenshot capture returned no data")
            }
            result["bytes"] = payload.count
            result["sha256"] = sha256Hex(payload)
            result["base64"] = payload.base64EncodedString()
            return rpcSuccessObject(id: id, result: result)
        case "app.launch":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "bundleId must be a non-empty bundle identifier")
                }
            }
            guard (status["appControlAvailable"] as? Bool) == true else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "App launch provider unavailable (LSApplicationWorkspace missing)")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = bundle.withCString { lara_automation_open_app($0) }
            return ok ? rpcSuccessObject(id: id, result: ["launched": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Could not launch app")
        case "app.openURL":
            let url: String
            switch rpcStringParam(params, "url", maxBytes: USBDebugLimits.maxURLBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                url = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !url.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be non-empty")
                }
                guard !url.contains(where: { $0.isWhitespace || $0.isNewline }),
                      let comps = URLComponents(string: url),
                      let scheme = comps.scheme,
                      !scheme.isEmpty,
                      scheme.lowercased() != "file" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be a valid non-file URL with a scheme")
                }
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) else { return err }
            let ok = url.withCString { lara_automation_open_url($0) }
            return ok ? rpcSuccessObject(id: id, result: ["opened": true])
                      : rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Could not open URL")
        default:
            return rpcErrorObject(id: id, code: RPCErrorCode.methodNotFound, message: "Unknown UI/app method")
        }
    }

    private func touchSessionError(sessionId: String, id: Any) -> [String: Any]? {
        guard UIAutomationSessionManager.shared.validateAndTouch(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        return nil
    }

    private func touchProviderError(_ status: [String: Any], id: Any,
                                    requireKeyboard: Bool) -> [String: Any]? {
        let key = requireKeyboard ? "keyboardAvailable" : "available"
        guard (status[key] as? Bool) == true else {
            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: touchProviderError(status))
        }
        return nil
    }

    private func scriptResponse(_ r: Response) -> String {
        let body = String(data: r.body, encoding: .utf8) ?? ""
        if r.status < 400 {
            if body.hasPrefix("{") || body.hasPrefix("[") { return body }
            return scriptJSON(["ok": true, "message": body])
        }
        return scriptError(body.isEmpty ? "HTTP \(r.status)" : body)
    }

    private func scriptWithRC(_ process: String, _ body: (RemoteCall) -> String) -> String {
        guard let proc = rcSession(process: process) else {
            return scriptError("no live RemoteCall session for \(process); init it first")
        }
        return body(proc)
    }

    private func scriptWithRCOp(_ process: String, _ body: (RemoteCall) -> String) -> String {
        return scriptWithRC(process) { proc in
            return withRCOp { body(proc) }
        }
    }

    private func plistJSONSafeValue(_ obj: Any) -> Any {
        if let d = obj as? Data {
            return ["$data": d.base64EncodedString()]
        }
        if let d = obj as? Date {
            return ["$date": ISO8601DateFormatter().string(from: d)]
        }
        if let n = obj as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue
            }
            return n
        }
        if let s = obj as? String { return s }
        if let a = obj as? [Any] { return a.map { plistJSONSafeValue($0) } }
        if let d = obj as? [String: Any] {
            var out: [String: Any] = [:]
            for (k, v) in d { out[k] = plistJSONSafeValue(v) }
            return out
        }
        return String(describing: obj)
    }

    private func scriptReadB64(_ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        switch readFile(path) {
        case .success(let d): return scriptJSON(["ok": true, "data": d.base64EncodedString()])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptReadText(_ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        switch readFile(path) {
        case .success(let d):
            guard let s = String(data: d, encoding: .utf8) else { return scriptError("file is not valid UTF-8; use readFileBase64") }
            return scriptJSON(["ok": true, "data": s])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptWriteB64(_ path: String, _ b64: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        guard let data = Data(base64Encoded: b64) else { return scriptError("invalid base64") }
        switch writeFile(path, data) {
        case .success: return scriptJSON(["ok": true, "message": "wrote \(data.count) bytes to \(path)"])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptWriteText(_ path: String, _ text: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        switch writeFile(path, Data(text.utf8)) {
        case .success: return scriptJSON(["ok": true, "message": "wrote \(text.utf8.count) bytes to \(path)"])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptPlistRead(_ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        switch readPlist(path) {
        case .success(let obj): return scriptJSON(["ok": true, "value": plistJSONSafeValue(obj)])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptPlistSetJSON(_ path: String, _ keyPath: String, _ valueJSON: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        guard !keyPath.isEmpty else { return scriptError("empty key") }
        let value: Any?
        do {
            let parsed = try JSONSerialization.jsonObject(with: Data(valueJSON.utf8), options: [.fragmentsAllowed])
            if parsed is NSNull {
                switch mutatePlist(path, keyPath: keyPath, op: "remove", value: nil) {
                case .success: return scriptJSON(["ok": true, "message": "removed \(keyPath)"])
                case .failure(let e): return scriptError(e.message)
                }
            }
            value = parsed
        } catch {
            return scriptError("invalid JSON value: \(error)")
        }
        switch mutatePlist(path, keyPath: keyPath, op: "set", value: value) {
        case .success: return scriptJSON(["ok": true, "message": "set \(keyPath)"])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptPlistRemove(_ path: String, _ keyPath: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        guard !keyPath.isEmpty else { return scriptError("empty key") }
        switch mutatePlist(path, keyPath: keyPath, op: "remove", value: nil) {
        case .success: return scriptJSON(["ok": true, "message": "removed \(keyPath)"])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptListdir(_ path: String, _ limitStr: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        let raw = Int(limitStr) ?? USBDebugLimits.defaultDirectoryLimit
        let limit = min(max(raw, 1), USBDebugLimits.maxDirectoryLimit)
        return scriptResponse(handleListDir(path, limit: limit, headers: [:]))
    }

    private func scriptStat(_ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        return scriptResponse(handleStat(path, headers: [:]))
    }

    private func scriptRCInitSpringboard() -> String {
        return scriptResponse(rcInitSpringBoard())
    }

    private func processExists(_ name: String) -> Bool {
        return name.withCString { proc_find_by_name($0) != 0 }
    }

    private func scriptRCInitDaemon() -> String {
        return scriptResponse(rcInitDaemon())
    }

    private func rcInitProcessInternal(process: String, service: String,
                                       framework: String?, notifyName: String?) -> [String: Any] {
        let mgr = laramgr.shared
        guard let sb = mgr.sbProc else {
            return ["ok": false, "error": "SpringBoard RemoteCall session required first"]
        }
        if let existing = rcSession(process: process) {
            let got = withRCOp { rcCallRaw(existing, "getpid", []) }
            return ["ok": true, "already": true, "process": process,
                    "pid": Int(existing.pid), "getpid": Int(got)]
        }
        guard sb.isTargetAlive, !sb.isBroken else {
            return ["ok": false, "error": "SpringBoard RemoteCall session is broken or target is not alive"]
        }
        let start = Date()
        var created: RemoteCall?
        var attempts = 0
        while created == nil && attempts < USBDebugLimits.rcInitMaxAttempts
                && Date().timeIntervalSince(start) < USBDebugLimits.rcInitMaxSeconds {
            attempts += 1
            guard sb.isTargetAlive, !sb.isBroken else {
                return ["ok": false, "error": "SpringBoard RemoteCall session became unusable", "attempts": attempts]
            }
            // Make sure the target is already running and settled before touching it.
            if !processExists(process) {
                wake_up_daemon(sb, service, framework)
                var up = false
                for _ in 0..<USBDebugLimits.rcProcessWaitPolls {
                    if processExists(process) { up = true; break }
                    usleep(USBDebugLimits.rcProcessWaitIntervalMicros)
                }
                if !up {
                    return ["ok": false, "error": "could not start \(process)", "attempts": attempts]
                }
                usleep(USBDebugLimits.rcProcessSettleMicros)
            }
            print("[usbdebug] rcinit \(process): attempt \(attempts)")
            // One-shot wake ~0.7s into the guard wait: wakes a blocked thread so the
            // guard AST fires, then stops so nothing collides with the mmap setup call.
            let wakeTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
            wakeTimer.schedule(deadline: .now() + USBDebugLimits.rcInitWakeDelay, repeating: .never)
            wakeTimer.setEventHandler {
                service.withCString { lara_usdbg_xpc_wake($0) }
                if let n = notifyName, !n.isEmpty {
                    n.withCString { lara_usdbg_notify_post($0) }
                }
                wakeTimer.cancel()
            }
            wakeTimer.resume()
            let sem = DispatchSemaphore(value: 0)
            mgr.rcinitDaemon(serviceName: service, framework: framework,
                             process: process, migbypass: false) { proc in
                created = proc
                sem.signal()
            }
            let waitResult = sem.wait(timeout: .now() + USBDebugLimits.rcResponseTimeout)
            wakeTimer.cancel()
            if waitResult == .timedOut {
                break
            }
            if created == nil {
                usleep(USBDebugLimits.rcRetryBackoffMicros)
            }
        }
        guard let proc = created else {
            return ["ok": false,
                    "error": RemoteCall.lastInitError() ?? mgr.rcLastError ?? "init returned nil",
                    "attempts": attempts]
        }
        rcSessionLock.lock()
        if process == USBDebugTarget.daemon {
            rcDaemonProc = proc
        } else {
            rcExtraSessions[process] = proc
        }
        rcSessionLock.unlock()
        let got = withRCOp { rcCallRaw(proc, "getpid", []) }
        return ["ok": true, "process": process, "pid": Int(proc.pid),
                "getpid": Int(got), "alive": proc.isTargetAlive, "attempts": attempts]
    }

    private func scriptRCInitProcess(_ process: String, _ serviceIn: String, _ frameworkIn: String) -> String {
        if process == USBDebugTarget.springBoard { return scriptRCInitSpringboard() }
        let svc = serviceIn.isEmpty ? "\(USBDebugTarget.defaultServicePrefix)\(process)" : serviceIn
        let fw: String? = frameworkIn.isEmpty ? nil : frameworkIn
        let notifyName: String? = (process == USBDebugTarget.daemon) ? USBDebugTarget.daemonNotify : nil
        return scriptJSON(rcInitProcessInternal(process: process, service: svc, framework: fw, notifyName: notifyName))
    }

    private func scriptRCReadB64(_ process: String, _ path: String, _ maxStr: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        let raw = Int(maxStr) ?? USBDebugLimits.defaultRCReadBytes
        let maxBytes = min(max(raw, 1), USBDebugLimits.maxRCReadBytes)
        return scriptWithRCOp(process) { proc in
            switch rcReadFile(proc, path, maxBytes: maxBytes) {
            case .success(let data): return scriptJSON(["ok": true, "data": data.base64EncodedString()])
            case .failure(let e): return scriptError(e.message)
            }
        }
    }

    private func scriptRCWriteB64(_ process: String, _ path: String, _ b64: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        guard let data = Data(base64Encoded: b64) else { return scriptError("invalid base64") }
        guard data.count <= USBDebugLimits.maxRCTargetBytes else {
            return scriptError("payload exceeds \(USBDebugLimits.maxRCTargetBytes / (1024 * 1024)) MiB cap")
        }
        return scriptWithRCOp(process) { proc in
            switch rcWriteFileBackedUp(proc, path, data) {
            case .failure(let err):
                return scriptError(err.message)
            case .success(let outcome):
                return scriptJSON(["ok": true, "written": data.count,
                                   "backup": outcome.backupNote, "verified": outcome.verified])
            }
        }
    }

    private func scriptRCFsOp(_ process: String, _ path: String, _ op: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        return scriptWithRCOp(process) { proc in
            switch rcFsOp(proc, path, op: op) {
            case .success:
                return scriptJSON(["ok": true, "op": op, "path": path])
            case .failure(let err):
                return scriptError(err.message)
            }
        }
    }

    private func scriptRCCall(_ process: String, _ symbol: String, _ argsJSON: String) -> String {
        guard let args = scriptParseArgs(argsJSON) else { return scriptError("invalid args array") }
        guard args.count <= USBDebugLimits.maxScriptArgs else {
            return scriptError("max \(USBDebugLimits.maxScriptArgs) arguments")
        }
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard dlsym(rtldDefault, symbol) != nil else {
            return scriptError("symbol not found: \(symbol)")
        }
        return scriptWithRCOp(process) { proc in
            let ret = rcCallRaw(proc, symbol, args)
            return scriptJSON(["ok": true, "result": scriptHex(ret)])
        }
    }

    private func scriptRCPid(_ process: String) -> String {
        guard let proc = rcSession(process: process) else {
            return scriptJSON(["ok": true, "pid": NSNull()])
        }
        return scriptJSON(["ok": true, "pid": Int(proc.pid)])
    }

    private func scriptRCMemRead(_ process: String, _ ptrStr: String, _ sizeStr: String) -> String {
        guard let addr = scriptParseU64(ptrStr), addr != 0 else { return scriptError("invalid pointer") }
        guard let n64 = scriptParseU64(sizeStr), n64 > 0, n64 <= UInt64(USBDebugLimits.maxRCTargetBytes) else {
            return scriptError("invalid size (1..\(USBDebugLimits.maxRCTargetBytes) bytes)")
        }
        return scriptWithRCOp(process) { proc in
            let n = Int(n64)
            var data = Data(count: n)
            let ok = data.withUnsafeMutableBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return proc.remoteRead(addr, to: base, size: n64)
            }
            guard ok else { return scriptError("remoteRead failed in \(process)") }
            return scriptJSON(["ok": true, "data": data.base64EncodedString()])
        }
    }

    private func scriptRCMemWrite(_ process: String, _ ptrStr: String, _ b64: String) -> String {
        guard let addr = scriptParseU64(ptrStr), addr != 0 else { return scriptError("invalid pointer") }
        guard let data = Data(base64Encoded: b64) else { return scriptError("invalid base64") }
        guard data.count <= USBDebugLimits.maxRCTargetBytes else {
            return scriptError("payload exceeds \(USBDebugLimits.maxRCTargetBytes / (1024 * 1024)) MiB cap")
        }
        return scriptWithRCOp(process) { proc in
            if !data.isEmpty {
                let ok = data.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    return proc.remote_write(addr, from: base, size: UInt64(data.count))
                }
                guard ok else { return scriptError("remote_write failed in \(process)") }
            }
            return scriptJSON(["ok": true, "written": data.count])
        }
    }

    private func scriptRCAlloc(_ process: String, _ sizeStr: String) -> String {
        guard let size = scriptParseU64(sizeStr), size > 0, size <= UInt64(USBDebugLimits.maxRCTargetBytes) else {
            return scriptError("invalid size (1..\(USBDebugLimits.maxRCTargetBytes) bytes)")
        }
        return scriptWithRCOp(process) { proc in
            let ptr = rcCallRaw(proc, "malloc", [size])
            guard ptr != 0 else { return scriptError("target malloc(\(size)) returned NULL") }
            return scriptJSON(["ok": true, "ptr": scriptHex(ptr)])
        }
    }

    private func scriptRCAllocString(_ process: String, _ str: String) -> String {
        return scriptWithRCOp(process) { proc in
            let ptr = rcAllocTargetString(proc, str)
            guard ptr != 0 else { return scriptError("target string allocation failed") }
            return scriptJSON(["ok": true, "ptr": scriptHex(ptr)])
        }
    }

    private func scriptRCFree(_ process: String, _ ptrStr: String) -> String {
        guard let ptr = scriptParseU64(ptrStr), ptr != 0 else { return scriptError("invalid pointer") }
        return scriptWithRCOp(process) { proc in
            _ = rcCallRaw(proc, "free", [ptr])
            return scriptJSON(["ok": true])
        }
    }

    private func scriptRCDlsym(_ process: String, _ symbol: String) -> String {
        guard !symbol.isEmpty else { return scriptError("empty symbol") }
        return scriptWithRCOp(process) { proc in
            let rtldDefault = UInt64(bitPattern: Int64(-2))
            let mem = rcAllocTargetString(proc, symbol)
            guard mem != 0 else { return scriptError("target string allocation failed") }
            let addr = rcCallRaw(proc, "dlsym", [rtldDefault, mem])
            _ = rcCallRaw(proc, "free", [mem])
            guard addr != 0 else { return scriptError("symbol not found in target: \(symbol)") }
            return scriptJSON(["ok": true, "addr": scriptHex(addr)])
        }
    }

    private func scriptRCCallAddr(_ process: String, _ addrStr: String, _ argsJSON: String) -> String {
        guard let addr = scriptParseU64(addrStr), addr != 0 else { return scriptError("invalid address") }
        guard let args = scriptParseArgs(argsJSON) else { return scriptError("invalid args array") }
        guard args.count <= USBDebugLimits.maxScriptArgs else {
            return scriptError("max \(USBDebugLimits.maxScriptArgs) arguments")
        }
        return scriptWithRCOp(process) { proc in
            let ret = rcCallPointer(proc, addr, args)
            return scriptJSON(["ok": true, "result": scriptHex(ret)])
        }
    }

    private func destroyDaemonSessionsSerialized() {
        let all = takeDaemonSessions()
        withRCOp {
            for p in all { p.destroy() }
        }
    }

    private func scriptRCDestroy() -> String {
        destroyDaemonSessionsSerialized()
        laramgr.shared.rcdestroy()
        return scriptJSON(["ok": true])
    }

    private func processName(_ entry: proc_entry_t) -> String {
        var e = entry
        return withUnsafePointer(to: e.name) { p in
            p.withMemoryRebound(to: CChar.self, capacity: 32) { String(cString: $0) }
        }
    }

    private func scriptProcList(_ search: String) -> String {
        var count: Int32 = 0
        let list: UnsafeMutablePointer<proc_entry_t>? = search.withCString { proclist($0, &count) }
        guard let list else { return scriptJSON(["ok": true, "processes": [Any]()]) }
        defer { free_proclist(list) }
        var arr: [[String: Any]] = []
        let n = max(0, Int(count))
        for i in 0..<n {
            let e = list[i]
            arr.append(["pid": Int(e.pid), "uid": Int(e.uid), "gid": Int(e.gid),
                        "name": processName(e), "kaddr": scriptHex(e.kaddr)])
        }
        return scriptJSON(["ok": true, "processes": arr])
    }

    private func scriptPidOf(_ name: String) -> String {
        var count: Int32 = 0
        let list: UnsafeMutablePointer<proc_entry_t>? = name.withCString { proclist($0, &count) }
        guard let list else { return scriptJSON(["ok": true, "exists": false]) }
        defer { free_proclist(list) }
        let n = max(0, Int(count))
        for i in 0..<n {
            let e = list[i]
            if processName(e) == name {
                return scriptJSON(["ok": true, "exists": true, "pid": Int(e.pid), "kaddr": scriptHex(e.kaddr)])
            }
        }
        return scriptJSON(["ok": true, "exists": false])
    }

    private func scriptFileExists(_ path: String) -> String {
        var isDir: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: path, isDirectory: &isDir)
        return scriptJSON(["ok": true, "exists": exists, "isDir": exists && isDir.boolValue])
    }

    private func scriptMkdir(_ path: String) -> String {
        do {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
            return scriptJSON(["ok": true, "message": "mkdir \(path)"])
        } catch {
            return scriptError("mkdir failed: \(error.localizedDescription)")
        }
    }

    private func scriptRemove(_ path: String) -> String {
        do {
            try FileManager.default.removeItem(atPath: path)
            return scriptJSON(["ok": true, "message": "removed \(path)"])
        } catch {
            return scriptError("remove failed: \(error.localizedDescription)")
        }
    }

    private func scriptRename(_ from: String, _ to: String) -> String {
        do {
            try FileManager.default.moveItem(atPath: from, toPath: to)
            return scriptJSON(["ok": true, "message": "renamed \(from) -> \(to)"])
        } catch {
            return scriptError("rename failed: \(error.localizedDescription)")
        }
    }

    private func scriptCopy(_ from: String, _ to: String) -> String {
        do {
            try FileManager.default.copyItem(atPath: from, toPath: to)
            return scriptJSON(["ok": true, "message": "copied \(from) -> \(to)"])
        } catch {
            return scriptError("copy failed: \(error.localizedDescription)")
        }
    }

    private func scriptPlistWriteJSON(_ path: String, _ valueJSON: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        let root: Any
        do {
            root = try JSONSerialization.jsonObject(with: Data(valueJSON.utf8), options: [.fragmentsAllowed])
        } catch {
            return scriptError("invalid JSON value: \(error)")
        }
        if root is NSNull { return scriptError("JSON null cannot be a plist root") }
        var original: Data? = nil
        if case .success(let orig) = readFile(path) { original = orig }
        guard var out = encodePlist(root, maxBytes: original?.count) else {
            return scriptError("plist serialization failed")
        }
        if let orig = original, out.count > orig.count {
            return scriptError("serialized plist exceeds original size (\(out.count) > \(orig.count))")
        }
        if let orig = original, out.count < orig.count {
            out = padWithNewlines(out, to: orig.count)
        }
        switch writeFile(path, out) {
        case .success: return scriptJSON(["ok": true, "message": "wrote plist \(path)", "bytes": out.count])
        case .failure(let e): return scriptError(e.message)
        }
    }

    private func scriptKernelBase() -> String {
        return scriptJSON(["ok": true, "base": scriptHex(ds_get_kernel_base()), "slide": scriptHex(ds_get_kernel_slide())])
    }

    private func scriptOwnProcTask() -> String {
        return scriptJSON(["ok": true, "proc": scriptHex(ds_get_our_proc()), "task": scriptHex(ds_get_our_task())])
    }

    private func scriptSharedSlideInfo(_ process: String) -> String {
        var delta: Int64 = 0
        var mmap: UInt64 = 0
        let ok = process.withCString { rc_shared_slide_delta_for_process($0, &delta, &mmap) }
        if !ok { return scriptError("shared-cache slide delta unavailable for \(process)") }
        let dhex = delta < 0 ? "-0x" + String(-delta, radix: 16) : "0x" + String(delta, radix: 16)
        // "delta" is a signed decimal string so JS BigInt()/X.i64() parse negative
        // slides without tripping on "-0x..."; "deltaHex" keeps the hex form.
        return scriptJSON(["ok": true, "delta": String(delta), "deltaHex": dhex,
                           "deltaDec": Int(delta), "targetMmap": scriptHex(mmap)])
    }

    private func rcAllocTargetString(_ proc: RemoteCall, _ s: String) -> UInt64 {
        var bytes = Array(s.utf8)
        bytes.append(0)
        let mem = rcCallRaw(proc, "malloc", [UInt64(bytes.count)])
        guard mem != 0 else { return 0 }
        let wrote = bytes.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(mem, from: base, size: UInt64(bytes.count))
        }
        if !wrote {
            _ = rcCallRaw(proc, "free", [mem])
            return 0
        }
        return mem
    }

    private func rcWithTargetString<T>(_ proc: RemoteCall, _ string: String,
                                       _ body: (UInt64) -> T) -> T? {
        let mem = rcAllocTargetString(proc, string)
        guard mem != 0 else { return nil }
        defer { _ = rcCallRaw(proc, "free", [mem]) }
        return body(mem)
    }

    private func scriptRCFileExists(_ process: String, _ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        return scriptWithRCOp(process) { proc in
            guard let ret = rcWithTargetString(proc, path, { mem in
                Int64(bitPattern: rcCallRaw(proc, "access", [mem, 0]))
            }) else {
                return scriptError("target string allocation failed")
            }
            return scriptJSON(["ok": true, "exists": ret == 0])
        }
    }

    private func scriptRCFileSize(_ process: String, _ path: String) -> String {
        guard isValidPath(path) else { return scriptError("invalid path") }
        return scriptWithRCOp(process) { proc in
            guard let fd = rcWithTargetString(proc, path, { mem in
                Int64(bitPattern: rcCallRaw(proc, "open", [mem, USBDebugTarget.openReadOnly]))
            }) else {
                return scriptError("target string allocation failed")
            }
            guard fd >= 0 else {
                return scriptError("target open failed errno=[\(rcErrno(proc))]")
            }
            let sz = Int64(bitPattern: rcCallRaw(proc, "lseek", [UInt64(bitPattern: fd), 0, 2]))
            _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)])
            guard sz >= 0 else { return scriptError("target lseek failed errno=[\(rcErrno(proc))]") }
            return scriptJSON(["ok": true, "size": sz])
        }
    }

    private func scriptRCClassAddr(_ process: String, _ name: String) -> String {
        guard !name.isEmpty else { return scriptError("empty class name") }
        return scriptWithRCOp(process) { proc in
            guard let addr = rcWithTargetString(proc, name, { mem in
                rcCallRaw(proc, "objc_getClass", [mem])
            }) else {
                return scriptError("target string allocation failed")
            }
            guard addr != 0 else { return scriptError("objc class not found: \(name)") }
            return scriptJSON(["ok": true, "addr": scriptHex(addr)])
        }
    }

    private func scriptRCSelAddr(_ process: String, _ name: String) -> String {
        guard !name.isEmpty else { return scriptError("empty selector name") }
        return scriptWithRCOp(process) { proc in
            guard let addr = rcWithTargetString(proc, name, { mem in
                rcCallRaw(proc, "sel_registerName", [mem])
            }) else {
                return scriptError("target string allocation failed")
            }
            guard addr != 0 else { return scriptError("selector registration failed: \(name)") }
            return scriptJSON(["ok": true, "addr": scriptHex(addr)])
        }
    }

    private func scriptKRead(_ addrStr: String, _ width: Int) -> String {
        guard let a = scriptParseU64(addrStr) else { return scriptError("invalid address") }
        switch width {
        case 64: return scriptJSON(["ok": true, "value": scriptHex(ds_kread64(a))])
        case 32: return scriptJSON(["ok": true, "value": scriptHex(UInt64(ds_kread32(a)))])
        case 16: return scriptJSON(["ok": true, "value": scriptHex(UInt64(ds_kread16(a)))])
        default: return scriptJSON(["ok": true, "value": scriptHex(UInt64(ds_kread8(a)))])
        }
    }

    private func scriptKWrite(_ addrStr: String, _ valStr: String, _ width: Int) -> String {
        guard let a = scriptParseU64(addrStr) else { return scriptError("invalid address") }
        guard let v = scriptParseU64(valStr) else { return scriptError("invalid value") }
        switch width {
        case 64:
            let ok = ds_kwrite64_checked(a, v)
            return scriptJSON(["ok": ok, "written": ok])
        case 32:
            ds_kwrite32(a, UInt32(truncatingIfNeeded: v))
            return scriptJSON(["ok": true, "written": true])
        case 16:
            ds_kwrite16(a, UInt16(truncatingIfNeeded: v))
            return scriptJSON(["ok": true, "written": true])
        default:
            ds_kwrite8(a, UInt8(truncatingIfNeeded: v))
            return scriptJSON(["ok": true, "written": true])
        }
    }

    private func scriptKReadBuf(_ addrStr: String, _ sizeStr: String) -> String {
        guard let a = scriptParseU64(addrStr) else { return scriptError("invalid address") }
        guard let n64 = scriptParseU64(sizeStr), n64 > 0,
              n64 <= UInt64(USBDebugLimits.maxKernelBufferBytes) else {
            return scriptError("invalid size")
        }
        let n = Int(n64)
        var data = Data(count: n)
        data.withUnsafeMutableBytes { raw in
            ds_kreadbuf(a, raw.baseAddress, n64)
        }
        return scriptJSON(["ok": true, "data": data.base64EncodedString()])
    }

    private func scriptKWriteBuf(_ addrStr: String, _ b64: String) -> String {
        guard let a = scriptParseU64(addrStr) else { return scriptError("invalid address") }
        guard let data = Data(base64Encoded: b64) else { return scriptError("invalid base64") }
        data.withUnsafeBytes { raw in
            ds_kwritebuf(a, raw.baseAddress, UInt64(data.count))
        }
        return scriptJSON(["ok": true, "written": data.count])
    }

    private func scriptCallAddr(_ addrStr: String, _ argsJSON: String) -> String {
        guard let a = scriptParseU64(addrStr), a != 0 else { return scriptError("invalid address") }
        guard let args = scriptParseArgs(argsJSON), args.count <= USBDebugLimits.maxScriptArgs else {
            return scriptError("invalid args")
        }
        var padded = args
        while padded.count < 8 { padded.append(0) }
        let fn = unsafeBitCast(UInt(truncatingIfNeeded: a), to: USBNativeFn8.self)
        let ret = fn(padded[0], padded[1], padded[2], padded[3], padded[4], padded[5], padded[6], padded[7])
        return scriptJSON(["ok": true, "result": scriptHex(ret)])
    }

    private func scriptDlsym(_ name: String, signed: Bool = false) -> String {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let p = dlsym(rtldDefault, name) else { return scriptError("symbol not found: \(name)") }
        let raw = UInt64(UInt(bitPattern: p))
        let out = signed ? raw : lara_profile_preserve_ptr(raw)
        return scriptJSON(["ok": true, "addr": scriptHex(out)])
    }

    private func scriptStripPtr(_ ptrStr: String) -> String {
        guard let raw = scriptParseU64(ptrStr) else { return scriptError("invalid pointer") }
        return scriptJSON(["ok": true, "addr": scriptHex(lara_profile_preserve_ptr(raw))])
    }

    private func scriptCallNative(_ name: String, _ argsJSON: String) -> String {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let p = dlsym(rtldDefault, name) else { return scriptError("symbol not found: \(name)") }
        // Keep the raw (PAC-signed) host pointer for the swift function-pointer call.
        return scriptCallAddr(scriptHex(UInt64(UInt(bitPattern: p))), argsJSON)
    }

    private func scriptCmd(_ action: String, _ paramsJSON: String) -> String {
        let obj = (try? JSONSerialization.jsonObject(with: Data(paramsJSON.utf8), options: [])) as? [String: Any] ?? [:]
        return scriptResponse(runCommand(action, obj: obj))
    }

    private func scriptToolkit() -> String? {
        guard let url = Bundle.main.url(forResource: USBDebugPaths.toolkitResourceName,
                                        withExtension: USBDebugPaths.toolkitResourceExtension) else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func scriptPrelude() -> String {
        USBDebugScriptPrelude.source
    }

    private func jsBlock0(_ block: @escaping @convention(block) () -> String) -> AnyObject {
        unsafeBitCast(block, to: AnyObject.self)
    }

    private func jsBlock1(_ block: @escaping @convention(block) (String) -> String) -> AnyObject {
        unsafeBitCast(block, to: AnyObject.self)
    }

    private func jsBlock2(_ block: @escaping @convention(block) (String, String) -> String) -> AnyObject {
        unsafeBitCast(block, to: AnyObject.self)
    }

    private func jsBlock3(_ block: @escaping @convention(block) (String, String, String) -> String) -> AnyObject {
        unsafeBitCast(block, to: AnyObject.self)
    }

    private func scriptBindings() -> [String: AnyObject] {
        [
            // Filesystem and plists
            "__readB64": jsBlock1 { [weak self] p in self?.scriptReadB64(p) ?? scriptError("gone") },
            "__readText": jsBlock1 { [weak self] p in self?.scriptReadText(p) ?? scriptError("gone") },
            "__writeB64": jsBlock2 { [weak self] p, b in self?.scriptWriteB64(p, b) ?? scriptError("gone") },
            "__writeText": jsBlock2 { [weak self] p, t in self?.scriptWriteText(p, t) ?? scriptError("gone") },
            "__plistRead": jsBlock1 { [weak self] p in self?.scriptPlistRead(p) ?? scriptError("gone") },
            "__plistSetJson": jsBlock3 { [weak self] p, k, v in self?.scriptPlistSetJSON(p, k, v) ?? scriptError("gone") },
            "__plistRemove": jsBlock2 { [weak self] p, k in self?.scriptPlistRemove(p, k) ?? scriptError("gone") },
            "__plistWriteJson": jsBlock2 { [weak self] p, v in self?.scriptPlistWriteJSON(p, v) ?? scriptError("gone") },
            "__listdir": jsBlock2 { [weak self] p, l in self?.scriptListdir(p, l) ?? scriptError("gone") },
            "__stat": jsBlock1 { [weak self] p in self?.scriptStat(p) ?? scriptError("gone") },
            "__diag": jsBlock0 { [weak self] in
                guard let self else { return scriptError("gone") }
                return self.scriptResponse(self.diagResponse())
            },
            "__backups": jsBlock0 { [weak self] in
                guard let self else { return scriptError("gone") }
                return self.scriptResponse(self.backupsResponse())
            },
            "__procExists": jsBlock1 { [weak self] n in
                scriptJSON(["ok": true, "exists": self?.processExists(n) ?? false])
            },
            "__procList": jsBlock1 { [weak self] s in self?.scriptProcList(s) ?? scriptError("gone") },
            "__pidOf": jsBlock1 { [weak self] n in self?.scriptPidOf(n) ?? scriptError("gone") },
            "__home": jsBlock0 { scriptJSON(["ok": true, "path": NSHomeDirectory()]) },
            "__fileExists": jsBlock1 { [weak self] p in self?.scriptFileExists(p) ?? scriptError("gone") },
            "__mkdir": jsBlock1 { [weak self] p in self?.scriptMkdir(p) ?? scriptError("gone") },
            "__remove": jsBlock1 { [weak self] p in self?.scriptRemove(p) ?? scriptError("gone") },
            "__rename": jsBlock2 { [weak self] a, b in self?.scriptRename(a, b) ?? scriptError("gone") },
            "__copy": jsBlock2 { [weak self] a, b in self?.scriptCopy(a, b) ?? scriptError("gone") },
            // Kernel and host helpers
            "__kernelBase": jsBlock0 { [weak self] in self?.scriptKernelBase() ?? scriptError("gone") },
            "__ownProc": jsBlock0 { [weak self] in self?.scriptOwnProcTask() ?? scriptError("gone") },
            "__sharedSlideInfo": jsBlock1 { [weak self] p in self?.scriptSharedSlideInfo(p) ?? scriptError("gone") },
            "__wake": jsBlock1 { svc in
                svc.withCString { lara_usdbg_xpc_wake($0) }
                return scriptJSON(["ok": true])
            },
            "__notify": jsBlock1 { n in
                n.withCString { lara_usdbg_notify_post($0) }
                return scriptJSON(["ok": true])
            },
            "__b64enc": jsBlock1 { s in Data(s.utf8).base64EncodedString() },
            "__b64dec": jsBlock1 { b in
                guard let d = Data(base64Encoded: b) else { return "" }
                return String(data: d, encoding: .utf8) ?? ""
            },
            "__cmd": jsBlock2 { [weak self] a, p in self?.scriptCmd(a, p) ?? scriptError("gone") },
            // RemoteCall (target process) helpers
            "__rcInitSpringboard": jsBlock0 { [weak self] in self?.scriptRCInitSpringboard() ?? scriptError("gone") },
            "__rcInitDaemon": jsBlock0 { [weak self] in self?.scriptRCInitDaemon() ?? scriptError("gone") },
            "__rcInitProcess": jsBlock3 { [weak self] p, s, f in self?.scriptRCInitProcess(p, s, f) ?? scriptError("gone") },
            "__rcReadB64": jsBlock3 { [weak self] p, path, m in self?.scriptRCReadB64(p, path, m) ?? scriptError("gone") },
            "__rcWriteB64": jsBlock3 { [weak self] p, path, b in self?.scriptRCWriteB64(p, path, b) ?? scriptError("gone") },
            "__rcDelete": jsBlock2 { [weak self] p, path in self?.scriptRCFsOp(p, path, "unlink") ?? scriptError("gone") },
            "__rcMkdir": jsBlock2 { [weak self] p, path in self?.scriptRCFsOp(p, path, "mkdir") ?? scriptError("gone") },
            "__rcCall": jsBlock3 { [weak self] p, sym, a in self?.scriptRCCall(p, sym, a) ?? scriptError("gone") },
            "__rcPid": jsBlock1 { [weak self] p in self?.scriptRCPid(p) ?? scriptError("gone") },
            "__rcMemRead": jsBlock3 { [weak self] p, ptr, sz in self?.scriptRCMemRead(p, ptr, sz) ?? scriptError("gone") },
            "__rcMemWrite": jsBlock3 { [weak self] p, ptr, b in self?.scriptRCMemWrite(p, ptr, b) ?? scriptError("gone") },
            "__rcAlloc": jsBlock2 { [weak self] p, sz in self?.scriptRCAlloc(p, sz) ?? scriptError("gone") },
            "__rcAllocString": jsBlock2 { [weak self] p, s in self?.scriptRCAllocString(p, s) ?? scriptError("gone") },
            "__rcFree": jsBlock2 { [weak self] p, ptr in self?.scriptRCFree(p, ptr) ?? scriptError("gone") },
            "__rcDlsym": jsBlock2 { [weak self] p, sym in self?.scriptRCDlsym(p, sym) ?? scriptError("gone") },
            "__rcCallAddr": jsBlock3 { [weak self] p, addr, a in self?.scriptRCCallAddr(p, addr, a) ?? scriptError("gone") },
            "__rcFileExists": jsBlock2 { [weak self] p, path in self?.scriptRCFileExists(p, path) ?? scriptError("gone") },
            "__rcFileSize": jsBlock2 { [weak self] p, path in self?.scriptRCFileSize(p, path) ?? scriptError("gone") },
            "__rcClassAddr": jsBlock2 { [weak self] p, name in self?.scriptRCClassAddr(p, name) ?? scriptError("gone") },
            "__rcSelAddr": jsBlock2 { [weak self] p, name in self?.scriptRCSelAddr(p, name) ?? scriptError("gone") },
            "__rcDestroy": jsBlock0 { [weak self] in self?.scriptRCDestroy() ?? scriptError("gone") },
            // Kernel R/W
            "__kread64": jsBlock1 { [weak self] a in self?.scriptKRead(a, 64) ?? scriptError("gone") },
            "__kread32": jsBlock1 { [weak self] a in self?.scriptKRead(a, 32) ?? scriptError("gone") },
            "__kread16": jsBlock1 { [weak self] a in self?.scriptKRead(a, 16) ?? scriptError("gone") },
            "__kread8": jsBlock1 { [weak self] a in self?.scriptKRead(a, 8) ?? scriptError("gone") },
            "__kwrite64": jsBlock2 { [weak self] a, v in self?.scriptKWrite(a, v, 64) ?? scriptError("gone") },
            "__kwrite32": jsBlock2 { [weak self] a, v in self?.scriptKWrite(a, v, 32) ?? scriptError("gone") },
            "__kwrite16": jsBlock2 { [weak self] a, v in self?.scriptKWrite(a, v, 16) ?? scriptError("gone") },
            "__kwrite8": jsBlock2 { [weak self] a, v in self?.scriptKWrite(a, v, 8) ?? scriptError("gone") },
            "__kreadBuf": jsBlock2 { [weak self] a, n in self?.scriptKReadBuf(a, n) ?? scriptError("gone") },
            "__kwriteBuf": jsBlock2 { [weak self] a, b in self?.scriptKWriteBuf(a, b) ?? scriptError("gone") },
            // Host native calls / memory
            "__dlsym": jsBlock1 { [weak self] n in self?.scriptDlsym(n, signed: false) ?? scriptError("gone") },
            "__dlsymSigned": jsBlock1 { [weak self] n in self?.scriptDlsym(n, signed: true) ?? scriptError("gone") },
            "__stripPtr": jsBlock1 { [weak self] p in self?.scriptStripPtr(p) ?? scriptError("gone") },
            "__callAddr": jsBlock2 { [weak self] a, ar in self?.scriptCallAddr(a, ar) ?? scriptError("gone") },
            "__callNative": jsBlock2 { [weak self] n, ar in self?.scriptCallNative(n, ar) ?? scriptError("gone") },
            "__alloc": jsBlock1 { s in
                guard let n = UInt64(s), n > 0, n <= UInt64(USBDebugLimits.maxHostAllocBytes) else {
                    return scriptError("invalid size")
                }
                guard let p = malloc(Int(n)) else { return scriptError("malloc failed") }
                return scriptJSON(["ok": true, "ptr": scriptHex(UInt64(UInt(bitPattern: p)))])
            },
            "__allocString": jsBlock1 { s in
                guard let p = strdup(s) else { return scriptError("strdup failed") }
                return scriptJSON(["ok": true, "ptr": scriptHex(UInt64(UInt(bitPattern: p)))])
            },
            "__free": jsBlock1 { p in
                if let a = scriptParseU64(p), let raw = UnsafeMutableRawPointer(bitPattern: UInt(a)) {
                    free(raw)
                    return scriptJSON(["ok": true])
                }
                return scriptError("invalid pointer")
            },
            "__memRead": jsBlock2 { p, nStr in
                guard let a = scriptParseU64(p) else { return scriptError("invalid pointer") }
                guard let n = Int(nStr), n > 0, n <= USBDebugLimits.maxMemoryTransferBytes else {
                    return scriptError("invalid size")
                }
                var data = Data(count: n)
                let ok = data.withUnsafeMutableBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    return lara_usdbg_safe_mem_read(a, base, UInt64(n))
                }
                guard ok else { return scriptError("memory read failed (unmapped or unreadable)") }
                return scriptJSON(["ok": true, "data": data.base64EncodedString()])
            },
            "__memWrite": jsBlock2 { p, b64 in
                guard let a = scriptParseU64(p) else { return scriptError("invalid pointer") }
                guard let d = Data(base64Encoded: b64) else { return scriptError("invalid base64") }
                var ok = true
                d.withUnsafeBytes { buf in
                    if let base = buf.baseAddress, d.count > 0 {
                        ok = lara_usdbg_safe_mem_write(a, base, UInt64(d.count))
                    }
                }
                guard ok else { return scriptError("memory write failed (unmapped or unwritable)") }
                return scriptJSON(["ok": true, "written": d.count])
            },
            "__sleep": jsBlock1 { msStr in
                let ms = min(max(UInt64(msStr) ?? 0, 0), USBDebugLimits.maxScriptSleepMillis)
                usleep(useconds_t(ms * 1000))
                return scriptJSON(["ok": true])
            },
        ]
    }

    private func runScript(_ code: String, timeout: Double = USBDebugLimits.scriptDefaultTimeout,
                           keepRC: Bool = false) -> Response {
        scriptLock.lock()
        defer {
            if !keepRC { destroyDaemonSessionsSerialized() }
            scriptLock.unlock()
        }
        guard let ctx = JSContext() else {
            return .json(500, "Error", ["ok": false, "error": "failed to create JSContext"])
        }
        lara_usdbg_js_set_timeout(Unmanaged.passUnretained(ctx).toOpaque(), timeout)
        for (name, block) in scriptBindings() {
            ctx.setObject(block, forKeyedSubscript: name as NSString)
        }

        _ = ctx.evaluateScript(scriptPrelude())
        if let ex = ctx.exception {
            return .json(500, "Error", ["ok": false, "error": "prelude: \(ex.toString() ?? "exception")"])
        }
        if let toolkit = scriptToolkit() {
            _ = ctx.evaluateScript(toolkit)
            if let ex = ctx.exception {
                return .json(500, "Error", ["ok": false, "error": "toolkit: \(ex.toString() ?? "exception")"])
            }
        }
        var result = "undefined"
        if let val = ctx.evaluateScript(code), !val.isUndefined, !val.isNull {
            result = val.toString() ?? "undefined"
        }
        let logs = (ctx.objectForKeyedSubscript("__logs")?.toArray() ?? []).map { String(describing: $0) }
        if let ex = ctx.exception {
            return .json(500, "Error", ["ok": false, "error": ex.toString() ?? "exception", "logs": logs])
        }
        return .json(200, "OK", ["ok": true, "result": result, "logs": logs])
    }
}
