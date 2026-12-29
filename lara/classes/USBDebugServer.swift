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

    static let defaultPort: UInt16 = 4712
    static let tokenKey = "lara.usbdebug.token"
    static let portKey = "lara.usbdebug.port"
    static let lanKey = "lara.usbdebug.lan"
    static let mutateKey = "lara.usbdebug.mutateAllowed"
    static let confirmTTL: TimeInterval = 120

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

    private static let maxHeaderBytes = 65_536
    private static let maxBodyBytes = 64 * 1024 * 1024
    private static let maxRPCBodyBytes = 1024 * 1024
    private static let maxLogLines = 10_000

    struct PendingConfirm {
        let token: String
        let digest: String
        let danger: String
        let warning: String
        let expires: Date
    }

    static func mutationsAllowed() -> Bool {
        UserDefaults.standard.bool(forKey: mutateKey)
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

    private func destroyDaemonSession() {
        rcSessionLock.lock()
        let proc = rcDaemonProc
        rcDaemonProc = nil
        let extras = Array(rcExtraSessions.values)
        rcExtraSessions.removeAll()
        rcSessionLock.unlock()
        let all = ([proc] + extras).compactMap { $0 }
        if !all.isEmpty {
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self else {
                    for p in all { p.destroy() }
                    return
                }
                self.rcOpLock.lock()
                defer { self.rcOpLock.unlock() }
                for p in all { p.destroy() }
                print("[usbdebug] destroyed \(all.count) daemon RC session(s) on background/stop")
            }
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
        if let existing = defaults.string(forKey: tokenKey), !existing.isEmpty {
            return existing
        }
        guard let token = randomHex(24) else {
            print("[usbdebug] SecRandomCopyBytes failed; refusing to generate an auth token")
            return ""
        }
        defaults.set(token, forKey: tokenKey)
        return token
    }

    static func regenerateToken() -> String {
        guard let token = randomHex(24) else {
            print("[usbdebug] SecRandomCopyBytes failed; keeping existing auth token")
            return UserDefaults.standard.string(forKey: tokenKey) ?? ""
        }
        UserDefaults.standard.set(token, forKey: tokenKey)
        return token
    }

    static func configuredPort() -> UInt16 {
        let raw = UserDefaults.standard.integer(forKey: portKey)
        return raw > 0 && raw <= 65535 ? UInt16(raw) : defaultPort
    }

    static func allowLAN() -> Bool {
        UserDefaults.standard.bool(forKey: lanKey)
    }

    func start(owner: String = "user") {
        queue.async { self.startLocked(owner: owner) }
    }

    func stop(owner: String = "user") {
        queue.async { self.stopLocked(owner: owner) }
    }

    func destroyDaemonSessionsNow() {
        queue.async { self.destroyDaemonSession() }
    }

    private func startLocked(owner: String) {
        activeOwners.insert(owner)
        setDaemonOwned(activeOwners.contains("daemon"))
        if listener != nil { return }
        let port = NWEndpoint.Port(rawValue: USBDebugServer.configuredPort()) ?? 4712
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
        setDaemonOwned(activeOwners.contains("daemon"))
        guard activeOwners.isEmpty else { return }
        listener?.cancel()
        listener = nil
        setRunningState(false)
        setLastError(nil)
        destroyDaemonSession()
    }

    private func handle(_ connection: NWConnection) {
        if activeConnections.count >= 64 {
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

    private func receive(on connection: NWConnection, state: ConnectionState) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if let data = data, !data.isEmpty {
                state.buffer.append(data)
                if let headerEnd = state.buffer.range(of: Data("\r\n\r\n".utf8)) {
                    if headerEnd.lowerBound > USBDebugServer.maxHeaderBytes {
                        self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                        return
                    }
                } else if state.buffer.count > USBDebugServer.maxHeaderBytes {
                    self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                    return
                }
                if state.buffer.count > USBDebugServer.maxHeaderBytes + USBDebugServer.maxBodyBytes + 4 {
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
    }

    private func parseRequest(_ buffer: Data) -> ParseResult {
        guard let headerEnd = buffer.range(of: Data("\r\n\r\n".utf8)) else { return .incomplete }
        if headerEnd.lowerBound > USBDebugServer.maxHeaderBytes {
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
        let bodyCap = targetPath == "/v1/rpc" ? USBDebugServer.maxRPCBodyBytes : USBDebugServer.maxBodyBytes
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
                return Response(status: status, reason: reason, contentType: "application/json",
                                body: data, extraHeaders: headers)
            } catch {
                print("[usbdebug] response JSON serialization failed: \(error)")
                let fallback = Data("{\"error\":\"response serialization failed\"}".utf8)
                return Response(status: 500, reason: "Internal Server Error",
                                contentType: "application/json", body: fallback, extraHeaders: headers)
            }
        }

        static func text(_ status: Int, _ reason: String, _ message: String,
                         headers: [String: String] = [:]) -> Response {
            Response(status: status, reason: reason, contentType: "text/plain; charset=utf-8",
                     body: Data(message.utf8), extraHeaders: headers)
        }

        static func bytes(_ data: Data, headers: [String: String] = [:]) -> Response {
            Response(status: 200, reason: "OK", contentType: "application/octet-stream",
                     body: data, extraHeaders: headers)
        }
    }

    private func authorized(_ req: Request) -> Bool {
        guard let supplied = req.headers["x-lara-token"], !supplied.isEmpty else { return false }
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

    private func route(_ req: Request) -> Response {
        guard authorized(req) else {
            return .text(401, "Unauthorized", "Missing or invalid X-Lara-Token. Check Settings → USB / Remote Debug.")
        }

        let url = URL(string: req.target) ?? URL(fileURLWithPath: "/")
        let path = url.path
        let query = queryItems(url)

        // Every mutating operation is gated: (1) explicit opt-in in Settings,
        // (2) preview-only by default, (3) exact-payload confirmation token within 120s.
        if let danger = dangerInfo(req, path, query) {
            guard USBDebugServer.mutationsAllowed() else {
                return .text(403, "Forbidden",
                    "DANGER: dangerous writes are DISABLED. Enable 'Allow Dangerous Writes' in lara-f2 Settings → USB / Remote Debug first.\n"
                    + "No changes were made.\n\(danger.warning)\n")
            }
            if query["confirm"] != "1" {
                return prepareConfirmation(req, level: danger.level, warning: danger.warning)
            }
            let (ok, errResponse) = consumeConfirmation(req, confirmToken: req.headers["x-lara-confirm-token"] ?? "")
            if !ok { return errResponse! }
            print("[usbdebug] CONFIRMED \(danger.level): \(req.method) \(path)")
        }

        let sensitiveWarning = sensitiveReadWarning(query["path"])
        let readHeaders = sensitiveWarning.map { ["X-Lara-Danger": $0] } ?? [:]

        switch (req.method, path) {
        case ("GET", "/v1/status"):
            return .json(200, "OK", v1StatusObject())

        case ("GET", "/v1/capabilities"):
            return .json(200, "OK", v1CapabilitiesObject())

        case ("POST", "/v1/rpc"):
            return handleV1RPC(req)

        case ("GET", "/status"):
            let snap = mgrSnapshot()
            return .json(200, "OK", [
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
                "rcDaemonAlive": rcSession(process: "remotemanagementd") != nil,
                "daemon": LaraDaemon.shared.status(),
                "uiAutomation": lara_automation_is_available(),
                "uiAutomationStatus": automationStatusObject(),
                "uiSession": UIAutomationSessionManager.shared.statusObject(),
            ])

        case ("GET", "/danger"):
            return .json(200, "OK", [
                "level": "CRITICAL",
                "banner": "DANGER: this bridge can read and overwrite system files through kernel VFS primitives. A wrong path or value can boot-loop the device or erase data. Use only on a device you own, inspect previews, and verify after every write.",
                "mutationsAllowed": USBDebugServer.mutationsAllowed(),
                "requiredFlow": [
                    "1. Call any mutating endpoint WITHOUT ?confirm=1 to receive a 409 preview with danger warning, SHA-256 digest, and short-lived confirmToken.",
                    "2. Re-read/diff the target and verify the warning and digest.",
                    "3. Repeat the EXACT same request with ?confirm=1 and header X-Lara-Confirm-Token: <token> within 120 seconds.",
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
            ])

        case ("GET", "/logs"):
            let n: Int
            if let rawLines = query["lines"] {
                guard let parsed = Int(rawLines), parsed >= 0, parsed <= USBDebugServer.maxLogLines else {
                    return .text(400, "Bad Request", "lines must be an integer 0...\(USBDebugServer.maxLogLines)")
                }
                n = parsed
            } else {
                n = 200
            }
            let all = logSnapshot()
            let tail = Array(all.suffix(max(0, min(n, all.count))))
            return .text(200, "OK", tail.joined(separator: "\n") + "\n")

        case ("GET", "/listdir"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let rawLimit = Int(query["limit"] ?? "1000") ?? 1000
            let limit = min(max(rawLimit, 1), 10000)
            return handleListDir(target, limit: limit, headers: readHeaders)

        case ("GET", "/stat"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            return handleStat(target, headers: readHeaders)

        case ("GET", "/diag"):
            return diagResponse()

        case ("GET", "/tree"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let depth = min(max(Int(query["depth"] ?? "2") ?? 2, 0), 4)
            let maxEntries = min(max(Int(query["max"] ?? "1000") ?? 1000, 1), 10000)
            return handleTree(target, depth: depth, max: maxEntries, headers: readHeaders)

        case ("GET", "/backups"):
            return backupsResponse()

        case ("GET", "/rc/file"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let procName = query["process"] ?? "remotemanagementd"
            guard procName == "remotemanagementd" || procName == "SpringBoard" else {
                return .text(400, "Bad Request", "process must be remotemanagementd or SpringBoard")
            }
            let maxBytes = min(max(Int(query["max"] ?? "16777216") ?? 16777216, 1), 67108864)
            var headers = readHeaders
            headers["X-Lara-Danger"] = "CRITICAL: intrusive RemoteCall read executed inside \(procName); a synthetic thread is parked in the target for the session"
            return handleRCRead(procName, target, maxBytes: maxBytes, headers: headers)

        case ("PUT", "/rc/file"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let procName = query["process"] ?? "remotemanagementd"
            guard procName == "remotemanagementd" || procName == "SpringBoard" else {
                return .text(400, "Bad Request", "process must be remotemanagementd or SpringBoard")
            }
            guard req.body.count <= 67108864 else {
                return .text(413, "Payload Too Large", "RC write capped at 64 MiB")
            }
            return handleRCWrite(procName, target, req.body)

        case ("POST", "/rc/delete"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let procName = query["process"] ?? "remotemanagementd"
            guard procName == "remotemanagementd" || procName == "SpringBoard" else {
                return .text(400, "Bad Request", "process must be remotemanagementd or SpringBoard")
            }
            return handleRCFsOp(procName, target, op: "unlink")

        case ("POST", "/rc/mkdir"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let procName = query["process"] ?? "remotemanagementd"
            guard procName == "remotemanagementd" || procName == "SpringBoard" else {
                return .text(400, "Bad Request", "process must be remotemanagementd or SpringBoard")
            }
            return handleRCFsOp(procName, target, op: "mkdir")

        case ("GET", "/file"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            if query["offset"] != nil || query["length"] != nil {
                let off = Int64(query["offset"] ?? "0") ?? 0
                let len = Int64(query["length"] ?? "0") ?? 0
                guard off >= 0, len > 0, len <= 67108864 else {
                    return .text(400, "Bad Request", "Invalid offset/length (length cap 64 MiB)")
                }
                switch readFileRange(target, offset: off, length: len) {
                case .success(let data): return .bytes(data, headers: readHeaders)
                case .failure(let err): return .text(err.status, err.reason, err.message)
                }
            }
            switch readFile(target) {
            case .success(let data): return .bytes(data, headers: readHeaders)
            case .failure(let err): return .text(err.status, err.reason, err.message)
            }

        case ("PUT", "/file"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            switch writeFile(target, req.body) {
            case .success: return .text(200, "OK", "DANGER COMPLETED: wrote \(req.body.count) bytes to \(target)\n")
            case .failure(let err): return .text(err.status, err.reason, err.message)
            }

        case ("GET", "/plist"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            switch readPlist(target) {
            case .success(let obj):
                if JSONSerialization.isValidJSONObject(obj),
                   let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) {
                    return Response(status: 200, reason: "OK", contentType: "application/json",
                                    body: data, extraHeaders: readHeaders)
                }
                return .text(200, "OK", String(describing: obj), headers: readHeaders)
            case .failure(let err): return .text(err.status, err.reason, err.message)
            }

        case ("POST", "/plist"):
            guard let target = query["path"], isValidPath(target) else {
                return .text(400, "Bad Request", "Missing or invalid ?path=")
            }
            let op = query["op"] ?? "set"
            let keyPath = query["key"] ?? ""
            guard !keyPath.isEmpty else {
                return .text(400, "Bad Request", "Missing ?key=")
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
            case .success: return .text(200, "OK", "DANGER COMPLETED: \(op) \(keyPath) in \(target)\n")
            case .failure(let err): return .text(err.status, err.reason, err.message)
            }

        case ("POST", "/script"):
            var source: String? = nil
            if let scriptPath = query["path"], !scriptPath.isEmpty {
                guard isValidPath(scriptPath) else {
                    return .text(400, "Bad Request", "Invalid ?path=")
                }
                switch readFile(scriptPath) {
                case .success(let data):
                    source = String(data: data, encoding: .utf8)
                case .failure(let err):
                    return .text(err.status, err.reason, err.message)
                }
            } else {
                source = String(data: req.body, encoding: .utf8)
            }
            guard let code = source, !code.isEmpty else {
                return .text(400, "Bad Request", "Empty script (supply JS body or ?path=)")
            }
            let rawTimeout = Double(query["timeout"] ?? "120") ?? 120
            let timeout = rawTimeout.isFinite ? min(max(rawTimeout, 1), 600) : 120
            let keepRC = (query["keeprc"] == "1" || query["keeprc"] == "true")
            return runScript(code, timeout: timeout, keepRC: keepRC)

        case ("POST", "/cmd"):
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let action = obj["action"] as? String else {
                return .text(400, "Bad Request", "Expected JSON {\"action\": \"...\"}")
            }
            let resp = runCommand(action, obj: obj)
            return Response(status: resp.status, reason: resp.reason, contentType: resp.contentType,
                            body: resp.body, extraHeaders: resp.extraHeaders)

        default:
            return .text(404, "Not Found", "Unknown endpoint \(req.method) \(path)\n")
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
            let procName = query["process"] ?? "remotemanagementd"
            return ("CRITICAL", "DANGER: RemoteCall write of \(req.body.count) bytes to \(target) executed inside \(procName). The original is read back and backed up to Documents/USBDebugBackups/ first, and the result is read back and hash-verified. Writing a live SQLite/WAL database this way can corrupt it — read it via /rc/file first and prefer Settings-UI flips for configuration.")
        case ("POST", "/rc/delete"):
            let target = query["path"] ?? "(unknown)"
            let procName = query["process"] ?? "remotemanagementd"
            return ("CRITICAL", "DANGER: RemoteCall unlink of \(target) executed inside \(procName). Irreversible in-place deletion in the target's context.")
        case ("POST", "/rc/mkdir"):
            let target = query["path"] ?? "(unknown)"
            let procName = query["process"] ?? "remotemanagementd"
            return ("CRITICAL", "DANGER: RemoteCall mkdir of \(target) (0755) executed inside \(procName).")
        default:
            return nil
        }
    }

    private func sensitiveReadWarning(_ target: String?) -> String? {
        guard let target = target else { return nil }
        let markers = ["disabled.plist", "EffectiveUserSettings", "ConfigurationProfiles",
                       "RMAdminStore", "ManagedSettings", "ScreenTimeAgent", "CloudConfigurationDetails"]
        guard markers.contains(where: { target.contains($0) }) else { return nil }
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
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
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
        guard let confirmToken = USBDebugServer.randomHex(16) else {
            print("[usbdebug] SecRandomCopyBytes failed; refusing to create confirmation token")
            return .text(500, "Internal Server Error", "Could not generate a confirmation token; nothing was executed.")
        }
        confirmLock.lock()
        let now = Date()
        pendingConfirms = pendingConfirms.filter { $0.value.expires > now }
        pendingConfirms[confirmToken] = PendingConfirm(
            token: confirmToken, digest: digest, danger: level, warning: warning,
            expires: now.addingTimeInterval(USBDebugServer.confirmTTL))
        confirmLock.unlock()
        // Query values can contain plist values or sensitive paths; log only names + digest.
        print("[usbdebug] PREVIEW ONLY (\(level)) \(req.method) \(redactedTarget(req.target)) digest=\(digest)")
        return .json(409, "Confirmation Required", [
            "requiresConfirmation": true,
            "danger": level,
            "warning": warning,
            "digest": digest,
            "confirmToken": confirmToken,
            "expiresInSeconds": Int(USBDebugServer.confirmTTL),
            "howToConfirm": "Repeat the EXACT same request with ?confirm=1 and header X-Lara-Confirm-Token: \(confirmToken). NO CHANGES WERE MADE.",
        ], headers: ["X-Lara-Danger": "\(level): preview only, no changes made"])
    }

    private func consumeConfirmation(_ req: Request, confirmToken: String) -> (Bool, Response?) {
        confirmLock.lock()
        defer { confirmLock.unlock() }
        guard let pending = pendingConfirms[confirmToken] else {
            return (false, .text(409, "Confirmation Required",
                "DANGER: missing or unknown confirmation token. Nothing was executed. Re-run without confirm to get a fresh preview."))
        }
        guard pending.expires > Date() else {
            pendingConfirms.removeValue(forKey: confirmToken)
            return (false, .text(409, "Confirmation Required",
                "DANGER: confirmation expired. Nothing was executed. Re-run preview."))
        }
        guard pending.digest == requestDigest(req) else {
            pendingConfirms.removeValue(forKey: confirmToken)
            return (false, .text(409, "Confirmation Required",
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
    }

    private func appWritable(_ path: String) -> Bool {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].path
        let tmp = NSTemporaryDirectory()
        return path.hasPrefix(docs + "/") || path.hasPrefix(tmp)
    }

    private func readFile(_ path: String) -> Result<Data, FSError> {
        if appWritable(path) {
            do { return .success(try Data(contentsOf: URL(fileURLWithPath: path))) }
            catch { return .failure(.init(status: 404, reason: "Not Found", message: "\(error)")) }
        }
        guard vfs_isready() || laramgr.shared.sbxready else {
            return .failure(.init(status: 503, reason: "Service Unavailable",
                                  message: "VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready() {
            var result = Data()
            let chunkSize = 65536
            var offset: off_t = 0
            while true {
                var buf = [UInt8](repeating: 0, count: chunkSize)
                let n = vfs_read(path, &buf, chunkSize, offset)
                if n < 0 { break }
                if n == 0 { return .success(result) }
                result.append(buf, count: Int(n))
                if n < chunkSize { return .success(result) }
                offset += n
            }
        }
        do {
            return .success(try Data(contentsOf: URL(fileURLWithPath: path)))
        } catch {
            return .failure(.init(status: 403, reason: "Forbidden",
                                  message: "Cannot read \(path): \(error) (SBX escape may be needed)"))
        }
    }

    private func backup(_ path: String, original: Data) {
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("USBDebugBackups", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let name = (path as NSString).lastPathComponent
        let ms = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let suffix = USBDebugServer.randomHex(4) ?? UUID().uuidString.prefix(8)
        let dest = dir.appendingPathComponent("\(ms)_\(suffix)_\(name)")
        do {
            try original.write(to: dest)
            print("[usbdebug] backup -> \(dest.path)")
        } catch {
            print("[usbdebug] backup FAILED -> \(dest.path): \(error)")
        }
    }

    private func writeFile(_ path: String, _ data: Data) -> Result<Void, FSError> {
        if appWritable(path) {
            do {
                try data.write(to: URL(fileURLWithPath: path), options: .atomic)
                return .success(())
            } catch {
                return .failure(.init(status: 500, reason: "Error", message: "\(error)"))
            }
        }
        guard vfs_isready() else {
            return .failure(.init(status: 503, reason: "Service Unavailable",
                                  message: "VFS not ready. Run Exploit, then Initialize System first."))
        }
        guard case .success(let original) = readFile(path) else {
            return .failure(.init(status: 403, reason: "Forbidden", message: "Cannot read target before overwrite"))
        }
        guard data.count <= original.count else {
            return .failure(.init(status: 413, reason: "Payload Too Large",
                                  message: "vfs_overwritefile cannot grow a file (\(data.count) > \(original.count)). For plists use POST /plist, which pads and compacts automatically."))
        }
        backup(path, original: original)
        let tmp = NSTemporaryDirectory() + "lara_usb_\(UUID().uuidString).tmp"
        var padded = data
        // vfs_overwritefile zeroes the tail, so pad with newlines for plists/text to keep parsers happy
        if path.hasSuffix(".plist") {
            while padded.count < original.count { padded.append(0x0A) }
        }
        do { try padded.write(to: URL(fileURLWithPath: tmp)) }
        catch { return .failure(.init(status: 500, reason: "Error", message: "temp write failed: \(error)")) }
        let rc = vfs_overwritefile(path, tmp)
        try? FileManager.default.removeItem(atPath: tmp)
        guard rc == 0 else {
            return .failure(.init(status: 500, reason: "Error", message: "vfs_overwritefile returned \(rc)"))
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
                return .failure(.init(status: 422, reason: "Unprocessable Entity", message: "Not a plist: \(error)"))
            }
        }
    }

    private func mutatePlist(_ path: String, keyPath: String, op: String, value: Any?) -> Result<Void, FSError> {
        guard case .success(let rootAny) = readPlist(path) else {
            return .failure(.init(status: 422, reason: "Unprocessable Entity", message: "Cannot read plist \(path)"))
        }
        guard case .success(let original) = readFile(path) else {
            return .failure(.init(status: 422, reason: "Unprocessable Entity", message: "Cannot read raw bytes"))
        }
        let keys = keyPath.split(separator: ".").map(String.init)
        var container = rootAny as? NSMutableDictionary
        for key in keys.dropLast() {
            guard let next = container?[key] as? NSMutableDictionary else {
                return .failure(.init(status: 404, reason: "Not Found", message: "No dict at \(key) in \(keyPath)"))
            }
            container = next
        }
        guard let targetDict = container else {
            return .failure(.init(status: 404, reason: "Not Found", message: "Root is not a dictionary"))
        }
        let leaf = keys.last!
        if op == "remove" {
            targetDict.removeObject(forKey: leaf)
        } else if op == "set" {
            targetDict[leaf] = value ?? NSNull()
        } else {
            return .failure(.init(status: 400, reason: "Bad Request", message: "Unknown op \(op)"))
        }
        var out = try? PropertyListSerialization.data(fromPropertyList: rootAny,
                                                      format: .xml, options: 0)
        if out == nil || out!.count > original.count {
            out = try? PropertyListSerialization.data(fromPropertyList: rootAny,
                                                      format: .binary, options: 0)
        }
        guard let finalData = out, finalData.count <= original.count else {
            return .failure(.init(status: 413, reason: "Payload Too Large",
                                  message: "Edited plist exceeds original size; cannot overwrite in place."))
        }
        var padded = finalData
        while padded.count < original.count { padded.append(0x0A) }
        return writeFile(path, padded)
    }

    // MARK: - Kernel namecache listing / stat (read-only, no open())

    private func vfsEntriesJSON(_ entries: UnsafeMutablePointer<vfs_entry_t>,
                                _ count: Int32, _ limit: Int) -> [[String: Any]] {
        let kinds: [Int: String] = [0: "unknown", 1: "fifo", 2: "char", 4: "dir",
                                   6: "block", 8: "file", 10: "symlink", 12: "socket"]
        var out: [[String: Any]] = []
        let n = min(Int(count), limit)
        for i in 0..<n {
            let e = entries[i]
            let name = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
            }
            let t = Int(e.d_type)
            out.append(["name": name, "type": t, "kind": kinds[t] ?? "unknown", "isDir": t == 4])
        }
        return out
    }

    private func handleListDir(_ target: String, limit: Int, headers: [String: String]) -> Response {
        guard vfs_isready() else {
            return .text(503, "Service Unavailable",
                         "VFS not ready. Run Exploit, then Initialize System first.")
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
                let kind = t == 10 ? "symlink" : (isDir ? "dir" : "file")
                out.append(["name": u.lastPathComponent, "type": t, "kind": kind, "isDir": isDir])
            }
            return .json(200, "OK", [
                "path": target,
                "count": urls.count,
                "truncated": urls.count > limit,
                "source": "sbx-contentsOfDirectory",
                "entries": out,
            ], headers: headers)
        }

        // 2) Kernel namecache listing by path (vfs_listdir / resolvepath).
        var ptr: UnsafeMutablePointer<vfs_entry_t>?
        var count: Int32 = 0
        var r = vfs_listdir(target, &ptr, &count)
        if r == 0, let entries = ptr {
            defer { vfs_freelisting(entries) }
            let out = vfsEntriesJSON(entries, count, limit)
            return .json(200, "OK", [
                "path": target,
                "count": Int(count),
                "truncated": Int(count) > limit,
                "source": "kernel-vfs_listdir",
                "entries": out,
            ], headers: headers)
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
                return .json(200, "OK", [
                    "path": target,
                    "count": Int(count),
                    "truncated": Int(count) > limit,
                    "source": "kernel-chdir-vnode",
                    "entries": out,
                ], headers: headers)
            }
        }

        return .text(404, "Not Found",
                     "listdir failed for \(target) (sbx contentsOfDirectory failed; vfs_listdir r=\(r))")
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

        return .json(200, "OK", info, headers: headers)
    }

    // MARK: - Range reads, diag, backups, tree

    private func readFileRange(_ path: String, offset: Int64, length: Int64) -> Result<Data, FSError> {
        if appWritable(path) {
            do {
                let d = try Data(contentsOf: URL(fileURLWithPath: path))
                if offset >= Int64(d.count) { return .success(Data()) }
                let end = min(Int64(d.count), offset + length)
                return .success(d.subdata(in: Int(offset)..<Int(end)))
            } catch {
                return .failure(.init(status: 404, reason: "Not Found", message: "\(error)"))
            }
        }
        guard vfs_isready() || laramgr.shared.sbxready else {
            return .failure(.init(status: 503, reason: "Service Unavailable",
                                  message: "VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready() {
            var result = Data()
            var remaining = length
            var cur = offset
            while remaining > 0 {
                let want = Int(min(Int64(65536), remaining))
                var buf = [UInt8](repeating: 0, count: want)
                let n = vfs_read(path, &buf, want, off_t(cur))
                if n < 0 { break }
                if n == 0 { return .success(result) }
                result.append(buf, count: Int(n))
                cur += n
                remaining -= n
                if n < Int64(want) { return .success(result) }
            }
            if !result.isEmpty { return .success(result) }
        }
        do {
            let d = try Data(contentsOf: URL(fileURLWithPath: path))
            if offset >= Int64(d.count) { return .success(Data()) }
            let end = min(Int64(d.count), offset + length)
            return .success(d.subdata(in: Int(offset)..<Int(end)))
        } catch {
            return .failure(.init(status: 403, reason: "Forbidden",
                                  message: "Cannot read \(path): \(error) (SBX escape may be needed)"))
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
        return .json(200, "OK", [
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
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("USBDebugBackups", isDirectory: true)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else {
            return .json(200, "OK", ["count": 0, "backups": [Any]()])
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
        return .json(200, "OK", ["count": arr.count, "backups": arr])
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
            return .text(404, "Not Found",
                         "SBX contentsOfDirectory failed for \(target) (sandbox-denied dirs cannot be tree-walked; try /listdir, which falls back to kernel enumeration)")
        }
        walk(dir: target, remaining: depth)
        return .json(200, "OK", [
            "path": target,
            "depth": depth,
            "count": entries.count,
            "truncated": truncated,
            "entries": entries,
        ], headers: headers)
    }

    // MARK: - RemoteCall sessions and in-target file I/O

    private func rcSession(process: String) -> RemoteCall? {
        if process == "SpringBoard" {
            guard let p = mgrSnapshot().sbProc, p.isTargetAlive, !p.isBroken else { return nil }
            return p
        }
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        let p = (process == "remotemanagementd") ? rcDaemonProc : rcExtraSessions[process]
        guard let p, p.isTargetAlive, !p.isBroken else { return nil }
        return p
    }

    private func rcCallRaw(_ proc: RemoteCall, _ name: String, _ args: [UInt64] = []) -> UInt64 {
        // Resolve shared-cache symbols for the TARGET process: lara's dlsym
        // result adjusted by the target's dyld shared-cache slide delta.
        let resolved = name.withCString { rc_target_address_for_symbol(proc, $0) }
        let ptr: UnsafeMutableRawPointer? = resolved != 0 ? UnsafeMutableRawPointer(bitPattern: UInt(resolved)) : nil
        var argsCopy = args
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                proc.doStable(withTimeout: 100,
                              functionName: UnsafeMutablePointer(mutating: cName),
                              functionPointer: ptr,
                              args: buffer.baseAddress,
                              argCount: UInt(args.count))
            })
        }
    }

    private func rcCallPointer(_ proc: RemoteCall, _ addr: UInt64, _ args: [UInt64] = []) -> UInt64 {
        var argsCopy = args
        let name = "callAddr_" + String(addr, radix: 16)
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                proc.doStable(withTimeout: 100,
                              functionName: UnsafeMutablePointer(mutating: cName),
                              functionPointer: UnsafeMutableRawPointer(bitPattern: UInt(addr)),
                              args: buffer.baseAddress,
                              argCount: UInt(args.count))
            })
        }
    }

    private func rcErrno(_ proc: RemoteCall) -> Int32 {
        let p = rcCallRaw(proc, "__error", [])
        guard p != 0 else { return 0 }
        let v = proc.remoteRead64(from: p)
        return Int32(bitPattern: UInt32(truncatingIfNeeded: v))
    }

    private func rcReadFile(_ proc: RemoteCall, _ path: String, maxBytes: Int) -> Result<Data, FSError> {
        let scratch = proc.trojanMem
        guard scratch != 0 else {
            return .failure(.init(status: 500, reason: "Error", message: "RemoteCall trojanMem unavailable"))
        }
        guard path.withCString({ proc.remote_write(scratch, string: $0) }) else {
            return .failure(.init(status: 500, reason: "Error", message: "failed to stage path in target"))
        }
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [scratch, 0, 0]))
        guard fd >= 0 else {
            return .failure(.init(status: 403, reason: "Forbidden",
                                  message: "RC open failed for \(path) errno=[\(rcErrno(proc))] in \(proc.processName ?? "?")"))
        }
        defer { _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)]) }
        let chunk = 65536
        let buf = rcCallRaw(proc, "mmap", [0, UInt64(chunk), 3, 0x1002, UInt64.max, 0])
        guard buf != 0 && buf != UInt64.max else {
            return .failure(.init(status: 500, reason: "Error",
                                  message: "RC mmap failed errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "munmap", [buf, UInt64(chunk)]) }

        var result = Data()
        while result.count < maxBytes {
            let want = min(chunk, maxBytes - result.count)
            let n = Int64(bitPattern: rcCallRaw(proc, "read", [UInt64(bitPattern: fd), buf, UInt64(want)]))
            if n < 0 {
                return .failure(.init(status: 500, reason: "Error",
                                      message: "RC read failed after \(result.count) bytes errno=[\(rcErrno(proc))]"))
            }
            if n == 0 { break }
            var local = [UInt8](repeating: 0, count: Int(n))
            let ok = local.withUnsafeMutableBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return proc.remoteRead(buf, to: base, size: UInt64(n))
            }
            guard ok else {
                return .failure(.init(status: 500, reason: "Error", message: "RC copy-out (remoteRead) failed"))
            }
            result.append(local, count: local.count)
            if n < Int64(want) { break }
        }
        return .success(result)
    }

    private func rcWriteFile(_ proc: RemoteCall, _ path: String, _ data: Data) -> Result<Void, FSError> {
        let scratch = proc.trojanMem
        guard scratch != 0 else {
            return .failure(.init(status: 500, reason: "Error", message: "RemoteCall trojanMem unavailable"))
        }
        guard path.withCString({ proc.remote_write(scratch, string: $0) }) else {
            return .failure(.init(status: 500, reason: "Error", message: "failed to stage path in target"))
        }
        // O_WRONLY|O_CREAT|O_TRUNC = 0x601 on Darwin, mode 0644
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [scratch, 0x601, 420]))
        guard fd >= 0 else {
            return .failure(.init(status: 403, reason: "Forbidden",
                                  message: "RC open-for-write failed for \(path) errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)]) }

        let allocSize = max(data.count, 65536)
        let buf = rcCallRaw(proc, "mmap", [0, UInt64(allocSize), 3, 0x1002, UInt64.max, 0])
        guard buf != 0 && buf != UInt64.max else {
            return .failure(.init(status: 500, reason: "Error",
                                  message: "RC mmap failed errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "munmap", [buf, UInt64(allocSize)]) }

        var stageOK = true
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress, data.count > 0 else { return }
            var off = 0
            while off < data.count {
                let chunk = min(65536, data.count - off)
                if !proc.remote_write(buf + UInt64(off), from: base.advanced(by: off), size: UInt64(chunk)) {
                    stageOK = false
                    break
                }
                off += chunk
            }
        }
        guard stageOK else {
            return .failure(.init(status: 500, reason: "Error", message: "RC staging write (remote_write) failed"))
        }

        var written = 0
        while written < data.count {
            let chunk = min(65536, data.count - written)
            let n = Int64(bitPattern: rcCallRaw(proc, "write",
                                                [UInt64(bitPattern: fd), buf + UInt64(written), UInt64(chunk)]))
            if n <= 0 {
                return .failure(.init(status: 500, reason: "Error",
                                      message: "RC write failed after \(written)/\(data.count) bytes errno=[\(rcErrno(proc))]"))
            }
            written += Int(n)
        }
        _ = rcCallRaw(proc, "fsync", [UInt64(bitPattern: fd)])
        return .success(())
    }

    private func handleRCRead(_ procName: String, _ target: String, maxBytes: Int,
                              headers: [String: String]) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .text(409, "Conflict",
                         "No live RemoteCall session for \(procName). Init SpringBoard first (POST /cmd rcinit_springboard), then \(procName == "remotemanagementd" ? "POST /cmd rcinit_remotemanagementd" : "it is the SpringBoard session").")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        switch rcReadFile(proc, target, maxBytes: maxBytes) {
        case .success(let data): return .bytes(data, headers: headers)
        case .failure(let err): return .text(err.status, err.reason, err.message, headers: headers)
        }
    }

    private func handleRCWrite(_ procName: String, _ target: String, _ data: Data) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .text(409, "Conflict", "No live RemoteCall session for \(procName); init it first (POST /cmd, two-step).")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }

        var backupNote = "no prior file; no backup"
        switch rcReadFile(proc, target, maxBytes: 67108864) {
        case .success(let orig):
            backup(target, original: orig)
            backupNote = "backed up \(orig.count) bytes"
        case .failure(let err):
            if err.message.contains("errno=[2]") {
                backupNote = "no prior file (ENOENT); no backup"
            } else {
                return .text(err.status, err.reason,
                             "Backup read failed, refusing to overwrite \(target): \(err.message)")
            }
        }

        switch rcWriteFile(proc, target, data) {
        case .failure(let err):
            return .text(err.status, err.reason, err.message)
        case .success:
            var verified = false
            if case .success(let back) = rcReadFile(proc, target, maxBytes: max(data.count, 1)),
               back.count == data.count {
                let h1 = SHA256.hash(data: back).map { String(format: "%02x", $0) }.joined()
                let h2 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
                verified = (h1 == h2)
            }
            return .text(200, "OK",
                         "DANGER COMPLETED: RC wrote \(data.count) bytes to \(target) inside \(procName); \(backupNote); verified=\(verified ? 1 : 0)\n")
        }
    }

    private func handleRCFsOp(_ procName: String, _ target: String, op: String) -> Response {
        guard let proc = rcSession(process: procName) else {
            return .text(409, "Conflict", "No live RemoteCall session for \(procName); init it first (POST /cmd, two-step).")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let scratch = proc.trojanMem
        guard scratch != 0 else {
            return .text(500, "Error", "RemoteCall trojanMem unavailable")
        }
        guard target.withCString({ proc.remote_write(scratch, string: $0) }) else {
            return .text(500, "Error", "failed to stage path in target")
        }
        let r = Int64(bitPattern: rcCallRaw(proc, op, op == "mkdir" ? [scratch, 493] : [scratch]))
        guard r == 0 else {
            return .text(500, "Error", "RC \(op) failed for \(target) errno=[\(rcErrno(proc))]")
        }
        return .text(200, "OK", "DANGER COMPLETED: RC \(op) \(target) inside \(procName)\n")
    }

    private func rcInitSpringBoard() -> Response {
        let mgr = laramgr.shared
        if mgr.rcready {
            return .json(200, "OK", ["ok": true, "already": true, "rcready": true],
                         headers: ["X-Lara-Danger": "CRITICAL: RemoteCall session already active"])
        }
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        mgr.rcinit(process: "SpringBoard", migbypass: false) { success in
            ok = success
            sem.signal()
        }
        if sem.wait(timeout: .now() + 60) == .timedOut {
            return .text(504, "Gateway Timeout",
                         "RC init (SpringBoard) timed out after 60s; check /status and app logs")
        }
        return .json(ok ? 200 : 500, ok ? "OK" : "Error",
                     ["ok": ok, "rcready": mgr.rcready, "error": mgr.rcLastError ?? ""])
    }

    private func rcInitDaemon() -> Response {
        guard laramgr.shared.sbProc != nil else {
            return .text(409, "Conflict",
                         "SpringBoard RemoteCall session required first (POST /cmd rcinit_springboard, two-step)")
        }
        let result = rcInitProcessInternal(process: "remotemanagementd",
                                           service: "com.apple.remotemanagementd",
                                           framework: nil,
                                           notifyName: "com.apple.remotemanagement.accountsChanged")
        let ok = (result["ok"] as? Bool) ?? false
        return .json(ok ? 200 : 500, ok ? "OK" : "Error", result)
    }

    private func rcSignalDaemon(_ sig: Int32) -> Response {
        guard sig == SIGKILL || sig == SIGTERM || sig == SIGSTOP || sig == SIGCONT else {
            return .text(400, "Bad Request", "signal must be SIGKILL(9), SIGTERM(15), SIGSTOP(17) or SIGCONT(19)")
        }
        guard let proc = rcSession(process: "remotemanagementd") else {
            return .text(409, "Conflict",
                         "A live remotemanagementd RemoteCall session is required (POST /cmd rcinit_remotemanagementd) to learn its PID safely")
        }
        let pid = proc.pid
        let r = kill(pid, sig)
        if r == 0 {
            return .json(200, "OK", ["ok": true, "pid": Int(pid), "signal": Int(sig)])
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
            guard let proc = rcSession(process: "remotemanagementd") else {
                return .text(409, "Conflict", "No live remotemanagementd RC session; init it first (two-step)")
            }
            rcOpLock.lock()
            let got = rcCallRaw(proc, "getpid", [])
            rcOpLock.unlock()
            return .json(200, "OK", ["ok": true, "pid": Int(proc.pid), "getpid": Int(got), "alive": proc.isTargetAlive])
        case "rcdestroy":
            destroyDaemonSessionsSerialized()
            mgr.rcdestroy()
            return .json(202, "Accepted", ["ok": true, "action": action])
        case "signal_remotemanagementd":
            let sig = (obj["signal"] as? NSNumber)?.int32Value ?? 0
            return rcSignalDaemon(sig)
        default:
            return .text(400, "Bad Request", "Unknown action \(action). Allowed: run, vfsinit, sbxescape, screentime_disable, screentime_enable, respring, rcinit_springboard, rcinit_remotemanagementd, rcgetpid_remotemanagementd, rcdestroy, signal_remotemanagementd")
        }
        return .json(202, "Accepted", ["ok": true, "action": action])
    }
}

// MARK: - Script runtime (JavaScriptCore FFI over lara's capabilities)

private typealias USBNativeFn8 = @convention(c) (UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64) -> UInt64

private func usbJSON(_ obj: Any) -> String {
    if let d = try? JSONSerialization.data(withJSONObject: obj, options: []),
       let s = String(data: d, encoding: .utf8) {
        return s
    }
    return "{\"ok\":false,\"error\":\"json encode failed\"}"
}

private func usbJErr(_ message: String) -> String {
    return usbJSON(["ok": false, "error": message])
}

private func usbHex(_ v: UInt64) -> String {
    return "0x" + String(v, radix: 16)
}

private func usbParseU64(_ s: String) -> UInt64? {
    let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
    if t.lowercased().hasPrefix("0x") {
        return UInt64(t.dropFirst(2), radix: 16)
    }
    return UInt64(t)
}

private func usbParseArgs(_ json: String) -> [UInt64]? {
    guard let arr = try? JSONSerialization.jsonObject(with: Data(json.utf8), options: [.fragmentsAllowed]) as? [Any] else {
        return nil
    }
    var out: [UInt64] = []
    for item in arr {
        if let s = item as? String {
            guard let v = usbParseU64(s) else { return nil }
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

    private func v1StatusObject() -> [String: Any] {
        let snap = mgrSnapshot()
        let status = automationStatusObject()
        return [
            "apiVersion": "1.0",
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
                "uiSession": true,
            ],
            "uiAutomation": status,
        ]
    }

    private func v1CapabilitiesObject() -> [String: Any] {
        let methods: [[String: Any]] = [
            ["name": "system.status", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "system.capabilities", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "system.logs", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": ["lines"]],
            ["name": "device.state", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "daemon.status", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "daemon.enable", "mutating": true, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": true, "params": []],
            ["name": "daemon.disable", "mutating": true, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": true, "params": []],
            ["name": "ui.capabilities", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "ui.session.begin", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": false, "requiresDangerousWrites": false, "params": ["ttlSeconds"]],
            ["name": "ui.session.end", "mutating": true, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": ["sessionId"]],
            ["name": "ui.session.status", "mutating": false, "requiresUIAutomation": false,
             "requiresSession": false, "requiresDangerousWrites": false, "params": []],
            ["name": "ui.tap", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false, "params": ["x", "y", "sessionId"]],
            ["name": "ui.longPress", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["x", "y", "duration", "sessionId"]],
            ["name": "ui.swipe", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["x1", "y1", "x2", "y2", "duration", "sessionId"]],
            ["name": "ui.typeText", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["text", "sessionId"]],
            ["name": "ui.pressHome", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false, "params": ["sessionId"]],
            ["name": "ui.setClipboard", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["text", "sessionId"]],
            ["name": "ui.getClipboard", "mutating": false, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false, "params": ["sessionId"]],
            ["name": "app.launch", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["bundleId", "sessionId"]],
            ["name": "app.openURL", "mutating": true, "requiresUIAutomation": true,
             "requiresSession": true, "requiresDangerousWrites": false,
             "params": ["url", "sessionId"]],
        ]
        return [
            "apiVersion": "1.0",
            "transport": ["http": "/v1/rpc", "authHeader": "X-Lara-Token",
                          "maxBodyBytes": USBDebugServer.maxRPCBodyBytes],
            "methods": methods,
            "uiSession": [
                "requiredForUIAndAppMethods": true,
                "defaultTtlSeconds": UIAutomationSessionManager.defaultTTL,
                "minTtlSeconds": UIAutomationSessionManager.minTTL,
                "maxTtlSeconds": UIAutomationSessionManager.maxTTL,
                "refreshedOnAcceptedRequest": true,
                "screenAwakeKeys": ["SBDisableIdleSleep", "SBDisableAutoDim"],
            ],
            "errorCodes": [
                "-32700": "parse error",
                "-32600": "invalid request",
                "-32601": "method not found",
                "-32602": "invalid params",
                "-32603": "internal error",
                "-32001": "permission denied (UI automation or dangerous writes toggle off)",
                "-32002": "provider unavailable / action failed",
                "-32003": "UI session missing, expired, or invalid",
            ],
            "notes": "Coordinates are screen points in the current orientation and are converted to fixed-portrait digitizer space. UI/app methods require the UI Automation toggle plus an active UI session (ui.session.begin) and sessionId/session on each call. ui.getClipboard also requires a session. daemon.enable/disable require Allow Dangerous Writes. HID injection additionally requires the com.apple.private.hid.client.event-dispatch entitlement; check ui.capabilities/uiAutomationStatus for actual availability.",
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
                return .failure((-32003, "UI session required; call ui.session.begin and pass sessionId"))
            }
            return .success(nil)
        }
        guard let value = raw as? String else {
            return .failure((-32602, "sessionId must be a non-empty string"))
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            if required {
                return .failure((-32003, "UI session required; call ui.session.begin and pass sessionId"))
            }
            return .failure((-32602, "sessionId must be a non-empty string"))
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

    private func handleV1RPC(_ req: Request) -> Response {
        if req.body.count > USBDebugServer.maxRPCBodyBytes {
            let error = rpcErrorObject(id: NSNull(), code: -32600,
                                       message: "Request too large (max \(USBDebugServer.maxRPCBodyBytes) bytes)")
            return .json(413, "Payload Too Large", error)
        }
        guard let raw = try? JSONSerialization.jsonObject(with: req.body, options: [.fragmentsAllowed]) else {
            return .json(200, "OK", rpcErrorObject(id: NSNull(), code: -32700, message: "Parse error: invalid JSON"))
        }
        if let batch = raw as? [Any] {
            if batch.isEmpty {
                return .json(200, "OK", rpcErrorObject(id: NSNull(), code: -32600,
                                                       message: "Invalid Request: empty batch"))
            }
            if batch.count > 32 {
                return .json(200, "OK", rpcErrorObject(id: NSNull(), code: -32600,
                                                       message: "Invalid Request: batch limit is 32"))
            }
            var responses: [[String: Any]] = []
            for item in batch {
                if let obj = item as? [String: Any] {
                    if let response = rpcHandleRequestObject(obj) {
                        responses.append(response)
                    }
                } else {
                    responses.append(rpcErrorObject(id: NSNull(), code: -32600,
                                                    message: "Invalid Request: batch entry must be an object"))
                }
            }
            if responses.isEmpty {
                return Response(status: 204, reason: "No Content", contentType: "application/json", body: Data())
            }
            return .json(200, "OK", responses)
        }
        guard let obj = raw as? [String: Any] else {
            return .json(200, "OK", rpcErrorObject(id: NSNull(), code: -32600,
                                                   message: "Invalid Request: body must be a JSON object or batch array"))
        }
        if let response = rpcHandleRequestObject(obj) {
            return .json(200, "OK", response)
        }
        return Response(status: 204, reason: "No Content", contentType: "application/json", body: Data())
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
                return rpcErrorObject(id: NSNull(), code: -32600,
                                      message: "Invalid Request: id must be string, number, or null")
            }
        }
        guard let jsonrpc = obj["jsonrpc"] as? String, jsonrpc == "2.0" else {
            return rpcErrorObject(id: responseId, code: -32600,
                                  message: "Invalid Request: jsonrpc must be \"2.0\"")
        }
        guard let method = obj["method"] as? String, !method.isEmpty else {
            return rpcErrorObject(id: responseId, code: -32600,
                                  message: "Invalid Request: missing method")
        }
        var params: [String: Any] = [:]
        if let rawParams = obj["params"] {
            guard let objectParams = rawParams as? [String: Any] else {
                if !idPresent { return nil }
                return rpcErrorObject(id: responseId, code: -32602,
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
                return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                if let value {
                    guard value >= 0, value <= Double(USBDebugServer.maxLogLines),
                          value.rounded(.towardZero) == value else {
                        return rpcErrorObject(id: id, code: -32602,
                                              message: "lines must be an integer 0...\(USBDebugServer.maxLogLines)")
                    }
                    requested = value
                } else {
                    requested = 100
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
                return rpcErrorObject(id: id, code: -32001,
                    message: "Dangerous writes are disabled; enable Allow Dangerous Writes in Settings → USB / Remote Debug first")
            }
            LaraDaemon.shared.setEnabled(method == "daemon.enable")
            return rpcSuccessObject(id: id, result: LaraDaemon.shared.status())
        case "device.state":
            return rpcSuccessObject(id: id, result: deviceStateObject())
        case "ui.capabilities":
            var out = automationStatusObject()
            out["enabled"] = automationAllowed()
            out["sessionRequired"] = true
            out["coordinateSpace"] = "screenPointsConvertedToFixedPortrait"
            out["session"] = UIAutomationSessionManager.shared.statusObject()
            return rpcSuccessObject(id: id, result: out)
        case "ui.session.begin":
            guard automationAllowed() else {
                return rpcErrorObject(id: id, code: -32001,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
            }
            let ttl: Double
            switch rpcNumberParam(params, "ttlSeconds") {
            case .failure(let message):
                return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                if let value {
                    guard value >= UIAutomationSessionManager.minTTL,
                          value <= UIAutomationSessionManager.maxTTL else {
                        return rpcErrorObject(id: id, code: -32602,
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
                return rpcErrorObject(id: id, code: -32602, message: "Invalid ttlSeconds")
            case .failure(.randomFailure):
                return rpcErrorObject(id: id, code: -32603, message: "Could not generate session id")
            case .failure(.invalidSession):
                return rpcErrorObject(id: id, code: -32003, message: "Invalid UI session")
            }
        case "ui.session.end":
            let sessionId: String?
            switch rpcOptionalStringParam(params, "sessionId") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): sessionId = value
            }
            var chosen = sessionId
            if chosen == nil {
                switch rpcOptionalStringParam(params, "session") {
                case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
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
                return rpcErrorObject(id: id, code: -32003, message: "UI session is invalid or does not match the active session")
            case .failure(.invalidTTL):
                return rpcErrorObject(id: id, code: -32603, message: "Unexpected session error")
            case .failure(.randomFailure):
                return rpcErrorObject(id: id, code: -32603, message: "Unexpected session error")
            }
        case "ui.session.status":
            return rpcSuccessObject(id: id, result: UIAutomationSessionManager.shared.statusObject())
        case "ui.tap", "ui.longPress", "ui.swipe", "ui.typeText", "ui.pressHome",
             "ui.setClipboard", "ui.getClipboard", "app.launch", "app.openURL":
            guard automationAllowed() else {
                return rpcErrorObject(id: id, code: -32001,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
            }
            let sessionId: String
            switch rpcSessionParam(params, required: true) {
            case .failure(let code, let message):
                return rpcErrorObject(id: id, code: code, message: message)
            case .success(let value):
                guard let value else {
                    return rpcErrorObject(id: id, code: -32003,
                                          message: "UI session required; call ui.session.begin")
                }
                sessionId = value
            }
            return rpcExecuteUIMethod(method: method, params: params, id: id, sessionId: sessionId)
        default:
            return rpcErrorObject(id: id, code: -32601, message: "Method not found: \(method)")
        }
    }

    private func rpcExecuteUIMethod(method: String, params: [String: Any], id: Any, sessionId: String) -> [String: Any] {
        guard UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: -32003,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        let status = automationStatusObject()
        let geo = geometryForStatus(status)
        let maxTextBytes = 65_536
        let maxClipboardBytes = 262_144

        // Validate all parameters before refreshing the session lease so invalid
        // requests do not keep an idle session alive.
        switch method {
        case "ui.tap":
            let x: Double, y: Double
            switch rpcRequiredNumber(params, "x") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): x = value
            }
            switch rpcRequiredNumber(params, "y") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): y = value
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: -32002, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: -32602, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = lara_automation_tap(x, y)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: -32002, message: "UI input provider unavailable")
        case "ui.longPress":
            let x: Double, y: Double, duration: Double
            switch rpcRequiredNumber(params, "x") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): x = value
            }
            switch rpcRequiredNumber(params, "y") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): y = value
            }
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                duration = value ?? 0.8
                guard duration >= 0.15, duration <= 5.0 else {
                    return rpcErrorObject(id: id, code: -32602, message: "duration must be between 0.15 and 5.0 seconds")
                }
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: -32002, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: -32602, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = lara_automation_long_press(x, y, duration)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: -32002, message: "UI input provider unavailable")
        case "ui.swipe":
            let x1: Double, y1: Double, x2: Double, y2: Double, duration: Double
            switch rpcRequiredNumber(params, "x1") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): x1 = value
            }
            switch rpcRequiredNumber(params, "y1") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): y1 = value
            }
            switch rpcRequiredNumber(params, "x2") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): x2 = value
            }
            switch rpcRequiredNumber(params, "y2") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): y2 = value
            }
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                duration = value ?? 0.35
                guard duration >= 0.05, duration <= 8.0 else {
                    return rpcErrorObject(id: id, code: -32602, message: "duration must be between 0.05 and 8.0 seconds")
                }
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: false) {
                return providerError
            }
            guard geo.valid else {
                return rpcErrorObject(id: id, code: -32002, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x1, y1, geo) && pointInBounds(x2, y2, geo) else {
                return rpcErrorObject(id: id, code: -32602, message: "Coordinates out of screen bounds")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = lara_automation_swipe(x1, y1, x2, y2, duration)
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: -32002, message: "UI input provider unavailable")
        case "ui.typeText":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxTextBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): text = value
            }
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: true) {
                return providerError
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = text.withCString { lara_automation_type_text($0) }
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: -32002,
                                       message: "UI keyboard provider unavailable or text is not valid UTF-8")
        case "ui.pressHome":
            guard let providerError = touchProviderError(status, id: id, requireKeyboard: true) {
                return providerError
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = lara_automation_press_home()
            return ok ? rpcSuccessObject(id: id, result: ["performed": true])
                      : rpcErrorObject(id: id, code: -32002, message: "UI input provider unavailable")
        case "ui.setClipboard":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxClipboardBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value): text = value
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = text.withCString { lara_automation_set_clipboard($0) }
            return ok ? rpcSuccessObject(id: id, result: ["ok": true])
                      : rpcErrorObject(id: id, code: -32002, message: "Could not set clipboard")
        case "ui.getClipboard":
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            return rpcSuccessObject(id: id, result: ["text": lara_automation_get_clipboard() ?? ""])
        case "app.launch":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: 256) {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: -32602, message: "bundleId must be a non-empty bundle identifier")
                }
            }
            guard (status["appControlAvailable"] as? Bool) == true else {
                return rpcErrorObject(id: id, code: -32002, message: "App launch provider unavailable (LSApplicationWorkspace missing)")
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = bundle.withCString { lara_automation_open_app($0) }
            return ok ? rpcSuccessObject(id: id, result: ["launched": true])
                      : rpcErrorObject(id: id, code: -32002, message: "Could not launch app")
        case "app.openURL":
            let url: String
            switch rpcStringParam(params, "url", maxBytes: 4096) {
            case .failure(let message): return rpcErrorObject(id: id, code: -32602, message: message)
            case .success(let value):
                url = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !url.isEmpty else {
                    return rpcErrorObject(id: id, code: -32602, message: "url must be non-empty")
                }
                guard !url.contains(where: { $0.isWhitespace || $0.isNewline }),
                      let comps = URLComponents(string: url),
                      let scheme = comps.scheme,
                      !scheme.isEmpty,
                      scheme.lowercased() != "file" else {
                    return rpcErrorObject(id: id, code: -32602, message: "url must be a valid non-file URL with a scheme")
                }
            }
            guard let err = touchSessionError(sessionId: sessionId, id: id) { return err }
            let ok = url.withCString { lara_automation_open_url($0) }
            return ok ? rpcSuccessObject(id: id, result: ["opened": true])
                      : rpcErrorObject(id: id, code: -32002, message: "Could not open URL")
        default:
            return rpcErrorObject(id: id, code: -32601, message: "Unknown UI/app method")
        }
    }

    private func touchSessionError(sessionId: String, id: Any) -> [String: Any]? {
        guard UIAutomationSessionManager.shared.validateAndTouch(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: -32003,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        return nil
    }

    private func touchProviderError(_ status: [String: Any], id: Any,
                                    requireKeyboard: Bool) -> [String: Any]? {
        let key = requireKeyboard ? "keyboardAvailable" : "available"
        guard (status[key] as? Bool) == true else {
            return rpcErrorObject(id: id, code: -32002, message: touchProviderError(status))
        }
        return nil
    }

    private func installJS<T>(_ name: String, _ block: T, in ctx: JSContext) {
        ctx.setObject(unsafeBitCast(block, to: AnyObject.self), forKeyedSubscript: name as NSString)
    }

    private func respToJS(_ r: Response) -> String {
        let body = String(data: r.body, encoding: .utf8) ?? ""
        if r.status < 400 {
            if body.hasPrefix("{") || body.hasPrefix("[") { return body }
            return usbJSON(["ok": true, "message": body])
        }
        return usbJErr(body.isEmpty ? "HTTP \(r.status)" : body)
    }

    private func plistJSONSafe(_ obj: Any) -> Any {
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
        if let a = obj as? [Any] { return a.map { plistJSONSafe($0) } }
        if let d = obj as? [String: Any] {
            var out: [String: Any] = [:]
            for (k, v) in d { out[k] = plistJSONSafe(v) }
            return out
        }
        return String(describing: obj)
    }

    private func scriptReadB64(_ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        switch readFile(path) {
        case .success(let d): return usbJSON(["ok": true, "data": d.base64EncodedString()])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptReadText(_ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        switch readFile(path) {
        case .success(let d):
            guard let s = String(data: d, encoding: .utf8) else { return usbJErr("file is not valid UTF-8; use readFileBase64") }
            return usbJSON(["ok": true, "data": s])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptWriteB64(_ path: String, _ b64: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let data = Data(base64Encoded: b64) else { return usbJErr("invalid base64") }
        switch writeFile(path, data) {
        case .success: return usbJSON(["ok": true, "message": "wrote \(data.count) bytes to \(path)"])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptWriteText(_ path: String, _ text: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        switch writeFile(path, Data(text.utf8)) {
        case .success: return usbJSON(["ok": true, "message": "wrote \(text.utf8.count) bytes to \(path)"])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptPlistRead(_ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        switch readPlist(path) {
        case .success(let obj): return usbJSON(["ok": true, "value": plistJSONSafe(obj)])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptPlistSetJSON(_ path: String, _ keyPath: String, _ valueJSON: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard !keyPath.isEmpty else { return usbJErr("empty key") }
        let value: Any?
        do {
            let parsed = try JSONSerialization.jsonObject(with: Data(valueJSON.utf8), options: [.fragmentsAllowed])
            if parsed is NSNull {
                switch mutatePlist(path, keyPath: keyPath, op: "remove", value: nil) {
                case .success: return usbJSON(["ok": true, "message": "removed \(keyPath)"])
                case .failure(let e): return usbJErr(e.message)
                }
            }
            value = parsed
        } catch {
            return usbJErr("invalid JSON value: \(error)")
        }
        switch mutatePlist(path, keyPath: keyPath, op: "set", value: value) {
        case .success: return usbJSON(["ok": true, "message": "set \(keyPath)"])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptPlistRemove(_ path: String, _ keyPath: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard !keyPath.isEmpty else { return usbJErr("empty key") }
        switch mutatePlist(path, keyPath: keyPath, op: "remove", value: nil) {
        case .success: return usbJSON(["ok": true, "message": "removed \(keyPath)"])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptListdir(_ path: String, _ limitStr: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        let raw = Int(limitStr) ?? 1000
        let limit = min(max(raw, 1), 10000)
        return respToJS(handleListDir(path, limit: limit, headers: [:]))
    }

    private func scriptStat(_ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        return respToJS(handleStat(path, headers: [:]))
    }

    private func scriptRCInitSpringboard() -> String {
        return respToJS(rcInitSpringBoard())
    }

    private func processExists(_ name: String) -> Bool {
        return name.withCString { proc_find_by_name($0) != 0 }
    }

    private func scriptRCInitDaemon() -> String {
        return respToJS(rcInitDaemon())
    }

    private func rcInitProcessInternal(process: String, service: String,
                                       framework: String?, notifyName: String?) -> [String: Any] {
        let mgr = laramgr.shared
        guard let sb = mgr.sbProc else {
            return ["ok": false, "error": "SpringBoard RemoteCall session required first"]
        }
        if let existing = rcSession(process: process) {
            rcOpLock.lock()
            let got = rcCallRaw(existing, "getpid", [])
            rcOpLock.unlock()
            return ["ok": true, "already": true, "process": process,
                    "pid": Int(existing.pid), "getpid": Int(got)]
        }
        guard sb.isTargetAlive, !sb.isBroken else {
            return ["ok": false, "error": "SpringBoard RemoteCall session is broken or target is not alive"]
        }
        let start = Date()
        var created: RemoteCall?
        var attempts = 0
        while created == nil && attempts < 5 && Date().timeIntervalSince(start) < 70 {
            attempts += 1
            guard sb.isTargetAlive, !sb.isBroken else {
                return ["ok": false, "error": "SpringBoard RemoteCall session became unusable", "attempts": attempts]
            }
            // Make sure the target is already running and settled before touching it.
            if !processExists(process) {
                wake_up_daemon(sb, service, framework)
                var up = false
                for _ in 0..<50 {
                    if processExists(process) { up = true; break }
                    usleep(100_000)
                }
                if !up {
                    return ["ok": false, "error": "could not start \(process)", "attempts": attempts]
                }
                usleep(1_200_000)
            }
            print("[usbdebug] rcinit \(process): attempt \(attempts)")
            // One-shot wake ~0.7s into the guard wait: wakes a blocked thread so the
            // guard AST fires, then stops so nothing collides with the mmap setup call.
            let wakeTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
            wakeTimer.schedule(deadline: .now() + 0.7, repeating: .never)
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
            let waitResult = sem.wait(timeout: .now() + 14)
            wakeTimer.cancel()
            if waitResult == .timedOut {
                break
            }
            if created == nil {
                usleep(150_000)
            }
        }
        guard let proc = created else {
            return ["ok": false,
                    "error": RemoteCall.lastInitError() ?? mgr.rcLastError ?? "init returned nil",
                    "attempts": attempts]
        }
        rcSessionLock.lock()
        if process == "remotemanagementd" {
            rcDaemonProc = proc
        } else {
            rcExtraSessions[process] = proc
        }
        rcSessionLock.unlock()
        rcOpLock.lock()
        let got = rcCallRaw(proc, "getpid", [])
        rcOpLock.unlock()
        return ["ok": true, "process": process, "pid": Int(proc.pid),
                "getpid": Int(got), "alive": proc.isTargetAlive, "attempts": attempts]
    }

    private func scriptRCInitProcess(_ process: String, _ serviceIn: String, _ frameworkIn: String) -> String {
        if process == "SpringBoard" { return scriptRCInitSpringboard() }
        let svc = serviceIn.isEmpty ? "com.apple.\(process)" : serviceIn
        let fw: String? = frameworkIn.isEmpty ? nil : frameworkIn
        let notifyName: String? = (process == "remotemanagementd") ? "com.apple.remotemanagement.accountsChanged" : nil
        return usbJSON(rcInitProcessInternal(process: process, service: svc, framework: fw, notifyName: notifyName))
    }

    private func scriptRCReadB64(_ process: String, _ path: String, _ maxStr: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        let raw = Int(maxStr) ?? 16777216
        let maxBytes = min(max(raw, 1), 67108864)
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        switch rcReadFile(proc, path, maxBytes: maxBytes) {
        case .success(let data): return usbJSON(["ok": true, "data": data.base64EncodedString()])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptRCWriteB64(_ process: String, _ path: String, _ b64: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let data = Data(base64Encoded: b64) else { return usbJErr("invalid base64") }
        guard data.count <= 67108864 else { return usbJErr("payload exceeds 64 MiB cap") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        var backupNote = "no prior file; no backup"
        switch rcReadFile(proc, path, maxBytes: 67108864) {
        case .success(let orig):
            backup(path, original: orig)
            backupNote = "backed up \(orig.count) bytes"
        case .failure(let err):
            if err.message.contains("errno=[2]") {
                backupNote = "no prior file (ENOENT); no backup"
            } else {
                return usbJErr("backup read failed, refusing to overwrite: \(err.message)")
            }
        }
        switch rcWriteFile(proc, path, data) {
        case .failure(let err): return usbJErr(err.message)
        case .success:
            var verified = false
            if case .success(let back) = rcReadFile(proc, path, maxBytes: max(data.count, 1)),
               back.count == data.count {
                let h1 = SHA256.hash(data: back).map { String(format: "%02x", $0) }.joined()
                let h2 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
                verified = (h1 == h2)
            }
            return usbJSON(["ok": true, "written": data.count, "backup": backupNote, "verified": verified])
        }
    }

    private func scriptRCFsOp(_ process: String, _ path: String, _ op: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let scratch = proc.trojanMem
        guard scratch != 0 else { return usbJErr("RemoteCall trojanMem unavailable") }
        guard path.withCString({ proc.remote_write(scratch, string: $0) }) else {
            return usbJErr("failed to stage path in target")
        }
        let r = Int64(bitPattern: rcCallRaw(proc, op, op == "mkdir" ? [scratch, 493] : [scratch]))
        guard r == 0 else {
            return usbJErr("RC \(op) failed errno=[\(rcErrno(proc))]")
        }
        return usbJSON(["ok": true, "op": op, "path": path])
    }

    private func scriptRCCall(_ process: String, _ symbol: String, _ argsJSON: String) -> String {
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        guard let args = usbParseArgs(argsJSON) else { return usbJErr("invalid args array") }
        guard args.count <= 8 else { return usbJErr("max 8 arguments") }
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard dlsym(rtldDefault, symbol) != nil else {
            return usbJErr("symbol not found: \(symbol)")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let ret = rcCallRaw(proc, symbol, args)
        return usbJSON(["ok": true, "result": usbHex(ret)])
    }

    private func scriptRCPid(_ process: String) -> String {
        guard let proc = rcSession(process: process) else {
            return usbJSON(["ok": true, "pid": NSNull()])
        }
        return usbJSON(["ok": true, "pid": Int(proc.pid)])
    }

    private func scriptRCMemRead(_ process: String, _ ptrStr: String, _ sizeStr: String) -> String {
        guard let addr = usbParseU64(ptrStr), addr != 0 else { return usbJErr("invalid pointer") }
        guard let n64 = usbParseU64(sizeStr), n64 > 0, n64 <= 67108864 else {
            return usbJErr("invalid size (1..67108864 bytes)")
        }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let n = Int(n64)
        var data = Data(count: n)
        let ok = data.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remoteRead(addr, to: base, size: n64)
        }
        guard ok else { return usbJErr("remoteRead failed in \(process)") }
        return usbJSON(["ok": true, "data": data.base64EncodedString()])
    }

    private func scriptRCMemWrite(_ process: String, _ ptrStr: String, _ b64: String) -> String {
        guard let addr = usbParseU64(ptrStr), addr != 0 else { return usbJErr("invalid pointer") }
        guard let data = Data(base64Encoded: b64) else { return usbJErr("invalid base64") }
        guard data.count <= 67108864 else { return usbJErr("payload exceeds 64 MiB cap") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        if !data.isEmpty {
            let ok = data.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return proc.remote_write(addr, from: base, size: UInt64(data.count))
            }
            guard ok else { return usbJErr("remote_write failed in \(process)") }
        }
        return usbJSON(["ok": true, "written": data.count])
    }

    private func scriptRCAlloc(_ process: String, _ sizeStr: String) -> String {
        guard let size = usbParseU64(sizeStr), size > 0, size <= 67108864 else {
            return usbJErr("invalid size (1..67108864 bytes)")
        }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let ptr = rcCallRaw(proc, "malloc", [size])
        guard ptr != 0 else { return usbJErr("target malloc(\(size)) returned NULL") }
        return usbJSON(["ok": true, "ptr": usbHex(ptr)])
    }

    private func scriptRCAllocString(_ process: String, _ str: String) -> String {
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        var bytes = Array(str.utf8)
        bytes.append(0)
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let ptr = rcCallRaw(proc, "malloc", [UInt64(bytes.count)])
        guard ptr != 0 else { return usbJErr("target malloc(\(bytes.count)) returned NULL") }
        let wrote = bytes.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(ptr, from: base, size: UInt64(bytes.count))
        }
        guard wrote else {
            _ = rcCallRaw(proc, "free", [ptr])
            return usbJErr("failed to write string into target memory")
        }
        return usbJSON(["ok": true, "ptr": usbHex(ptr)])
    }

    private func scriptRCFree(_ process: String, _ ptrStr: String) -> String {
        guard let ptr = usbParseU64(ptrStr), ptr != 0 else { return usbJErr("invalid pointer") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        _ = rcCallRaw(proc, "free", [ptr])
        return usbJSON(["ok": true])
    }

    private func scriptRCDlsym(_ process: String, _ symbol: String) -> String {
        guard !symbol.isEmpty else { return usbJErr("empty symbol") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        var bytes = Array(symbol.utf8)
        bytes.append(0)
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let mem = rcCallRaw(proc, "malloc", [UInt64(bytes.count)])
        guard mem != 0 else { return usbJErr("target malloc failed for symbol string") }
        let wrote = bytes.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(mem, from: base, size: UInt64(bytes.count))
        }
        guard wrote else {
            _ = rcCallRaw(proc, "free", [mem])
            return usbJErr("failed to write symbol string into target memory")
        }
        let rtldDefault = UInt64(bitPattern: Int64(-2))
        let addr = rcCallRaw(proc, "dlsym", [rtldDefault, mem])
        _ = rcCallRaw(proc, "free", [mem])
        guard addr != 0 else { return usbJErr("symbol not found in target: \(symbol)") }
        return usbJSON(["ok": true, "addr": usbHex(addr)])
    }

    private func scriptRCCallAddr(_ process: String, _ addrStr: String, _ argsJSON: String) -> String {
        guard let addr = usbParseU64(addrStr), addr != 0 else { return usbJErr("invalid address") }
        guard let args = usbParseArgs(argsJSON) else { return usbJErr("invalid args array") }
        guard args.count <= 8 else { return usbJErr("max 8 arguments") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let ret = rcCallPointer(proc, addr, args)
        return usbJSON(["ok": true, "result": usbHex(ret)])
    }

    private func destroyDaemonSessionsSerialized() {
        rcSessionLock.lock()
        let d = rcDaemonProc
        rcDaemonProc = nil
        let extras = Array(rcExtraSessions.values)
        rcExtraSessions.removeAll()
        rcSessionLock.unlock()
        rcOpLock.lock()
        d?.destroy()
        for p in extras { p.destroy() }
        rcOpLock.unlock()
    }

    private func scriptRCDestroy() -> String {
        destroyDaemonSessionsSerialized()
        laramgr.shared.rcdestroy()
        return usbJSON(["ok": true])
    }

    private func scriptProcList(_ search: String) -> String {
        var count: Int32 = 0
        let list: UnsafeMutablePointer<proc_entry_t>? = search.withCString { proclist($0, &count) }
        guard let list else { return usbJSON(["ok": true, "processes": [Any]()]) }
        defer { free_proclist(list) }
        var arr: [[String: Any]] = []
        let n = max(0, Int(count))
        for i in 0..<n {
            var e = list[i]
            let name: String = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 32) { String(cString: $0) }
            }
            arr.append(["pid": Int(e.pid), "uid": Int(e.uid), "gid": Int(e.gid),
                        "name": name, "kaddr": usbHex(e.kaddr)])
        }
        return usbJSON(["ok": true, "processes": arr])
    }

    private func scriptPidOf(_ name: String) -> String {
        var count: Int32 = 0
        let list: UnsafeMutablePointer<proc_entry_t>? = name.withCString { proclist($0, &count) }
        guard let list else { return usbJSON(["ok": true, "exists": false]) }
        defer { free_proclist(list) }
        let n = max(0, Int(count))
        for i in 0..<n {
            var e = list[i]
            let pname: String = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 32) { String(cString: $0) }
            }
            if pname == name {
                return usbJSON(["ok": true, "exists": true, "pid": Int(e.pid), "kaddr": usbHex(e.kaddr)])
            }
        }
        return usbJSON(["ok": true, "exists": false])
    }

    private func scriptFileExists(_ path: String) -> String {
        var isDir: ObjCBool = false
        let exists = FileManager.default.fileExists(atPath: path, isDirectory: &isDir)
        return usbJSON(["ok": true, "exists": exists, "isDir": exists && isDir.boolValue])
    }

    private func scriptMkdir(_ path: String) -> String {
        do {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
            return usbJSON(["ok": true, "message": "mkdir \(path)"])
        } catch {
            return usbJErr("mkdir failed: \(error.localizedDescription)")
        }
    }

    private func scriptRemove(_ path: String) -> String {
        do {
            try FileManager.default.removeItem(atPath: path)
            return usbJSON(["ok": true, "message": "removed \(path)"])
        } catch {
            return usbJErr("remove failed: \(error.localizedDescription)")
        }
    }

    private func scriptRename(_ from: String, _ to: String) -> String {
        do {
            try FileManager.default.moveItem(atPath: from, toPath: to)
            return usbJSON(["ok": true, "message": "renamed \(from) -> \(to)"])
        } catch {
            return usbJErr("rename failed: \(error.localizedDescription)")
        }
    }

    private func scriptCopy(_ from: String, _ to: String) -> String {
        do {
            try FileManager.default.copyItem(atPath: from, toPath: to)
            return usbJSON(["ok": true, "message": "copied \(from) -> \(to)"])
        } catch {
            return usbJErr("copy failed: \(error.localizedDescription)")
        }
    }

    private func scriptPlistWriteJSON(_ path: String, _ valueJSON: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        let root: Any
        do {
            root = try JSONSerialization.jsonObject(with: Data(valueJSON.utf8), options: [.fragmentsAllowed])
        } catch {
            return usbJErr("invalid JSON value: \(error)")
        }
        if root is NSNull { return usbJErr("JSON null cannot be a plist root") }
        var original: Data? = nil
        if case .success(let orig) = readFile(path) { original = orig }
        guard var out = try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0) else {
            return usbJErr("plist serialization failed")
        }
        if let orig = original, out.count > orig.count {
            if let bin = try? PropertyListSerialization.data(fromPropertyList: root, format: .binary, options: 0) {
                out = bin
            }
        }
        if let orig = original, out.count > orig.count {
            return usbJErr("serialized plist exceeds original size (\(out.count) > \(orig.count))")
        }
        if let orig = original, out.count < orig.count {
            var padded = out
            while padded.count < orig.count { padded.append(0x0A) }
            out = padded
        }
        switch writeFile(path, out) {
        case .success: return usbJSON(["ok": true, "message": "wrote plist \(path)", "bytes": out.count])
        case .failure(let e): return usbJErr(e.message)
        }
    }

    private func scriptKernelBase() -> String {
        return usbJSON(["ok": true, "base": usbHex(ds_get_kernel_base()), "slide": usbHex(ds_get_kernel_slide())])
    }

    private func scriptOwnProcTask() -> String {
        return usbJSON(["ok": true, "proc": usbHex(ds_get_our_proc()), "task": usbHex(ds_get_our_task())])
    }

    private func scriptSharedSlideInfo(_ process: String) -> String {
        var delta: Int64 = 0
        var mmap: UInt64 = 0
        let ok = process.withCString { rc_shared_slide_delta_for_process($0, &delta, &mmap) }
        if !ok { return usbJErr("shared-cache slide delta unavailable for \(process)") }
        let dhex = delta < 0 ? "-0x" + String(-delta, radix: 16) : "0x" + String(delta, radix: 16)
        return usbJSON(["ok": true, "delta": dhex, "deltaDec": Int(delta), "targetMmap": usbHex(mmap)])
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

    private func scriptRCFileExists(_ process: String, _ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let mem = rcAllocTargetString(proc, path)
        guard mem != 0 else { return usbJErr("target string allocation failed") }
        let ret = Int64(bitPattern: rcCallRaw(proc, "access", [mem, 0]))
        _ = rcCallRaw(proc, "free", [mem])
        return usbJSON(["ok": true, "exists": ret == 0])
    }

    private func scriptRCFileSize(_ process: String, _ path: String) -> String {
        guard isValidPath(path) else { return usbJErr("invalid path") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let mem = rcAllocTargetString(proc, path)
        guard mem != 0 else { return usbJErr("target string allocation failed") }
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [mem, 0]))
        _ = rcCallRaw(proc, "free", [mem])
        guard fd >= 0 else {
            return usbJErr("target open failed errno=[\(rcErrno(proc))]")
        }
        let sz = Int64(bitPattern: rcCallRaw(proc, "lseek", [UInt64(bitPattern: fd), 0, 2]))
        _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)])
        guard sz >= 0 else { return usbJErr("target lseek failed errno=[\(rcErrno(proc))]") }
        return usbJSON(["ok": true, "size": sz])
    }

    private func scriptRCClassAddr(_ process: String, _ name: String) -> String {
        guard !name.isEmpty else { return usbJErr("empty class name") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let mem = rcAllocTargetString(proc, name)
        guard mem != 0 else { return usbJErr("target string allocation failed") }
        let addr = rcCallRaw(proc, "objc_getClass", [mem])
        _ = rcCallRaw(proc, "free", [mem])
        guard addr != 0 else { return usbJErr("objc class not found: \(name)") }
        return usbJSON(["ok": true, "addr": usbHex(addr)])
    }

    private func scriptRCSelAddr(_ process: String, _ name: String) -> String {
        guard !name.isEmpty else { return usbJErr("empty selector name") }
        guard let proc = rcSession(process: process) else {
            return usbJErr("no live RemoteCall session for \(process); init it first")
        }
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        let mem = rcAllocTargetString(proc, name)
        guard mem != 0 else { return usbJErr("target string allocation failed") }
        let addr = rcCallRaw(proc, "sel_registerName", [mem])
        _ = rcCallRaw(proc, "free", [mem])
        guard addr != 0 else { return usbJErr("selector registration failed: \(name)") }
        return usbJSON(["ok": true, "addr": usbHex(addr)])
    }

    private func scriptKRead(_ addrStr: String, _ width: Int) -> String {
        guard let a = usbParseU64(addrStr) else { return usbJErr("invalid address") }
        switch width {
        case 64: return usbJSON(["ok": true, "value": usbHex(ds_kread64(a))])
        case 32: return usbJSON(["ok": true, "value": usbHex(UInt64(ds_kread32(a)))])
        case 16: return usbJSON(["ok": true, "value": usbHex(UInt64(ds_kread16(a)))])
        default: return usbJSON(["ok": true, "value": usbHex(UInt64(ds_kread8(a)))])
        }
    }

    private func scriptKWrite(_ addrStr: String, _ valStr: String, _ width: Int) -> String {
        guard let a = usbParseU64(addrStr) else { return usbJErr("invalid address") }
        guard let v = usbParseU64(valStr) else { return usbJErr("invalid value") }
        switch width {
        case 64:
            let ok = ds_kwrite64_checked(a, v)
            return usbJSON(["ok": ok, "written": ok])
        case 32:
            ds_kwrite32(a, UInt32(truncatingIfNeeded: v))
            return usbJSON(["ok": true, "written": true])
        case 16:
            ds_kwrite16(a, UInt16(truncatingIfNeeded: v))
            return usbJSON(["ok": true, "written": true])
        default:
            ds_kwrite8(a, UInt8(truncatingIfNeeded: v))
            return usbJSON(["ok": true, "written": true])
        }
    }

    private func scriptKReadBuf(_ addrStr: String, _ sizeStr: String) -> String {
        guard let a = usbParseU64(addrStr) else { return usbJErr("invalid address") }
        guard let n64 = UInt64(sizeStr), n64 > 0, n64 <= 16 * 1024 * 1024 else { return usbJErr("invalid size") }
        let n = Int(n64)
        var data = Data(count: n)
        data.withUnsafeMutableBytes { raw in
            ds_kreadbuf(a, raw.baseAddress, n64)
        }
        return usbJSON(["ok": true, "data": data.base64EncodedString()])
    }

    private func scriptKWriteBuf(_ addrStr: String, _ b64: String) -> String {
        guard let a = usbParseU64(addrStr) else { return usbJErr("invalid address") }
        guard let data = Data(base64Encoded: b64) else { return usbJErr("invalid base64") }
        data.withUnsafeBytes { raw in
            ds_kwritebuf(a, raw.baseAddress, UInt64(data.count))
        }
        return usbJSON(["ok": true, "written": data.count])
    }

    private func scriptCallAddr(_ addrStr: String, _ argsJSON: String) -> String {
        guard let a = usbParseU64(addrStr), a != 0 else { return usbJErr("invalid address") }
        guard let args = usbParseArgs(argsJSON), args.count <= 8 else { return usbJErr("invalid args") }
        var padded = args
        while padded.count < 8 { padded.append(0) }
        let fn = unsafeBitCast(UInt(truncatingIfNeeded: a), to: USBNativeFn8.self)
        let ret = fn(padded[0], padded[1], padded[2], padded[3], padded[4], padded[5], padded[6], padded[7])
        return usbJSON(["ok": true, "result": usbHex(ret)])
    }

    private func scriptDlsym(_ name: String, signed: Bool = false) -> String {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let p = dlsym(rtldDefault, name) else { return usbJErr("symbol not found: \(name)") }
        let raw = UInt64(UInt(bitPattern: p))
        let out = signed ? raw : lara_profile_preserve_ptr(raw)
        return usbJSON(["ok": true, "addr": usbHex(out)])
    }

    private func scriptStripPtr(_ ptrStr: String) -> String {
        guard let raw = usbParseU64(ptrStr) else { return usbJErr("invalid pointer") }
        return usbJSON(["ok": true, "addr": usbHex(lara_profile_preserve_ptr(raw))])
    }

    private func scriptCallNative(_ name: String, _ argsJSON: String) -> String {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let p = dlsym(rtldDefault, name) else { return usbJErr("symbol not found: \(name)") }
        // Keep the raw (PAC-signed) host pointer for the swift function-pointer call.
        return scriptCallAddr(usbHex(UInt64(UInt(bitPattern: p))), argsJSON)
    }

    private func scriptCmd(_ action: String, _ paramsJSON: String) -> String {
        let obj = (try? JSONSerialization.jsonObject(with: Data(paramsJSON.utf8), options: [])) as? [String: Any] ?? [:]
        return respToJS(runCommand(action, obj: obj))
    }

    private func scriptToolkit() -> String? {
        guard let url = Bundle.main.url(forResource: "USBDebugToolkit", withExtension: "js") else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func scriptPrelude() -> String {
        return #"""
        var __logs = [];
        function print() { var parts = []; for (var i = 0; i < arguments.length; i++) parts.push(String(arguments[i])); __logs.push(parts.join(' ')); }
        var console = { log: print, info: print, warn: print, error: print };
        function __unwrap(raw) {
            var o;
            try { o = JSON.parse(raw); } catch (e) { throw new Error('native returned invalid JSON: ' + raw); }
            if (o && o.ok === false) throw new Error(o.error || 'native error');
            return o;
        }
        function __hexArg(a) {
            if (typeof a === 'string') return a;
            if (typeof a === 'number') { if (!isFinite(a)) throw new Error('bad number'); return '0x' + Math.trunc(a).toString(16); }
            if (typeof a === 'bigint') return '0x' + a.toString(16);
            throw new Error('bad arg type: ' + typeof a);
        }
        function __toBigInt(v) {
            if (typeof v === 'bigint') return v;
            if (typeof v === 'number') return BigInt(Math.trunc(v));
            if (typeof v === 'string') { var s = v.trim(); return BigInt(s); }
            throw new Error('bad integer: ' + typeof v);
        }
        function __bytesToB64(bytes) {
            var abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
            var s = '';
            for (var i = 0; i < bytes.length; i += 3) {
                var a = bytes[i] & 255, b = (i + 1 < bytes.length) ? (bytes[i+1] & 255) : 0, c = (i + 2 < bytes.length) ? (bytes[i+2] & 255) : 0;
                var n = (a << 16) | (b << 8) | c;
                s += abc[(n >> 18) & 63] + abc[(n >> 12) & 63] + (i + 1 < bytes.length ? abc[(n >> 6) & 63] : '=') + (i + 2 < bytes.length ? abc[n & 63] : '=');
            }
            return s;
        }
        function __b64ToBytes(b64) {
            var abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
            var s = String(b64).replace(/[\r\n\s=]+/g, '');
            var out = [];
            for (var i = 0; i < s.length; i += 4) {
                var c1 = abc.indexOf(s[i]), c2 = abc.indexOf(s[i+1]), c3 = abc.indexOf(s[i+2]), c4 = abc.indexOf(s[i+3]);
                var n = (c1 << 18) | (c2 << 12) | ((c3 < 0 ? 0 : c3) << 6) | (c4 < 0 ? 0 : c4);
                out.push((n >> 16) & 255);
                if (s[i+2] !== undefined) out.push((n >> 8) & 255);
                if (s[i+3] !== undefined) out.push(n & 255);
            }
            return out;
        }
        function __leBytes(v, len) {
            var b = __toBigInt(v);
            var out = [];
            for (var i = 0; i < len; i++) { out.push(Number(b & 255n)); b >>= 8n; }
            return out;
        }
        function __fromLeBytes(bytes) {
            var v = 0n;
            for (var i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i] & 255);
            return v;
        }
        function __bytesToCString(bytes) {
            var s = '';
            for (var i = 0; i < bytes.length; i++) { if (bytes[i] === 0) break; s += String.fromCharCode(bytes[i]); }
            return s;
        }
        var lara = {
            log: print,
            sleep: function(ms) { __unwrap(__sleep(String(ms))); },
            readFileBase64: function(p) { return __unwrap(__readB64(p)).data; },
            readFile: function(p) { return __unwrap(__readText(p)).data; },
            writeFileBase64: function(p, b64) { return __unwrap(__writeB64(p, b64)); },
            writeFile: function(p, text) { return __unwrap(__writeText(p, text)); },
            plistRead: function(p) { return __unwrap(__plistRead(p)).value; },
            plistSet: function(p, key, val) { return __unwrap(__plistSetJson(p, key, JSON.stringify(val))); },
            plistRemove: function(p, key) { return __unwrap(__plistRemove(p, key)); },
            listdir: function(p, limit) { return __unwrap(__listdir(p, String(limit === undefined ? 1000 : limit))); },
            stat: function(p) { return __unwrap(__stat(p)); },
            diag: function() { return __unwrap(__diag()); },
            backups: function() { return __unwrap(__backups()); },
            procExists: function(name) { return __unwrap(__procExists(name)).exists; },
            procList: function(search) { return __unwrap(__procList(search === undefined ? '' : String(search))).processes; },
            pidOf: function(name) {
                var r = __unwrap(__pidOf(String(name)));
                return r.exists ? r.pid : null;
            },
            wake: function(service) { return __unwrap(__wake(service)); },
            notify: function(name) { return __unwrap(__notify(name)); },
            b64encode: function(s) { return __b64enc(s); },
            b64decode: function(s) { return __b64dec(s); },
            bytesToBase64: function(bytes) { return __bytesToB64(bytes); },
            base64ToBytes: function(b64) { return __b64ToBytes(b64); },
            home: function() { return __unwrap(__home()).path; },
            fileExists: function(p) { return __unwrap(__fileExists(String(p))).exists; },
            mkdir: function(p) { return __unwrap(__mkdir(String(p))); },
            remove: function(p) { return __unwrap(__remove(String(p))); },
            rename: function(from, to) { return __unwrap(__rename(String(from), String(to))); },
            copy: function(from, to) { return __unwrap(__copy(String(from), String(to))); },
            plistWrite: function(p, value) { return __unwrap(__plistWriteJson(String(p), JSON.stringify(value))); },
            kernelBase: function() { return __unwrap(__kernelBase()); },
            ownProc: function() { return __unwrap(__ownProc()); },
            sharedSlideInfo: function(process) { return __unwrap(__sharedSlideInfo(String(process))); },
            sharedSlideDelta: function(process) { return this.sharedSlideInfo(process).delta; },
            processInfo: function(nameOrPid) {
                var procs = this.procList('');
                var hit = null;
                for (var i = 0; i < procs.length; i++) {
                    var p = procs[i];
                    if (typeof nameOrPid === 'number') { if (p.pid === nameOrPid) { hit = p; break; } }
                    else if (p.name === String(nameOrPid)) { hit = p; break; }
                }
                if (!hit) return null;
                try {
                    var proc = BigInt(lara.stripPtr(hit.kaddr));
                    var readPtr = function(a) { return BigInt(lara.stripPtr(lara.kread64('0x' + a.toString(16)))); };
                    var procRo = readPtr(proc + 24n);
                    var task = readPtr(procRo + 8n);
                    var vmMap = readPtr(task + 40n);
                    return { pid: hit.pid, name: hit.name, proc: '0x' + proc.toString(16),
                             procRo: '0x' + procRo.toString(16), task: '0x' + task.toString(16),
                             vmMap: '0x' + vmMap.toString(16) };
                } catch (e) { return { pid: hit.pid, name: hit.name, error: String(e) }; }
            },
            readBytes: function(p, n) { return __b64ToBytes(__unwrap(__memRead(String(p), String(n))).data); },
            writeBytes: function(p, bytes) { return __unwrap(__memWrite(String(p), __bytesToB64(bytes))); },
            readCString: function(p, max) { return __bytesToCString(__b64ToBytes(__unwrap(__memRead(String(p), String(max === undefined ? 256 : max))).data)); },
            readU8: function(p) { return this.readBytes(p, 1)[0]; },
            readU16: function(p) { return Number(__fromLeBytes(this.readBytes(p, 2))); },
            readU32: function(p) { return Number(__fromLeBytes(this.readBytes(p, 4))); },
            readU64: function(p) { return __fromLeBytes(this.readBytes(p, 8)); },
            writeU8: function(p, v) { return this.writeBytes(p, __leBytes(v, 1)); },
            writeU16: function(p, v) { return this.writeBytes(p, __leBytes(v, 2)); },
            writeU32: function(p, v) { return this.writeBytes(p, __leBytes(v, 4)); },
            writeU64: function(p, v) { return this.writeBytes(p, __leBytes(v, 8)); },
            cmd: function(action, params) { return __unwrap(__cmd(action, JSON.stringify(params || {}))); },
            rc: {
                initSpringboard: function() { return __unwrap(__rcInitSpringboard()); },
                initDaemon: function() { return __unwrap(__rcInitDaemon()); },
                initProcess: function(process, service, framework) { return __unwrap(__rcInitProcess(process, service || '', framework || '')); },
                readBase64: function(process, path, max) { return __unwrap(__rcReadB64(process, path, String(max === undefined ? 16777216 : max))).data; },
                readFile: function(process, path, max) { return __b64dec(__unwrap(__rcReadB64(process, path, String(max === undefined ? 16777216 : max))).data); },
                readBytesFile: function(process, path, max) { return __b64ToBytes(lara.rc.readBase64(process, path, max)); },
                writeBase64: function(process, path, b64) { return __unwrap(__rcWriteB64(process, path, b64)); },
                writeFile: function(process, path, text) { return __unwrap(__rcWriteB64(process, path, __b64enc(text))); },
                writeFileBytes: function(process, path, bytes) { return lara.rc.writeBase64(process, path, __bytesToB64(bytes)); },
                delete: function(process, path) { return __unwrap(__rcDelete(process, path)); },
                mkdir: function(process, path) { return __unwrap(__rcMkdir(process, path)); },
                call: function(process, symbol, args) {
                    var hx = []; var a = args || [];
                    for (var i = 0; i < a.length; i++) hx.push(__hexArg(a[i]));
                    return __unwrap(__rcCall(process, symbol, JSON.stringify(hx))).result;
                },
                pid: function(process) {
                    var r = __unwrap(__rcPid(process));
                    return (r.pid === null || r.pid === undefined) ? null : r.pid;
                },
                memReadBase64: function(process, ptr, size) {
                    return __unwrap(__rcMemRead(process, String(ptr), String(size))).data;
                },
                memWriteBase64: function(process, ptr, b64) {
                    return __unwrap(__rcMemWrite(process, String(ptr), b64));
                },
                alloc: function(process, size) {
                    return __unwrap(__rcAlloc(process, String(size))).ptr;
                },
                allocString: function(process, str) {
                    return __unwrap(__rcAllocString(process, String(str))).ptr;
                },
                free: function(process, ptr) {
                    return __unwrap(__rcFree(process, String(ptr)));
                },
                dlsym: function(process, symbol) {
                    return __unwrap(__rcDlsym(process, String(symbol))).addr;
                },
                dlsymStripped: function(process, symbol) {
                    return lara.stripPtr(this.dlsym(process, symbol));
                },
                callAddr: function(process, addr, args) {
                    var hx = []; var a = args || [];
                    for (var i = 0; i < a.length; i++) hx.push(__hexArg(a[i]));
                    return __unwrap(__rcCallAddr(process, String(addr), JSON.stringify(hx))).result;
                },
                readBytes: function(process, ptr, size) {
                    return __b64ToBytes(lara.rc.memReadBase64(process, ptr, size));
                },
                writeBytes: function(process, ptr, bytes) {
                    return lara.rc.memWriteBase64(process, ptr, __bytesToB64(bytes));
                },
                readCString: function(process, ptr, max) {
                    return __bytesToCString(lara.rc.readBytes(process, ptr, max === undefined ? 256 : max));
                },
                readU8: function(process, ptr) { return lara.rc.readBytes(process, ptr, 1)[0]; },
                readU16: function(process, ptr) { return Number(__fromLeBytes(lara.rc.readBytes(process, ptr, 2))); },
                readU32: function(process, ptr) { return Number(__fromLeBytes(lara.rc.readBytes(process, ptr, 4))); },
                readU64: function(process, ptr) { return __fromLeBytes(lara.rc.readBytes(process, ptr, 8)); },
                writeU8: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 1)); },
                writeU16: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 2)); },
                writeU32: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 4)); },
                writeU64: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 8)); },
                fileExists: function(process, path) { return __unwrap(__rcFileExists(process, String(path))).exists; },
                fileSize: function(process, path) { return __unwrap(__rcFileSize(process, String(path))).size; },
                classAddr: function(process, name) { return __unwrap(__rcClassAddr(process, String(name))).addr; },
                selAddr: function(process, name) { return __unwrap(__rcSelAddr(process, String(name))).addr; },
                msgSend: function(process, obj, sel, args) {
                    var msg = lara.rc.dlsym(process, 'objc_msgSend');
                    var a = [obj, sel].concat(args || []);
                    return lara.rc.callAddr(process, msg, a);
                },
                slideDelta: function(process) { return lara.sharedSlideDelta(process); },
                destroy: function() { return __unwrap(__rcDestroy()); }
            },
            kread64: function(a) { return __unwrap(__kread64(String(a))).value; },
            kread32: function(a) { return __unwrap(__kread32(String(a))).value; },
            kread16: function(a) { return __unwrap(__kread16(String(a))).value; },
            kread8: function(a) { return __unwrap(__kread8(String(a))).value; },
            kwrite64: function(a, v) { return __unwrap(__kwrite64(String(a), String(v))); },
            kwrite32: function(a, v) { return __unwrap(__kwrite32(String(a), String(v))); },
            kwrite16: function(a, v) { return __unwrap(__kwrite16(String(a), String(v))); },
            kwrite8: function(a, v) { return __unwrap(__kwrite8(String(a), String(v))); },
            kreadBuf: function(a, n) { return __unwrap(__kreadBuf(String(a), String(n))).data; },
            kwriteBuf: function(a, b64) { return __unwrap(__kwriteBuf(String(a), b64)); },
            kreadBytes: function(a, n) { return __b64ToBytes(__unwrap(__kreadBuf(String(a), String(n))).data); },
            kwriteBytes: function(a, bytes) { return __unwrap(__kwriteBuf(String(a), __bytesToB64(bytes))); },
            readKernelCString: function(a, max) { return __bytesToCString(this.kreadBytes(a, max === undefined ? 256 : max)); },
            dlsym: function(name) { return __unwrap(__dlsym(name)).addr; },
            dlsymSigned: function(name) { return __unwrap(__dlsymSigned(name)).addr; },
            stripPtr: function(ptr) { return __unwrap(__stripPtr(String(ptr))).addr; },
            callAddr: function(addr, args) {
                var hx = []; (args || []).forEach(function(x) { hx.push(__hexArg(x)); });
                return __unwrap(__callAddr(String(addr), JSON.stringify(hx))).result;
            },
            callNative: function(name, args) {
                var hx = []; (args || []).forEach(function(x) { hx.push(__hexArg(x)); });
                return __unwrap(__callNative(name, JSON.stringify(hx))).result;
            },
            alloc: function(n) { return __unwrap(__alloc(String(n))).ptr; },
            allocString: function(s) { return __unwrap(__allocString(s)).ptr; },
            free: function(p) { return __unwrap(__free(String(p))); },
            memRead: function(p, n) { return __unwrap(__memRead(String(p), String(n))).data; },
            memWrite: function(p, b64) { return __unwrap(__memWrite(String(p), b64)); },
            hexToBigInt: function(h) { return BigInt(h); }
        };
        """#
    }

    private func runScript(_ code: String, timeout: Double = 120, keepRC: Bool = false) -> Response {
        scriptLock.lock()
        defer { scriptLock.unlock() }
        if !keepRC {
            defer { destroyDaemonSessionsSerialized() }
        }
        guard let ctx = JSContext() else {
            return .json(500, "Error", ["ok": false, "error": "failed to create JSContext"])
        }
        lara_usdbg_js_set_timeout(Unmanaged.passUnretained(ctx).toOpaque(), timeout)
        let readB64: @convention(block) (String) -> String = { [weak self] p in self?.scriptReadB64(p) ?? usbJErr("gone") }
        let readText: @convention(block) (String) -> String = { [weak self] p in self?.scriptReadText(p) ?? usbJErr("gone") }
        let writeB64: @convention(block) (String, String) -> String = { [weak self] p, b in self?.scriptWriteB64(p, b) ?? usbJErr("gone") }
        let writeText: @convention(block) (String, String) -> String = { [weak self] p, t in self?.scriptWriteText(p, t) ?? usbJErr("gone") }
        let plistRead: @convention(block) (String) -> String = { [weak self] p in self?.scriptPlistRead(p) ?? usbJErr("gone") }
        let plistSet: @convention(block) (String, String, String) -> String = { [weak self] p, k, v in self?.scriptPlistSetJSON(p, k, v) ?? usbJErr("gone") }
        let plistRemove: @convention(block) (String, String) -> String = { [weak self] p, k in self?.scriptPlistRemove(p, k) ?? usbJErr("gone") }
        let listdir: @convention(block) (String, String) -> String = { [weak self] p, l in self?.scriptListdir(p, l) ?? usbJErr("gone") }
        let stat: @convention(block) (String) -> String = { [weak self] p in self?.scriptStat(p) ?? usbJErr("gone") }
        let diag: @convention(block) () -> String = { [weak self] in self?.respToJS(self?.diagResponse() ?? .text(500, "Error", "gone")) ?? usbJErr("gone") }
        let backups: @convention(block) () -> String = { [weak self] in self?.respToJS(self?.backupsResponse() ?? .text(500, "Error", "gone")) ?? usbJErr("gone") }
        let procExistsJS: @convention(block) (String) -> String = { [weak self] n in
            usbJSON(["ok": true, "exists": self?.processExists(n) ?? false])
        }
        let procListJS: @convention(block) (String) -> String = { [weak self] s in self?.scriptProcList(s) ?? usbJErr("gone") }
        let pidOfJS: @convention(block) (String) -> String = { [weak self] n in self?.scriptPidOf(n) ?? usbJErr("gone") }
        let homeJS: @convention(block) () -> String = { usbJSON(["ok": true, "path": NSHomeDirectory()]) }
        let fileExistsJS: @convention(block) (String) -> String = { [weak self] p in self?.scriptFileExists(p) ?? usbJErr("gone") }
        let mkdirJS: @convention(block) (String) -> String = { [weak self] p in self?.scriptMkdir(p) ?? usbJErr("gone") }
        let removeJS: @convention(block) (String) -> String = { [weak self] p in self?.scriptRemove(p) ?? usbJErr("gone") }
        let renameJS: @convention(block) (String, String) -> String = { [weak self] a, b in self?.scriptRename(a, b) ?? usbJErr("gone") }
        let copyJS: @convention(block) (String, String) -> String = { [weak self] a, b in self?.scriptCopy(a, b) ?? usbJErr("gone") }
        let plistWriteJS: @convention(block) (String, String) -> String = { [weak self] p, v in self?.scriptPlistWriteJSON(p, v) ?? usbJErr("gone") }
        let kernelBaseJS: @convention(block) () -> String = { [weak self] in self?.scriptKernelBase() ?? usbJErr("gone") }
        let ownProcJS: @convention(block) () -> String = { [weak self] in self?.scriptOwnProcTask() ?? usbJErr("gone") }
        let sharedSlideInfoJS: @convention(block) (String) -> String = { [weak self] p in self?.scriptSharedSlideInfo(p) ?? usbJErr("gone") }
        let wakeJS: @convention(block) (String) -> String = { svc in
            svc.withCString { lara_usdbg_xpc_wake($0) }
            return usbJSON(["ok": true])
        }
        let notifyJS: @convention(block) (String) -> String = { n in
            n.withCString { lara_usdbg_notify_post($0) }
            return usbJSON(["ok": true])
        }
        let b64enc: @convention(block) (String) -> String = { s in Data(s.utf8).base64EncodedString() }
        let b64dec: @convention(block) (String) -> String = { b in
            guard let d = Data(base64Encoded: b) else { return "" }
            return String(data: d, encoding: .utf8) ?? ""
        }
        let cmd: @convention(block) (String, String) -> String = { [weak self] a, p in self?.scriptCmd(a, p) ?? usbJErr("gone") }
        let rcInitSB: @convention(block) () -> String = { [weak self] in self?.scriptRCInitSpringboard() ?? usbJErr("gone") }
        let rcInitD: @convention(block) () -> String = { [weak self] in self?.scriptRCInitDaemon() ?? usbJErr("gone") }
        let rcInitP: @convention(block) (String, String, String) -> String = { [weak self] p, s, f in self?.scriptRCInitProcess(p, s, f) ?? usbJErr("gone") }
        let rcRead: @convention(block) (String, String, String) -> String = { [weak self] p, path, m in self?.scriptRCReadB64(p, path, m) ?? usbJErr("gone") }
        let rcWrite: @convention(block) (String, String, String) -> String = { [weak self] p, path, b in self?.scriptRCWriteB64(p, path, b) ?? usbJErr("gone") }
        let rcDelete: @convention(block) (String, String) -> String = { [weak self] p, path in self?.scriptRCFsOp(p, path, "unlink") ?? usbJErr("gone") }
        let rcMkdir: @convention(block) (String, String) -> String = { [weak self] p, path in self?.scriptRCFsOp(p, path, "mkdir") ?? usbJErr("gone") }
        let rcCall: @convention(block) (String, String, String) -> String = { [weak self] p, sym, a in self?.scriptRCCall(p, sym, a) ?? usbJErr("gone") }
        let rcPid: @convention(block) (String) -> String = { [weak self] p in self?.scriptRCPid(p) ?? usbJErr("gone") }
        let rcMemRead: @convention(block) (String, String, String) -> String = { [weak self] p, ptr, sz in self?.scriptRCMemRead(p, ptr, sz) ?? usbJErr("gone") }
        let rcMemWrite: @convention(block) (String, String, String) -> String = { [weak self] p, ptr, b in self?.scriptRCMemWrite(p, ptr, b) ?? usbJErr("gone") }
        let rcAlloc: @convention(block) (String, String) -> String = { [weak self] p, sz in self?.scriptRCAlloc(p, sz) ?? usbJErr("gone") }
        let rcAllocString: @convention(block) (String, String) -> String = { [weak self] p, s in self?.scriptRCAllocString(p, s) ?? usbJErr("gone") }
        let rcFree: @convention(block) (String, String) -> String = { [weak self] p, ptr in self?.scriptRCFree(p, ptr) ?? usbJErr("gone") }
        let rcDlsym: @convention(block) (String, String) -> String = { [weak self] p, sym in self?.scriptRCDlsym(p, sym) ?? usbJErr("gone") }
        let rcCallAddr: @convention(block) (String, String, String) -> String = { [weak self] p, addr, a in self?.scriptRCCallAddr(p, addr, a) ?? usbJErr("gone") }
        let rcFileExists: @convention(block) (String, String) -> String = { [weak self] p, path in self?.scriptRCFileExists(p, path) ?? usbJErr("gone") }
        let rcFileSize: @convention(block) (String, String) -> String = { [weak self] p, path in self?.scriptRCFileSize(p, path) ?? usbJErr("gone") }
        let rcClassAddr: @convention(block) (String, String) -> String = { [weak self] p, name in self?.scriptRCClassAddr(p, name) ?? usbJErr("gone") }
        let rcSelAddr: @convention(block) (String, String) -> String = { [weak self] p, name in self?.scriptRCSelAddr(p, name) ?? usbJErr("gone") }
        let rcDestroy: @convention(block) () -> String = { [weak self] in self?.scriptRCDestroy() ?? usbJErr("gone") }
        let kread64: @convention(block) (String) -> String = { [weak self] a in self?.scriptKRead(a, 64) ?? usbJErr("gone") }
        let kread32: @convention(block) (String) -> String = { [weak self] a in self?.scriptKRead(a, 32) ?? usbJErr("gone") }
        let kread16: @convention(block) (String) -> String = { [weak self] a in self?.scriptKRead(a, 16) ?? usbJErr("gone") }
        let kread8: @convention(block) (String) -> String = { [weak self] a in self?.scriptKRead(a, 8) ?? usbJErr("gone") }
        let kwrite64: @convention(block) (String, String) -> String = { [weak self] a, v in self?.scriptKWrite(a, v, 64) ?? usbJErr("gone") }
        let kwrite32: @convention(block) (String, String) -> String = { [weak self] a, v in self?.scriptKWrite(a, v, 32) ?? usbJErr("gone") }
        let kwrite16: @convention(block) (String, String) -> String = { [weak self] a, v in self?.scriptKWrite(a, v, 16) ?? usbJErr("gone") }
        let kwrite8: @convention(block) (String, String) -> String = { [weak self] a, v in self?.scriptKWrite(a, v, 8) ?? usbJErr("gone") }
        let kreadBuf: @convention(block) (String, String) -> String = { [weak self] a, n in self?.scriptKReadBuf(a, n) ?? usbJErr("gone") }
        let kwriteBuf: @convention(block) (String, String) -> String = { [weak self] a, b in self?.scriptKWriteBuf(a, b) ?? usbJErr("gone") }
        let dlsymJS: @convention(block) (String) -> String = { [weak self] n in self?.scriptDlsym(n, signed: false) ?? usbJErr("gone") }
        let dlsymSignedJS: @convention(block) (String) -> String = { [weak self] n in self?.scriptDlsym(n, signed: true) ?? usbJErr("gone") }
        let stripPtrJS: @convention(block) (String) -> String = { [weak self] p in self?.scriptStripPtr(p) ?? usbJErr("gone") }
        let callAddr: @convention(block) (String, String) -> String = { [weak self] a, ar in self?.scriptCallAddr(a, ar) ?? usbJErr("gone") }
        let callNative: @convention(block) (String, String) -> String = { [weak self] n, ar in self?.scriptCallNative(n, ar) ?? usbJErr("gone") }
        let alloc: @convention(block) (String) -> String = { s in
            guard let n = UInt64(s), n > 0, n <= 256 * 1024 * 1024 else { return usbJErr("invalid size") }
            guard let p = malloc(Int(n)) else { return usbJErr("malloc failed") }
            return usbJSON(["ok": true, "ptr": usbHex(UInt64(UInt(bitPattern: p)))])
        }
        let allocString: @convention(block) (String) -> String = { s in
            guard let p = strdup(s) else { return usbJErr("strdup failed") }
            return usbJSON(["ok": true, "ptr": usbHex(UInt64(UInt(bitPattern: p)))])
        }
        let freeJS: @convention(block) (String) -> String = { p in
            if let a = usbParseU64(p), let raw = UnsafeMutableRawPointer(bitPattern: UInt(a)) {
                free(raw)
                return usbJSON(["ok": true])
            }
            return usbJErr("invalid pointer")
        }
        let memRead: @convention(block) (String, String) -> String = { p, nStr in
            guard let a = usbParseU64(p) else { return usbJErr("invalid pointer") }
            guard let n = Int(nStr), n > 0, n <= 64 * 1024 * 1024 else { return usbJErr("invalid size") }
            var data = Data(count: n)
            let ok = data.withUnsafeMutableBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return lara_usdbg_safe_mem_read(a, base, UInt64(n))
            }
            guard ok else { return usbJErr("memory read failed (unmapped or unreadable)") }
            return usbJSON(["ok": true, "data": data.base64EncodedString()])
        }
        let memWrite: @convention(block) (String, String) -> String = { p, b64 in
            guard let a = usbParseU64(p) else { return usbJErr("invalid pointer") }
            guard let d = Data(base64Encoded: b64) else { return usbJErr("invalid base64") }
            var ok = true
            d.withUnsafeBytes { buf in
                if let base = buf.baseAddress, d.count > 0 {
                    ok = lara_usdbg_safe_mem_write(a, base, UInt64(d.count))
                }
            }
            guard ok else { return usbJErr("memory write failed (unmapped or unwritable)") }
            return usbJSON(["ok": true, "written": d.count])
        }
        let sleepJS: @convention(block) (String) -> String = { msStr in
            let ms = min(max(UInt64(msStr) ?? 0, 0), 60000)
            usleep(useconds_t(ms * 1000))
            return usbJSON(["ok": true])
        }

        installJS("__readB64", readB64, in: ctx)
        installJS("__readText", readText, in: ctx)
        installJS("__writeB64", writeB64, in: ctx)
        installJS("__writeText", writeText, in: ctx)
        installJS("__plistRead", plistRead, in: ctx)
        installJS("__plistSetJson", plistSet, in: ctx)
        installJS("__plistRemove", plistRemove, in: ctx)
        installJS("__listdir", listdir, in: ctx)
        installJS("__stat", stat, in: ctx)
        installJS("__diag", diag, in: ctx)
        installJS("__backups", backups, in: ctx)
        installJS("__procExists", procExistsJS, in: ctx)
        installJS("__procList", procListJS, in: ctx)
        installJS("__pidOf", pidOfJS, in: ctx)
        installJS("__home", homeJS, in: ctx)
        installJS("__fileExists", fileExistsJS, in: ctx)
        installJS("__mkdir", mkdirJS, in: ctx)
        installJS("__remove", removeJS, in: ctx)
        installJS("__rename", renameJS, in: ctx)
        installJS("__copy", copyJS, in: ctx)
        installJS("__plistWriteJson", plistWriteJS, in: ctx)
        installJS("__kernelBase", kernelBaseJS, in: ctx)
        installJS("__ownProc", ownProcJS, in: ctx)
        installJS("__sharedSlideInfo", sharedSlideInfoJS, in: ctx)
        installJS("__wake", wakeJS, in: ctx)
        installJS("__notify", notifyJS, in: ctx)
        installJS("__b64enc", b64enc, in: ctx)
        installJS("__b64dec", b64dec, in: ctx)
        installJS("__cmd", cmd, in: ctx)
        installJS("__rcInitSpringboard", rcInitSB, in: ctx)
        installJS("__rcInitDaemon", rcInitD, in: ctx)
        installJS("__rcInitProcess", rcInitP, in: ctx)
        installJS("__rcReadB64", rcRead, in: ctx)
        installJS("__rcWriteB64", rcWrite, in: ctx)
        installJS("__rcDelete", rcDelete, in: ctx)
        installJS("__rcMkdir", rcMkdir, in: ctx)
        installJS("__rcCall", rcCall, in: ctx)
        installJS("__rcPid", rcPid, in: ctx)
        installJS("__rcMemRead", rcMemRead, in: ctx)
        installJS("__rcMemWrite", rcMemWrite, in: ctx)
        installJS("__rcAlloc", rcAlloc, in: ctx)
        installJS("__rcAllocString", rcAllocString, in: ctx)
        installJS("__rcFree", rcFree, in: ctx)
        installJS("__rcDlsym", rcDlsym, in: ctx)
        installJS("__rcCallAddr", rcCallAddr, in: ctx)
        installJS("__rcFileExists", rcFileExists, in: ctx)
        installJS("__rcFileSize", rcFileSize, in: ctx)
        installJS("__rcClassAddr", rcClassAddr, in: ctx)
        installJS("__rcSelAddr", rcSelAddr, in: ctx)
        installJS("__rcDestroy", rcDestroy, in: ctx)
        installJS("__kread64", kread64, in: ctx)
        installJS("__kread32", kread32, in: ctx)
        installJS("__kread16", kread16, in: ctx)
        installJS("__kread8", kread8, in: ctx)
        installJS("__kwrite64", kwrite64, in: ctx)
        installJS("__kwrite32", kwrite32, in: ctx)
        installJS("__kwrite16", kwrite16, in: ctx)
        installJS("__kwrite8", kwrite8, in: ctx)
        installJS("__kreadBuf", kreadBuf, in: ctx)
        installJS("__kwriteBuf", kwriteBuf, in: ctx)
        installJS("__dlsym", dlsymJS, in: ctx)
        installJS("__dlsymSigned", dlsymSignedJS, in: ctx)
        installJS("__stripPtr", stripPtrJS, in: ctx)
        installJS("__callAddr", callAddr, in: ctx)
        installJS("__callNative", callNative, in: ctx)
        installJS("__alloc", alloc, in: ctx)
        installJS("__allocString", allocString, in: ctx)
        installJS("__free", freeJS, in: ctx)
        installJS("__memRead", memRead, in: ctx)
        installJS("__memWrite", memWrite, in: ctx)
        installJS("__sleep", sleepJS, in: ctx)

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
