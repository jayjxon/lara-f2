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
import ImageIO

final class USBDebugServer: ObservableObject {
    static let shared = USBDebugServer()

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.roooot.lara.usbdebug", qos: .userInitiated)
    private let queueKey = DispatchSpecificKey<UInt8>()
    private let rcDestroyQueue = DispatchQueue(label: "com.roooot.lara.usbdebug.rcdestroy", qos: .utility)
    private let rcDestroyQueueKey = DispatchSpecificKey<UInt8>()
    private var activeConnections: [ObjectIdentifier: ConnectionState] = [:]
    private var totalBufferedBytes = 0
    private var listenerRetryAttempts = 0
    private var listenerRetryScheduled = false
    // vnodebychdir() calls chdir() (process-global); serialize kernel stat lookups.
    private let kernelStatLock = NSLock()
    // RemoteCall daemon session (SpringBoard session lives in laramgr.sbProc).
    private let rcSessionLock = NSLock()
    private var rcDaemonProc: RemoteCall?
    private var rcExtraSessions: [String: RemoteCall] = [:]
    private var rcGeneration: UInt64 = 0
    private var rcClosedForBackground = false
    private var rcInitInProgress: Set<String> = []
    private var rcSpringBoardInitInProgress = false
    private let scriptLock = NSLock()
    private let stateLock = NSLock()
    private var runningSnap = false
    private var startingSnap = false
    private var lastErrorSnap: String?
    private var daemonOwnedSnap = false
    // Listener ownership: the UI/debug-server setting owns "user"; daemon mode
    // owns "daemon". The listener stays up while any owner is present.
    private var activeOwners: Set<String> = []

    // SpringBoard RemoteCall UI-automation fallback symbol cache. Protected by
    // rcOpLock (all access happens inside withRCOperationLock).
    private var sbUISymbolPid: Int32 = 0
    private var sbUISymbolTask: UInt64 = 0
    private var sbUISymbols: [String: UInt64] = [:]
    private var sbUISelectors: [String: UInt64] = [:]
    private var sbUIIdleTimerOwned = false
    // Coalesced SpringBoard init waiters (main-thread protected).
    private var sbInitWaiters: [(Bool) -> Void] = []
    private var sbInitPumping = false
    private var sbInitAllowBackground = false
    private var sbInitLastError: String?
    private let uiGestureCancelLock = NSLock()
    private var uiGestureCancelGeneration: UInt64 = 0
    private let uiClipboardOpLock = NSLock()

    static func mutationsAllowed() -> Bool {
        UserDefaults.standard.bool(forKey: USBDebugDefaults.mutateKey)
    }

    @Published private(set) var isRunning = false
    @Published private(set) var lastError: String?
    @Published private(set) var isDaemonOwned = false

    private final class ConnectionState {
        var buffer = Data()
        var head: RequestHead?
        var timer: DispatchSourceTimer?
        var connection: NWConnection?
    }

    private struct RequestHead {
        let method: String
        let target: String
        let headers: [String: String]
        let contentLength: Int
        let bodyStart: Int
    }

    private init() {
        queue.setSpecific(key: queueKey, value: 1)
        rcDestroyQueue.setSpecific(key: rcDestroyQueueKey, value: 1)
        // Tear down the RemoteCall daemon session when the app leaves the foreground,
        // so a synthetic thread is not left parked in remotemanagementd. Only keep it
        // when daemon mode is genuinely keeping the process alive (audio healthy).
        // Delegate to LaraDaemon so the shared background decision can re-arm keepalive
        // before any destructive cleanup happens.
        NotificationCenter.default.addObserver(forName: UIApplication.didEnterBackgroundNotification,
                                               object: nil, queue: .main) { _ in
            LaraDaemon.shared.handleBackgroundNotification()
        }
        NotificationCenter.default.addObserver(forName: UIApplication.willTerminateNotification,
                                               object: nil, queue: nil) { [weak self] _ in
            // Never block termination on rcOpLock; snapshot/destroy asynchronously.
            self?.destroyDaemonSessionsNow()
        }
    }

    func stateSnapshot() -> (running: Bool, starting: Bool, lastError: String?, daemonOwned: Bool) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (runningSnap, startingSnap, lastErrorSnap, daemonOwnedSnap)
    }

    private func setRunningState(_ value: Bool) {
        stateLock.lock()
        runningSnap = value
        if value { startingSnap = false }
        stateLock.unlock()
        DispatchQueue.main.async { [weak self] in
            guard let self, self.isRunning != value else { return }
            self.isRunning = value
        }
    }

    private func setStartingState(_ value: Bool) {
        stateLock.lock()
        startingSnap = value
        stateLock.unlock()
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

    private func takeDaemonSessions(markClosed: Bool = false) -> [RemoteCall] {
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        rcGeneration &+= 1
        if markClosed { rcClosedForBackground = true }
        var all: [RemoteCall] = []
        if let proc = rcDaemonProc { all.append(proc) }
        all.append(contentsOf: rcExtraSessions.values)
        rcDaemonProc = nil
        rcExtraSessions.removeAll()
        return all
    }

    private func performDaemonSessionsDestroy(markClosed: Bool = false) {
        let all = takeDaemonSessions(markClosed: markClosed)
        withRCOp {
            for p in all { p.destroy() }
        }
        if !all.isEmpty {
            print("[usbdebug] destroyed \(all.count) daemon RC session(s) on background/stop")
        }
    }

    private func destroyDaemonSession() {
        rcDestroyQueue.async { [weak self] in
            self?.performDaemonSessionsDestroy()
        }
    }

    private func destroyDaemonSessions(createdAfter existing: Set<ObjectIdentifier>) {
        let remove: () -> [RemoteCall] = {
            self.rcSessionLock.lock()
            defer { self.rcSessionLock.unlock() }
            var out: [RemoteCall] = []
            if let proc = self.rcDaemonProc, !existing.contains(ObjectIdentifier(proc)) {
                out.append(proc)
                self.rcDaemonProc = nil
            }
            for (name, proc) in self.rcExtraSessions where !existing.contains(ObjectIdentifier(proc)) {
                out.append(proc)
                self.rcExtraSessions.removeValue(forKey: name)
            }
            if !out.isEmpty { self.rcGeneration &+= 1 }
            return out
        }
        let run = {
            let all = remove()
            self.withRCOp {
                for p in all { p.destroy() }
            }
        }
        if DispatchQueue.getSpecific(key: rcDestroyQueueKey) != nil {
            run()
        } else {
            rcDestroyQueue.sync(execute: run)
        }
    }

    private func daemonSessionIdentitySet() -> Set<ObjectIdentifier> {
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        var ids = Set<ObjectIdentifier>()
        if let proc = rcDaemonProc { ids.insert(ObjectIdentifier(proc)) }
        for proc in rcExtraSessions.values { ids.insert(ObjectIdentifier(proc)) }
        return ids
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

    private func onQueueSync<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil { return body() }
        return queue.sync(execute: body)
    }

    func start(owner: String = USBDebugDefaults.userOwner) {
        onQueueSync { self.startLocked(owner: owner) }
    }

    func stop(owner: String = USBDebugDefaults.userOwner) {
        onQueueSync { self.stopLocked(owner: owner) }
    }

    func destroyDaemonSessionsNow(completion: (() -> Void)? = nil,
                                  closeForBackground: Bool = true) {
        rcDestroyQueue.async { [weak self] in
            self?.performDaemonSessionsDestroy(markClosed: closeForBackground)
            completion?()
        }
    }

    /// Re-open the RemoteCall gate when the app returns to the foreground.
    func noteForeground() {
        rcSessionLock.lock()
        rcClosedForBackground = false
        rcSessionLock.unlock()
    }

    private func startLocked(owner: String) {
        activeOwners.insert(owner)
        setDaemonOwned(activeOwners.contains(USBDebugDefaults.daemonOwner))
        if listener != nil {
            setStartingState(!stateSnapshot().running)
            return
        }
        listenerRetryAttempts = 0
        createListenerLocked()
    }

    private func createListenerLocked() {
        guard listener == nil else { return }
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
            setStartingState(true)
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                guard let self, let listener, self.listener === listener else { return }
                switch state {
                case .ready:
                    self.listenerRetryAttempts = 0
                    self.setRunningState(true)
                    self.setLastError(nil)
                    print("[usbdebug] listening on \(USBDebugServer.allowLAN() ? "0.0.0.0" : "127.0.0.1"):\(port.rawValue)")
                case .waiting(let err):
                    self.setRunningState(false)
                    self.setStartingState(false)
                    self.setLastError("listener waiting: \(err.localizedDescription)")
                    print("[usbdebug] listener waiting: \(err)")
                case .failed(let err):
                    listener.cancel()
                    if self.listener === listener { self.listener = nil }
                    self.setStartingState(false)
                    self.setRunningState(false)
                    self.setLastError(err.localizedDescription)
                    self.closeAllConnectionsLocked()
                    print("[usbdebug] listener failed: \(err)")
                    self.scheduleListenerRetryIfNeededLocked()
                case .cancelled:
                    if self.listener === listener {
                        self.listener = nil
                        self.setStartingState(false)
                        self.setRunningState(false)
                    }
                default:
                    break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                self?.handle(connection)
            }
            listener.start(queue: queue)
        } catch {
            setStartingState(false)
            setRunningState(false)
            setLastError(error.localizedDescription)
            print("[usbdebug] could not create listener: \(error)")
            scheduleListenerRetryIfNeededLocked()
        }
    }

    private func scheduleListenerRetryIfNeededLocked() {
        guard !activeOwners.isEmpty, listener == nil, !listenerRetryScheduled else { return }
        guard listenerRetryAttempts < 3 else { return }
        listenerRetryAttempts += 1
        listenerRetryScheduled = true
        queue.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            guard let self else { return }
            self.listenerRetryScheduled = false
            guard !self.activeOwners.isEmpty, self.listener == nil else { return }
            self.createListenerLocked()
        }
    }

    private func stopLocked(owner: String) {
        activeOwners.remove(owner)
        setDaemonOwned(activeOwners.contains(USBDebugDefaults.daemonOwner))
        guard activeOwners.isEmpty else { return }
        listenerRetryScheduled = false
        listenerRetryAttempts = 0
        listener?.stateUpdateHandler = nil
        listener?.cancel()
        listener = nil
        setStartingState(false)
        setRunningState(false)
        setLastError(nil)
        closeAllConnectionsLocked()
        destroyDaemonSession()
    }

    private func cancelConnectionTimer(_ state: ConnectionState) {
        state.timer?.cancel()
        state.timer = nil
    }

    private func clearConnectionBufferLocked(_ state: ConnectionState) {
        let n = state.buffer.count
        if n > 0 {
            totalBufferedBytes = max(0, totalBufferedBytes - n)
            state.buffer.removeAll(keepingCapacity: false)
        }
    }

    private func removeConnectionLocked(_ id: ObjectIdentifier) {
        if let state = activeConnections.removeValue(forKey: id) {
            cancelConnectionTimer(state)
            clearConnectionBufferLocked(state)
        }
    }

    private func closeAllConnectionsLocked() {
        for (_, state) in activeConnections {
            cancelConnectionTimer(state)
            clearConnectionBufferLocked(state)
            state.connection?.cancel()
        }
        totalBufferedBytes = 0
        activeConnections.removeAll()
    }

    private func handle(_ connection: NWConnection) {
        if activeConnections.count >= USBDebugLimits.maxConnections {
            connection.start(queue: queue)
            sendAndClose(connection, status: "503 Service Unavailable")
            return
        }
        let id = ObjectIdentifier(connection)
        let state = ConnectionState()
        state.connection = connection
        activeConnections[id] = state
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + USBDebugLimits.connectionTimeout, repeating: .never)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.cancelConnectionTimer(state)
            self.sendAndClose(connection, status: "408 Request Timeout")
        }
        state.timer = timer
        timer.resume()
        connection.stateUpdateHandler = { [weak self] newState in
            switch newState {
            case .cancelled, .failed(_):
                self?.removeConnectionLocked(id)
            default:
                break
            }
        }
        connection.start(queue: queue)
        receive(on: connection, state: state)
    }

    private enum ParseResult {
        case incomplete
        case request(RequestHead)
        case error(Int, String, String)
        case jsonError(Int, String, [String: Any])
    }

    private static let headerTerminator = Data("\r\n\r\n".utf8)

    private func parseHead(_ buffer: Data) -> ParseResult {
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
        // Authenticate from headers before accepting/buffering any body.
        guard authorized(headers: headers) else {
            return .error(401, "Unauthorized", "Missing or invalid X-Lara-Token. Check Settings → USB / Remote Debug.")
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
            if targetPath == "/v1/rpc" {
                let body: [String: Any] = [
                    "jsonrpc": "2.0",
                    "id": NSNull(),
                    "error": [
                        "code": -32600,
                        "message": "Request too large (max \(USBDebugLimits.maxRPCBodyBytes) bytes)",
                    ],
                ]
                return .jsonError(413, "Payload Too Large", body)
            }
            return .error(413, "Payload Too Large", "Body exceeds \(bodyCap) byte limit")
        }
        return .request(RequestHead(method: method, target: target, headers: headers,
                                    contentLength: contentLength, bodyStart: headerEnd.upperBound))
    }

    private func authorized(headers: [String: String]) -> Bool {
        guard let supplied = headers[USBDebugDefaults.tokenHeader], !supplied.isEmpty else { return false }
        let expected = USBDebugServer.currentToken()
        let a = Array(supplied.utf8)
        let b = Array(expected.utf8)
        guard a.count == b.count, !a.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    private func receive(on connection: NWConnection, state: ConnectionState) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: USBDebugLimits.receiveChunkBytes) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if let data = data, !data.isEmpty {
                let before = state.buffer.count
                state.buffer.append(data)
                self.totalBufferedBytes += state.buffer.count - before
                if state.head == nil {
                    if let headerEnd = state.buffer.range(of: USBDebugServer.headerTerminator) {
                        if headerEnd.lowerBound > USBDebugLimits.maxHeaderBytes {
                            self.clearConnectionBufferLocked(state)
                            self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                            return
                        }
                    } else if state.buffer.count > USBDebugLimits.maxHeaderBytes {
                        self.clearConnectionBufferLocked(state)
                        self.sendAndClose(connection, status: "431 Request Header Fields Too Large")
                        return
                    }
                    switch self.parseHead(state.buffer) {
                    case .incomplete:
                        break
                    case .request(let head):
                        // Authenticate from headers before buffering any body.
                        guard self.authorized(headers: head.headers) else {
                            self.clearConnectionBufferLocked(state)
                            self.sendResponse(.text(401, "Unauthorized",
                                                    "Missing or invalid X-Lara-Token. Check Settings → USB / Remote Debug."),
                                              on: connection)
                            return
                        }
                        state.head = head
                        if head.contentLength == 0 {
                            let req = Request(method: head.method, target: head.target,
                                              headers: head.headers, body: Data())
                            self.cancelConnectionTimer(state)
                            self.clearConnectionBufferLocked(state)
                            self.dispatch(req, on: connection)
                            return
                        }
                    case .error(let status, let reason, let message):
                        self.clearConnectionBufferLocked(state)
                        self.sendResponse(.text(status, reason, message), on: connection)
                        return
                    case .jsonError(let status, let reason, let body):
                        self.clearConnectionBufferLocked(state)
                        self.sendResponse(.json(status, reason, body), on: connection)
                        return
                    }
                }
                if let head = state.head {
                    let total = head.bodyStart + head.contentLength
                    if state.buffer.count >= total {
                        let body = state.buffer.subdata(in: head.bodyStart..<total)
                        let req = Request(method: head.method, target: head.target,
                                          headers: head.headers, body: body)
                        self.cancelConnectionTimer(state)
                        self.clearConnectionBufferLocked(state)
                        self.dispatch(req, on: connection)
                        return
                    }
                }
                if self.totalBufferedBytes > USBDebugLimits.maxTotalBufferedBytes {
                    self.clearConnectionBufferLocked(state)
                    self.sendAndClose(connection, status: "503 Service Unavailable")
                    return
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

    private struct MgrSnapshot {
        let dsready: Bool
        let vfsready: Bool
        let sbxready: Bool
        let rcready: Bool
        let hasOffsets: Bool
        let sbProc: RemoteCall?
    }

    private func mgrSnapshot() -> MgrSnapshot {
        let snap = laramgr.shared.stateSnapshot()
        return MgrSnapshot(dsready: snap.dsready, vfsready: snap.vfsready,
                           sbxready: snap.sbxready, rcready: snap.rcready,
                           hasOffsets: snap.hasOffsets, sbProc: snap.sbProc)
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
            "banner": "DANGER: this bridge can read and overwrite system files through kernel VFS primitives. A wrong path or value can boot-loop the device or erase data. Use only on a device you own, read the target first, and verify after every write.",
            "mutationsAllowed": USBDebugServer.mutationsAllowed(),
            "mutationPolicy": [
                "Mutating HTTP endpoints execute immediately when the request is authenticated with X-Lara-Token and 'Allow Dangerous Writes' is enabled on the device.",
                "When 'Allow Dangerous Writes' is disabled, mutating endpoints return 403 Forbidden and make no changes.",
                "There is no second step. Read and verify the target first; mutating responses include an X-Lara-Danger header and /backups lists automatic backups.",
            ],
            "rpcPolicy": [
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
                ["method": "GET", "path": "/rc/file", "danger": "CRITICAL-READ",
                 "warning": "Intrusive RemoteCall read executed inside the target process (remotemanagementd/SpringBoard sessions only); a synthetic thread is parked in the target."],
                ["method": "PUT", "path": "/rc/file", "danger": "CRITICAL",
                 "warning": "RemoteCall write executed inside the target process; backup + hash verify. Reading is intrusive (synthetic thread parked in target)."],
                ["method": "POST", "path": "/rc/delete", "danger": "CRITICAL",
                 "warning": "RemoteCall unlink executed inside the target process."],
                ["method": "POST", "path": "/rc/mkdir", "danger": "CRITICAL",
                 "warning": "RemoteCall mkdir executed inside the target process."],
                ["method": "POST", "path": "/cmd rcinit_*/rcdestroy/signal_*", "danger": "CRITICAL",
                 "warning": "RemoteCall session init/teardown hijacks a target thread briefly; signal sends POSIX signal to remotemanagementd."],
                ["method": "POST", "path": "/script", "danger": "CRITICAL",
                 "warning": "Arbitrary JavaScript execution in lara with VFS/plist/RemoteCall/kernel/native-call access; script runs with full lara privileges."],
            ],
        ]
    }

    private func route(_ req: Request) -> Response {
        guard authorized(headers: req.headers) else {
            return .text(401, "Unauthorized", "Missing or invalid X-Lara-Token. Check Settings → USB / Remote Debug.")
        }

        let url = URL(string: req.target) ?? URL(fileURLWithPath: "/")
        let path = url.path
        let query = queryItems(url)

        // Read a script path once and reuse the exact bytes for execution
        // (prevents /script?path= TOCTOU).
        var scriptSourceData: Data? = nil
        if req.method == "POST", path == "/script",
           let scriptPath = query["path"], !scriptPath.isEmpty {
            guard isValidPath(scriptPath) else {
                return .badRequest("Invalid ?path=")
            }
            switch readFile(scriptPath) {
            case .success(let data):
                scriptSourceData = data
            case .failure(let err):
                return .from(err)
            }
        }

        // Every mutating operation requires 'Allow Dangerous Writes' in Settings.
        // Authenticated requests execute directly once that toggle is enabled.
        var mutationDanger: (level: String, warning: String)? = nil
        if let danger = dangerInfo(req, path, query, scriptData: scriptSourceData) {
            guard USBDebugServer.mutationsAllowed() else {
                return .forbidden(
                    "DANGER: dangerous writes are DISABLED. Enable 'Allow Dangerous Writes' in lara-f2 Settings → USB / Remote Debug first.\n"
                    + "No changes were made.\n\(danger.warning)\n")
            }
            mutationDanger = danger
            print("[usbdebug] ALLOWED \(danger.level): \(req.method) \(path)")
        }

        let sensitiveWarning = sensitiveReadWarning(query["path"])
        let readHeaders = sensitiveWarning.map { [USBDebugDefaults.dangerHeader: $0] } ?? [:]

        let response: Response = {
            switch (req.method, path) {
            case ("GET", "/v1/status"):
                return .ok(v1StatusObject())

            case ("GET", "/v1/capabilities"):
                return .ok(v1CapabilitiesObject())

            case ("POST", "/v1/rpc"):
                return handleV1RPC(req)

            case ("GET", "/status"):
                let snap = mgrSnapshot()
                let serverState = stateSnapshot()
                return .ok([
                    "debugServer": [
                        "running": serverState.running,
                        "starting": serverState.starting,
                        "daemonOwned": serverState.daemonOwned,
                        "lastError": serverState.lastError.map { $0 as Any } ?? NSNull(),
                    ] as [String: Any],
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
                        case "bool":
                            let lowered = raw.lowercased()
                            guard lowered == "true" || lowered == "false" || lowered == "1" || lowered == "0" else {
                                return .badRequest("bool value must be true/false/1/0")
                            }
                            value = (lowered == "true" || lowered == "1")
                        case "int":
                            guard let parsed = Int(raw) else {
                                return .badRequest("int value must be an integer")
                            }
                            value = parsed
                        case "string":
                            value = raw
                        default:
                            return .badRequest("type must be string, int, or bool")
                        }
                    }
                    switch mutatePlist(target, keyPath: keyPath, op: op, value: value) {
                    case .success: return .okText("DANGER COMPLETED: \(op) \(keyPath) in \(target)\n")
                    case .failure(let err): return .from(err)
                    }
                }

            case ("POST", "/script"):
                let source: String?
                if let scriptPath = query["path"], !scriptPath.isEmpty {
                    guard let data = scriptSourceData else {
                        return .badRequest("Script path was not readable")
                    }
                    source = String(data: data, encoding: .utf8)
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
        }()
        if let danger = mutationDanger {
            var tagged = response
            tagged.extraHeaders[USBDebugDefaults.dangerHeader] = "\(danger.level): \(danger.warning)"
            return tagged
        }
        return response
    }

    // MARK: - Danger / mutation gate

    private func dangerInfo(_ req: Request, _ path: String, _ query: [String: String],
                            scriptData: Data? = nil) -> (level: String, warning: String)? {
        switch (req.method, path) {
        case ("PUT", "/file"):
            let target = query["path"] ?? "(unknown)"
            return ("CRITICAL", "DANGER: in-place kernel VFS overwrite of \(target). New bytes must be <= original size; a wrong path or truncated content can corrupt system configuration or cause a boot loop. The original is backed up to Documents/USBDebugBackups/ first. Verify the target by reading it first.")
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
            let scriptPath = query["path"]
            let bytes = (scriptPath?.isEmpty == false ? (scriptData?.count ?? 0) : req.body.count)
            let origin = (scriptPath?.isEmpty == false) ? "from \(scriptPath ?? "")" : "body"
            return ("CRITICAL", "DANGER: arbitrary JavaScript execution inside lara (\(bytes)-byte script \(origin)). The script has full process privileges: VFS overwrites, plist mutation, RemoteCall in SpringBoard/daemons, kernel R/W, native symbol calls. It can modify system files and cause a boot loop or panic. Ensure Dangerous Writes is intentional, review the script, and keep backups.")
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

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func queryItems(_ url: URL) -> [String: String] {
        var out: [String: String] = [:]
        for item in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] {
            out[item.name] = item.value ?? ""
        }
        return out
    }

    private func isValidPath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), !path.isEmpty else { return false }
        // Reject NUL and control characters: C VFS calls truncate at NUL, which
        // would let the validated path differ from the path actually executed.
        for scalar in path.unicodeScalars {
            if scalar.value == 0 || scalar.value < 0x20 || scalar.value == 0x7F {
                return false
            }
        }
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        if parts.contains("..") { return false }
        return path.utf8.count <= 4096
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

        static func insufficientStorage(_ message: String) -> FSError {
            FSError(status: 507, reason: "Insufficient Storage", message: message)
        }
    }

    private func appWritable(_ path: String) -> Bool {
        USBDebugPaths.isAppWritable(path)
    }

    /// Reads a file through the kernel VFS. Returns nil when VFS is unavailable,
    /// the read fails, or the file exceeds maxBytes.
    private func vfsReadAll(_ path: String, maxBytes: Int) -> Data? {
        var result = Data()
        let chunkSize = USBDebugLimits.fileChunkBytes
        var offset: off_t = 0
        while true {
            var buf = [UInt8](repeating: 0, count: chunkSize)
            let n = vfs_read(path, &buf, chunkSize, offset)
            if n < 0 { return nil }
            if n == 0 { return result }
            if result.count + Int(n) > maxBytes { return nil }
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

    private func localFileSize(_ path: String) -> Int? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let n = attrs[.size] as? NSNumber else { return nil }
        return n.intValue
    }

    private func readLocalFileCapped(_ path: String, maxBytes: Int) -> Result<Data, FSError> {
        if let size = localFileSize(path), size > maxBytes {
            return .failure(.payloadTooLarge("File exceeds \(maxBytes) byte read cap"))
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            if data.count > maxBytes {
                return .failure(.payloadTooLarge("File exceeds \(maxBytes) byte read cap"))
            }
            return .success(data)
        } catch {
            return .failure(.notFound("\(error)"))
        }
    }

    private func readLocalRangeCapped(_ path: String, offset: Int64, length: Int64) -> Result<Data, FSError> {
        guard length > 0, length <= Int64(USBDebugLimits.maxRCTargetBytes) else {
            return .failure(.payloadTooLarge("Invalid range length"))
        }
        do {
            let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
            defer { try? handle.close() }
            try handle.seek(toOffset: UInt64(max(0, offset)))
            let data = try handle.read(upToCount: Int(length)) ?? Data()
            return .success(data)
        } catch {
            return .failure(.notFound("\(error)"))
        }
    }

    private func readFile(_ path: String) -> Result<Data, FSError> {
        USBDebugLocks.vfs.lock()
        defer { USBDebugLocks.vfs.unlock() }
        let maxBytes = USBDebugLimits.maxFileReadBytes
        if appWritable(path) {
            return readLocalFileCapped(path, maxBytes: maxBytes)
        }
        let snap = laramgr.shared.stateSnapshot()
        guard vfs_isready() || snap.sbxready else {
            return .failure(.serviceUnavailable("VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready() {
            let sz = vfs_filesize(path)
            if sz > Int64(maxBytes) {
                return .failure(.payloadTooLarge("File exceeds \(maxBytes) byte read cap"))
            }
            if let data = vfsReadAll(path, maxBytes: maxBytes) {
                return .success(data)
            }
        }
        if let size = localFileSize(path), size > maxBytes {
            return .failure(.payloadTooLarge("File exceeds \(maxBytes) byte read cap"))
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            if data.count > maxBytes {
                return .failure(.payloadTooLarge("File exceeds \(maxBytes) byte read cap"))
            }
            return .success(data)
        } catch {
            return .failure(.forbidden("Cannot read \(path): \(error) (SBX escape may be needed)"))
        }
    }

    private func pruneBackupsLocked(reserving newBytes: Int) {
        let dir = USBDebugPaths.backupsDirectory
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
        var entries: [(name: String, url: URL, size: Int)] = []
        for name in names {
            let url = dir.appendingPathComponent(name)
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else { continue }
            let sz = localFileSize(url.path) ?? 0
            entries.append((name, url, sz))
        }
        entries.sort { $0.name < $1.name }
        var total = entries.reduce(0) { $0 + $1.size }
        var count = entries.count
        var idx = 0
        while idx < entries.count &&
                (count >= USBDebugLimits.maxBackupFiles ||
                 total + newBytes > USBDebugLimits.maxBackupTotalBytes) {
            let entry = entries[idx]
            do {
                try FileManager.default.removeItem(at: entry.url)
                total -= entry.size
                count -= 1
            } catch {}
            idx += 1
        }
    }

    private func backup(_ path: String, original: Data) -> Result<Void, FSError> {
        USBDebugLocks.vfs.lock()
        defer { USBDebugLocks.vfs.unlock() }
        guard original.count <= USBDebugLimits.maxBackupTotalBytes else {
            return .failure(.insufficientStorage("backup exceeds total backup storage cap"))
        }
        let dir = USBDebugPaths.backupsDirectory
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            print("[usbdebug] backup FAILED (directory) -> \(dir.path): \(error)")
            return .failure(.insufficientStorage("backup directory failed: \(error.localizedDescription)"))
        }
        pruneBackupsLocked(reserving: original.count)
        let name = (path as NSString).lastPathComponent
        let ms = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let suffix = USBDebugServer.randomHex(USBDebugDefaults.backupSuffixBytes) ?? String(UUID().uuidString.prefix(8))
        let dest = dir.appendingPathComponent("\(ms)_\(suffix)_\(name)")
        do {
            try original.write(to: dest, options: .atomic)
            let written = localFileSize(dest.path)
            guard written == original.count else {
                try? FileManager.default.removeItem(at: dest)
                return .failure(.insufficientStorage("backup size verification failed"))
            }
            print("[usbdebug] backup -> \(dest.path)")
            return .success(())
        } catch {
            print("[usbdebug] backup FAILED -> \(dest.path): \(error)")
            return .failure(.insufficientStorage("backup write failed: \(error.localizedDescription)"))
        }
    }

    private func padWithNewlines(_ data: Data, to size: Int) -> Data {
        var padded = data
        while padded.count < size { padded.append(0x0A) }
        return padded
    }

    private func writeFile(_ path: String, _ data: Data) -> Result<Void, FSError> {
        USBDebugLocks.vfs.lock()
        defer { USBDebugLocks.vfs.unlock() }
        if appWritable(path) {
            if FileManager.default.fileExists(atPath: path) {
                switch readLocalFileCapped(path, maxBytes: USBDebugLimits.maxFileReadBytes) {
                case .failure(let err):
                    return .failure(.serverError("Cannot read existing app-writable target for backup: \(err.message)"))
                case .success(let original):
                    if case .failure(let backupErr) = backup(path, original: original) {
                        return .failure(backupErr)
                    }
                }
            }
            do {
                try data.write(to: URL(fileURLWithPath: path), options: .atomic)
                return .success(())
            } catch {
                return .failure(.serverError("\(error)"))
            }
        }
        guard laramgr.shared.stateSnapshot().vfsready else {
            return .failure(.serviceUnavailable("VFS not ready. Run Exploit, then Initialize System first."))
        }
        let original: Data
        switch readFile(path) {
        case .success(let data): original = data
        case .failure(let err): return .failure(err)
        }
        guard data.count <= original.count else {
            return .failure(.payloadTooLarge(
                "vfs_overwritefile cannot grow a file (\(data.count) > \(original.count)). For plists use POST /plist, which pads and compacts automatically."))
        }
        if case .failure(let err) = backup(path, original: original) {
            return .failure(err)
        }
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
        USBDebugLocks.vfs.lock()
        defer { USBDebugLocks.vfs.unlock() }
        // Read the target once so parsing and original-size accounting use the
        // same snapshot (no concurrent read/rewrite race).
        let original: Data
        switch readFile(path) {
        case .failure(let err): return .failure(err)
        case .success(let data): original = data
        }
        var fmt = PropertyListSerialization.PropertyListFormat.xml
        guard let rootAny = try? PropertyListSerialization.propertyList(from: original,
                                                                        options: [.mutableContainersAndLeaves],
                                                                        format: &fmt) else {
            return .failure(.unprocessable("Cannot read plist \(path)"))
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

    private func listDirectoryCapped(_ path: String, limit: Int) -> (names: [String], total: Int)? {
        guard let dir = opendir(path) else { return nil }
        defer { closedir(dir) }
        var names: [String] = []
        var total = 0
        while let ent = readdir(dir) {
            let entry = ent.pointee
            let name = withUnsafePointer(to: entry.d_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self,
                                      capacity: MemoryLayout.size(ofValue: entry.d_name)) { cstr in
                    String(cString: cstr)
                }
            }
            if name == "." || name == ".." { continue }
            total += 1
            if names.count < max(0, limit) { names.append(name) }
        }
        return (names, total)
    }

    private func handleListDir(_ target: String, limit: Int, headers: [String: String]) -> Response {
        guard vfs_isready() else {
            return .serviceUnavailable("VFS not ready. Run Exploit, then Initialize System first.")
        }

        // 1) SBX/POSIX listing: works for mobile-owned dirs after SBX escape,
        //    where kernel namecache resolvepath often fails on deep components
        //    (e.g. 'mobile' not in ncache under /private/var). Streamed with
        //    readdir so huge directories are not materialized in memory.
        if let listing = listDirectoryCapped(target, limit: limit) {
            var out: [[String: Any]] = []
            for name in listing.names {
                let u = URL(fileURLWithPath: target).appendingPathComponent(name)
                let vals = try? u.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                let isDir = vals?.isDirectory == true
                let t = vals?.isSymbolicLink == true ? 10 : (isDir ? 4 : 8)
                let kind = USBDebugServer.vfsEntryKinds[t] ?? "unknown"
                out.append(["name": name, "type": t, "kind": kind, "isDir": isDir])
            }
            return directoryResponse(path: target, count: listing.total, limit: limit,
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
        USBDebugLocks.vfs.lock()
        defer { USBDebugLocks.vfs.unlock() }
        if appWritable(path) {
            return readLocalRangeCapped(path, offset: offset, length: length)
        }
        let snap = laramgr.shared.stateSnapshot()
        guard vfs_isready() || snap.sbxready else {
            return .failure(.serviceUnavailable("VFS/SBX not ready. Run Exploit, then Initialize System first."))
        }
        if vfs_isready(), let data = vfsReadRange(path, offset: offset, length: length) {
            return .success(data)
        }
        do {
            let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
            defer { try? handle.close() }
            try handle.seek(toOffset: UInt64(max(0, offset)))
            let data = try handle.read(upToCount: Int(length)) ?? Data()
            return .success(data)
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
        let daemonName = daemonProc?.processName ?? ""
        let daemonAlive = daemonProc?.isTargetAlive ?? false
        rcSessionLock.unlock()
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
            "rcDaemonAlive": daemonAlive,
            "mutationsAllowed": USBDebugServer.mutationsAllowed(),
            "lan": USBDebugServer.allowLAN(),
            "port": Int(USBDebugServer.configuredPort()),
        ])
    }

    private func backupsResponse() -> Response {
        let dir = USBDebugPaths.backupsDirectory
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else {
            return .ok(["count": 0, "total": 0, "backups": [Any]()])
        }
        let sorted = names.sorted()
        let shown = Array(sorted.suffix(USBDebugLimits.maxBackupFiles))
        var arr: [[String: Any]] = []
        for name in shown {
            let p = dir.appendingPathComponent(name).path
            var sz: Int64 = -1
            if let attrs = try? FileManager.default.attributesOfItem(atPath: p),
               let n = attrs[.size] as? NSNumber {
                sz = n.int64Value
            }
            arr.append(["name": name, "size": Int(sz)])
        }
        return .ok(["count": arr.count, "total": sorted.count, "backups": arr])
    }

    private func handleTree(_ target: String, depth: Int, max: Int,
                            headers: [String: String]) -> Response {
        var entries: [[String: Any]] = []
        var truncated = false
        guard listDirectoryCapped(target, limit: 0) != nil else {
            return .notFound("SBX contentsOfDirectory failed for \(target) (sandbox-denied dirs cannot be tree-walked; try /listdir, which falls back to kernel enumeration)")
        }
        func walk(dir: String, remaining: Int) {
            if entries.count >= max { truncated = true; return }
            let capacity = max - entries.count
            guard let listing = listDirectoryCapped(dir, limit: capacity) else { return }
            if listing.total > listing.names.count { truncated = true }
            for name in listing.names.sorted() {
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
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        return body()
    }

    /// Serialize external RemoteCall destruction (laramgr SpringBoard session
    /// teardown) with in-flight server RC operations.
    @discardableResult
    func withRCOperationLock<T>(_ body: () -> T) -> T {
        withRCOp(body)
    }

    private func rcLiveSessionLocked(_ process: String) -> RemoteCall? {
        if process == USBDebugTarget.springBoard {
            guard let p = laramgr.shared.stateSnapshot().sbProc,
                  p.isTargetAlive, !p.isBroken else { return nil }
            return p
        }
        rcSessionLock.lock()
        defer { rcSessionLock.unlock() }
        let p = (process == USBDebugTarget.daemon) ? rcDaemonProc : rcExtraSessions[process]
        guard let p, p.isTargetAlive, !p.isBroken else { return nil }
        return p
    }

    private func rcSession(process: String) -> RemoteCall? {
        if process == USBDebugTarget.springBoard {
            guard let p = laramgr.shared.stateSnapshot().sbProc,
                  p.isTargetAlive, !p.isBroken else { return nil }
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
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        guard !ch_remote_is_quiesced(), proc.isTargetAlive, !proc.isBroken else { return 0 }
        var argsCopy = args
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                proc.doStable(withTimeout: USBDebugLimits.rcCallTimeoutMillis,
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

    private func rcFileSize(_ proc: RemoteCall, _ path: String) -> Result<Int64, FSError> {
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
        let sz = Int64(bitPattern: rcCallRaw(proc, "lseek", [UInt64(bitPattern: fd), 0, 2]))
        guard sz >= 0 else {
            return .failure(.serverError("RC lseek failed for \(path) errno=[\(rcErrno(proc))]"))
        }
        return .success(sz)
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
        let chunk = USBDebugLimits.fileChunkBytes
        // Stage the complete payload in target memory BEFORE opening or
        // truncating the destination, so staging/mmap failures never destroy
        // the existing file.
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

        let scratch: UInt64
        switch rcStagePath(proc, path) {
        case .success(let ptr): scratch = ptr
        case .failure(let err): return .failure(err)
        }

        // Open WITHOUT O_TRUNC; only truncate after the full write succeeds.
        let fd = Int64(bitPattern: rcCallRaw(proc, "open", [scratch,
                                                            USBDebugTarget.openWriteCreate,
                                                            USBDebugTarget.fileMode]))
        guard fd >= 0 else {
            return .failure(.forbidden("RC open-for-write failed for \(path) errno=[\(rcErrno(proc))]"))
        }
        defer { _ = rcCallRaw(proc, "close", [UInt64(bitPattern: fd)]) }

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
        let tr = Int32(bitPattern: UInt32(truncatingIfNeeded: rcCallRaw(proc, "ftruncate",
                                                                        [UInt64(bitPattern: fd), UInt64(data.count)])))
        guard tr == 0 else {
            return .failure(.serverError("RC ftruncate failed errno=[\(rcErrno(proc))]"))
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
            switch rcFileSize(proc, target) {
            case .success(let size):
                guard size <= Int64(USBDebugLimits.maxRCTargetBytes) else {
                    return .failure(.payloadTooLarge("Target file is \(size) bytes (> \(USBDebugLimits.maxRCTargetBytes)); refusing to overwrite with a truncated backup"))
                }
            case .failure:
                if orig.count >= USBDebugLimits.maxRCTargetBytes {
                    return .failure(.payloadTooLarge("Target file reached \(USBDebugLimits.maxRCTargetBytes) byte backup cap and could not be sized; refusing to overwrite"))
                }
            }
            switch backup(target, original: orig) {
            case .success:
                backupNote = "backed up \(orig.count) bytes"
            case .failure(let err):
                return .failure(FSError(status: err.status, reason: err.reason,
                                        message: "Backup failed, refusing to overwrite \(target): \(err.message)"))
            }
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
            // Read one extra byte to detect trailing bytes left from a larger file.
            var verified = false
            if case .success(let back) = rcReadFile(proc, target, maxBytes: data.count + 1),
               back.count == data.count {
                verified = (sha256Hex(back) == sha256Hex(data))
            }
            guard verified else {
                return .failure(.serverError("RC write verification failed after writing \(data.count) bytes to \(target) (\(backupNote)); refusing to report success"))
            }
            return .success(RCWriteOutcome(backupNote: backupNote, verified: true))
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
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        guard let proc = rcLiveSessionLocked(procName) else {
            return .conflict("No live RemoteCall session for \(procName). Init SpringBoard first (POST /cmd rcinit_springboard), then \(procName == USBDebugTarget.daemon ? "POST /cmd rcinit_remotemanagementd" : "it is the SpringBoard session").")
        }
        switch rcReadFile(proc, target, maxBytes: maxBytes) {
        case .success(let data): return .bytes(data, headers: headers)
        case .failure(let err): return .from(err, headers: headers)
        }
    }

    private func handleRCWrite(_ procName: String, _ target: String, _ data: Data) -> Response {
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        guard let proc = rcLiveSessionLocked(procName) else {
            return .conflict("No live RemoteCall session for \(procName); init it first (POST /cmd).")
        }
        switch rcWriteFileBackedUp(proc, target, data) {
        case .failure(let err):
            return .from(err)
        case .success(let outcome):
            return .okText("DANGER COMPLETED: RC wrote \(data.count) bytes to \(target) inside \(procName); \(outcome.backupNote); verified=1\n")
        }
    }

    private func handleRCFsOp(_ procName: String, _ target: String, op: String) -> Response {
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        guard let proc = rcLiveSessionLocked(procName) else {
            return .conflict("No live RemoteCall session for \(procName); init it first (POST /cmd).")
        }
        switch rcFsOp(proc, target, op: op) {
        case .success:
            return .okText("DANGER COMPLETED: RC \(op) \(target) inside \(procName)\n")
        case .failure(let err):
            return .from(err)
        }
    }

    private func rcInitSpringBoard() -> Response {
        let snapshot = laramgr.shared.stateSnapshot()
        if snapshot.rcready, let existing = snapshot.sbProc,
           existing.isTargetAlive, !existing.isBroken {
            return .ok(["ok": true, "already": true, "rcready": true],
                       headers: [USBDebugDefaults.dangerHeader: "CRITICAL: RemoteCall session already active"])
        }
        let result = ensureSpringBoardAutomationSession(allowAutoInit: true,
                                                        allowBackground: true,
                                                        timeout: USBDebugLimits.rcInitTimeout)
        let fresh = laramgr.shared.stateSnapshot()
        switch result {
        case .success:
            return .json(200, "OK", ["ok": true, "rcready": fresh.rcready, "error": ""])
        case .failure(let err):
            return .json(500, "Error", ["ok": false, "rcready": fresh.rcready,
                                         "error": sbSanitizedError(err.message)])
        }
    }

    private func rcInitDaemon() -> Response {
        let snapshot = laramgr.shared.stateSnapshot()
        guard let sb = snapshot.sbProc, sb.isTargetAlive, !sb.isBroken else {
            return .conflict("SpringBoard RemoteCall session required first (POST /cmd rcinit_springboard)")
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
        let pidOpt: pid_t? = withRCOp {
            guard let proc = rcLiveSessionLocked(USBDebugTarget.daemon) else { return nil }
            return proc.pid
        }
        guard let pid = pidOpt else {
            return .conflict("A live remotemanagementd RemoteCall session is required (POST /cmd rcinit_remotemanagementd) to learn its PID safely")
        }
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
            let pidResult: (pid_t, UInt64, Bool)? = withRCOp {
                guard let proc = rcLiveSessionLocked(USBDebugTarget.daemon) else { return nil }
                let got = rcCallRaw(proc, "getpid", [])
                return (proc.pid, got, proc.isTargetAlive)
            }
            guard let (pid, got, alive) = pidResult else {
                return .conflict("No live remotemanagementd RC session; init it first")
            }
            return .ok(["ok": true, "pid": Int(pid), "getpid": Int(got), "alive": alive])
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

private struct UITreeQuerySpec {
    let label: String?
    let role: String?
    let value: String?
    let identifier: String?
    let contains: Bool

    var isEmpty: Bool {
        label == nil && role == nil && value == nil && identifier == nil
    }
}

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
            "sessionAlias": requiresSession,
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
    USBRPCMethodSpec("ui.session.begin", mutating: true, ui: true,
                     params: ["ttlSeconds", "overlay"]),
    USBRPCMethodSpec("ui.session.end", mutating: true, params: ["sessionId"]),
    USBRPCMethodSpec("ui.session.status"),
    USBRPCMethodSpec("ui.state", ui: true, session: true, params: ["sessionId"]),
    USBRPCMethodSpec("ui.wake", mutating: true, ui: true, session: true,
                     params: ["onlyIfNeeded", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.tap", mutating: true, ui: true, session: true,
                     params: ["x", "y", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.doubleTap", mutating: true, ui: true, session: true,
                     params: ["x", "y", "intervalMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.longPress", mutating: true, ui: true, session: true,
                     params: ["x", "y", "duration", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.swipe", mutating: true, ui: true, session: true,
                     params: ["x1", "y1", "x2", "y2", "duration", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.typeText", mutating: true, ui: true, session: true,
                     params: ["text", "mode", "cadenceMs", "submit", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.accessibilityTree", ui: true, session: true,
                     params: ["maxDepth", "maxNodes", "includeInvisible", "sessionId"]),
    USBRPCMethodSpec("ui.pressHome", mutating: true, ui: true, session: true,
                     params: ["overlay", "sessionId"]),
    USBRPCMethodSpec("ui.pressKey", mutating: true, ui: true, session: true,
                     params: ["key", "usage", "page", "modifiers", "durationMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.pressButton", mutating: true, ui: true, session: true,
                     params: ["name", "duration", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.setClipboard", mutating: true, ui: true, session: true,
                     params: ["text", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.getClipboard", ui: true, session: true,
                     params: ["overlay", "sessionId"]),
    USBRPCMethodSpec("ui.screenshot", ui: true, session: true,
                     params: ["format", "quality", "maxWidth", "includeOverlay", "sessionId"]),
    USBRPCMethodSpec("ui.waitFor", ui: true, session: true,
                     params: ["conditions", "requireAll", "timeoutMs", "pollMs", "sessionId"]),
    USBRPCMethodSpec("ui.find", ui: true, session: true,
                     params: ["label", "role", "value", "identifier", "contains", "limit", "sessionId"]),
    USBRPCMethodSpec("ui.snapshot", ui: true, session: true,
                     params: ["maxDepth", "maxNodes", "includeInvisible", "sessionId"]),
    USBRPCMethodSpec("ui.tapLabel", mutating: true, ui: true, session: true,
                     params: ["label", "role", "value", "identifier", "contains", "index", "verify", "retryOnNoChange", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.waitForLabel", ui: true, session: true,
                     params: ["label", "role", "value", "identifier", "contains", "timeoutMs", "pollMs", "maxDepth", "maxNodes", "sessionId"]),
    USBRPCMethodSpec("ui.waitForTreeChange", ui: true, session: true,
                     params: ["signature", "timeoutMs", "pollMs", "sessionId"]),
    USBRPCMethodSpec("ui.scrollToLabel", mutating: true, ui: true, session: true,
                     params: ["label", "role", "value", "identifier", "contains", "maxSwipes", "direction", "duration", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.setText", mutating: true, ui: true, session: true,
                     params: ["text", "label", "role", "value", "identifier", "contains", "index", "cadenceMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("ui.clearText", mutating: true, ui: true, session: true,
                     params: ["overlay", "sessionId"]),
    USBRPCMethodSpec("ui.hideKeyboard", mutating: true, ui: true, session: true,
                     params: ["allowReturn", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.launch", mutating: true, ui: true, session: true,
                     params: ["bundleId", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.openURL", mutating: true, ui: true, session: true,
                     params: ["url", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.launchAndWait", mutating: true, ui: true, session: true,
                     params: ["bundleId", "expectApplication", "expectLabel", "expectRole", "timeoutMs", "pollMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.openURLAndWait", mutating: true, ui: true, session: true,
                     params: ["url", "expectBundleId", "expectApplication", "expectLabel", "expectRole", "timeoutMs", "pollMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.relaunch", mutating: true, ui: true, session: true,
                     params: ["bundleId", "timeoutMs", "pollMs", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.list", ui: true, session: true,
                     params: ["filter", "includeSystem", "limit", "sessionId"]),
    USBRPCMethodSpec("app.terminate", mutating: true, ui: true, session: true,
                     params: ["bundleId", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.waitForForeground", ui: true, session: true,
                     params: ["bundleId", "timeoutMs", "pollMs", "sessionId"]),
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

    private func automationFailureMessage(_ fallback: String) -> String {
        if let detail = lara_automation_last_error(), !detail.isEmpty {
            return "\(fallback): \(detail)"
        }
        return fallback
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
                "clipboard": status["clipboardSupported"] as? Bool ?? false,
                "clipboardRead": status["clipboardReadSupported"] as? Bool ?? false,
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
        let limits: [String: Any] = [
            "maxHeaderBytes": USBDebugLimits.maxHeaderBytes,
            "maxHTTPBodyBytes": USBDebugLimits.maxBodyBytes,
            "maxRPCBodyBytes": USBDebugLimits.maxRPCBodyBytes,
            "maxConnections": USBDebugLimits.maxConnections,
            "maxTotalBufferedBytes": USBDebugLimits.maxTotalBufferedBytes,
            "connectionTimeoutSeconds": USBDebugLimits.connectionTimeout,
            "maxLogLines": USBDebugLimits.maxLogLines,
            "maxFileReadBytes": USBDebugLimits.maxFileReadBytes,
            "maxRCTargetBytes": USBDebugLimits.maxRCTargetBytes,
            "defaultRCReadBytes": USBDebugLimits.defaultRCReadBytes,
            "maxRCReadBytes": USBDebugLimits.maxRCReadBytes,
            "rcCallTimeoutMillis": USBDebugLimits.rcCallTimeoutMillis,
            "maxBackupFiles": USBDebugLimits.maxBackupFiles,
            "maxBackupTotalBytes": USBDebugLimits.maxBackupTotalBytes,
            "maxDirectoryLimit": USBDebugLimits.maxDirectoryLimit,
            "maxTreeDepth": USBDebugLimits.maxTreeDepth,
            "maxTreeEntries": USBDebugLimits.maxTreeEntries,
            "scriptDefaultTimeoutSeconds": USBDebugLimits.scriptDefaultTimeout,
            "scriptMinTimeoutSeconds": USBDebugLimits.scriptMinTimeout,
            "scriptMaxTimeoutSeconds": USBDebugLimits.scriptMaxTimeout,
            "maxKernelBufferBytes": USBDebugLimits.maxKernelBufferBytes,
            "maxHostAllocBytes": USBDebugLimits.maxHostAllocBytes,
            "maxMemoryTransferBytes": USBDebugLimits.maxMemoryTransferBytes,
            "maxScriptArgs": USBDebugLimits.maxScriptArgs,
            "maxScriptSleepMillis": USBDebugLimits.maxScriptSleepMillis,
            "maxTextBytes": USBDebugLimits.maxTextBytes,
            "maxClipboardBytes": USBDebugLimits.maxClipboardBytes,
            "maxBundleIdBytes": USBDebugLimits.maxBundleIdBytes,
            "maxURLBytes": USBDebugLimits.maxURLBytes,
            "maxRPCBatch": USBDebugLimits.maxRPCBatch,
        ]
        return [
            "apiVersion": USBDebugDefaults.apiVersion,
            "transport": ["http": "/v1/rpc",
                          "authHeader": "X-Lara-Token",
                          "maxBodyBytes": USBDebugLimits.maxRPCBodyBytes,
                          "maxHeaderBytes": USBDebugLimits.maxHeaderBytes,
                          "maxConnections": USBDebugLimits.maxConnections,
                          "connectionTimeoutSeconds": USBDebugLimits.connectionTimeout],
            "limits": limits,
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
            "notes": "Coordinates are screen points in the current orientation and are converted to fixed-portrait digitizer space. UI/app methods require the UI Automation toggle plus an active UI session (ui.session.begin) and sessionId/session on each call. ui.getClipboard and ui.screenshot also require a session (screenshots are privacy-sensitive); ui.screenshot returns base64 PNG/JPEG with width/height/bytes/sha256 and may fail honestly when locked, in the background, or when capture APIs are unavailable (check ui.capabilities.screenshot). ui.pressButton presses home/lock/power/volumeUp/volumeDown/mute/siri (optional duration). daemon.enable/disable require Allow Dangerous Writes. Direct HID injection requires com.apple.private.hid.client.event-dispatch; when that entitlement is absent (iLoader/SideStore-signed builds), UI input, clipboard, screenshot, app launch/openURL and idle-timer keep-awake fall back to a SpringBoard RemoteCall session (auto-created after Exploit/Initialize System; see ui.capabilities.springBoardFallback). Results include a provider field; HID dispatch results report dispatched=true/verified=false because IOHIDEventSystemClientDispatchEvent cannot confirm delivery.",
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
        case .unknown: return "unknown"
        @unknown default: return "unknown"
        }
    }

    enum RPCParamResult<T> {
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
        // Only a syntactically valid Request without id is a notification.
        // Invalid envelopes without id must return Invalid Request (id null).
        guard let jsonrpc = obj["jsonrpc"] as? String, jsonrpc == "2.0" else {
            return rpcErrorObject(id: responseId, code: RPCErrorCode.invalidRequest,
                                  message: "Invalid Request: jsonrpc must be \"2.0\"")
        }
        guard let method = obj["method"] as? String, !method.isEmpty else {
            return rpcErrorObject(id: responseId, code: RPCErrorCode.invalidRequest,
                                  message: "Invalid Request: missing method")
        }
        var params: [String: Any] = [:]
        if let rawParams = obj["params"] {
            guard let objectParams = rawParams as? [String: Any] else {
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
            let snap = laramgr.shared.stateSnapshot()
            let sbSession = rcSession(process: USBDebugTarget.springBoard)
            let fallbackSessionActive = sbSession != nil
            let fallbackAutoInitReady = snap.dsready && Self.mutationsAllowed() && !snap.rcrunning
            let fallbackAvailable = fallbackSessionActive || fallbackAutoInitReady
            let directInput = (out["available"] as? Bool) == true
            let directKeyboard = (out["keyboardAvailable"] as? Bool) == true
            let directShot = (shotStatus["available"] as? Bool) == true
            out["enabled"] = automationAllowed()
            out["sessionRequired"] = true
            out["coordinateSpace"] = "screenPointsConvertedToFixedPortrait"
            out["screenshotAvailable"] = directShot || fallbackAvailable
            out["screenshot"] = shotStatus
            out["session"] = UIAutomationSessionManager.shared.statusObject()
            out["overlay"] = LaraUIAutomationOverlay.shared.statusObject()
            out["buttons"] = ["home", "lock", "power", "volumeUp", "volumeDown", "mute", "siri"]
            out["keys"] = ["return", "escape", "delete", "tab", "space", "left", "right", "up", "down",
                            "home", "end", "pageUp", "pageDown", "forwardDelete", "insert",
                            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
                            "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
                            "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]
            out["gestures"] = ["tap", "doubleTap", "longPress", "swipe"]
            out["accessibilityTree"] = [
                "method": "ui.accessibilityTree",
                "provider": "springboard_rc_ax",
                "requiresSpringBoardSession": true,
            ] as [String: Any]
            out["limits"] = [
                "maxTextBytes": USBDebugLimits.maxTextBytes,
                "maxClipboardBytes": USBDebugLimits.maxClipboardBytes,
                "maxURLBytes": USBDebugLimits.maxURLBytes,
                "maxBundleIdBytes": USBDebugLimits.maxBundleIdBytes,
                "maxWaitTimeoutMs": 30000,
                "minWaitTimeoutMs": 100,
                "maxWaitPollMs": 2000,
                "minWaitPollMs": 50,
            ] as [String: Any]
            let lastErr = laramgr.shared.stateSnapshot().rcLastError
            let sanitizedErr: Any = lastErr.map { sbSanitizedError($0) as Any } ?? NSNull()
            out["providers"] = [
                "input": [
                    "active": directInput ? "lara_hid" : (fallbackSessionActive ? "springboard_rc" : (fallbackAutoInitReady ? "springboard_rc_pending_init" : "none")),
                    "directAvailable": directInput,
                    "springBoardSessionActive": fallbackSessionActive,
                    "springBoardAutoInitReady": fallbackAutoInitReady,
                ] as [String: Any],
                "keyboard": [
                    "active": directKeyboard ? "lara_hid" : (fallbackSessionActive ? "springboard_rc" : (fallbackAutoInitReady ? "springboard_rc_pending_init" : "none")),
                    "directAvailable": directKeyboard,
                ] as [String: Any],
                "clipboard": [
                    "active": "springboard_rc",
                    "directAvailable": (out["clipboardSupported"] as? Bool) == true,
                ] as [String: Any],
                "screenshot": [
                    "active": directShot ? "native" : (fallbackSessionActive ? "springboard_rc" : (fallbackAutoInitReady ? "springboard_rc_pending_init" : "none")),
                    "directAvailable": directShot,
                    "springBoardAvailable": fallbackAvailable,
                ] as [String: Any],
                "appControl": [
                    "active": fallbackSessionActive ? "springboard_rc" : "lara_or_springboard",
                    "directAvailable": (out["appControlAvailable"] as? Bool) == true,
                ] as [String: Any],
            ] as [String: Any]
            out["springBoardFallback"] = [
                "available": fallbackAvailable,
                "sessionActive": fallbackSessionActive,
                "autoInitReady": fallbackAutoInitReady,
                "provider": "springboard_rc",
                "autoInitializesRemoteCall": true,
                "requiresExploitInit": true,
                "requiresDangerousWrites": true,
                "requiresUiAutomation": true,
                "covers": ["ui.state", "ui.tap", "ui.doubleTap", "ui.longPress", "ui.swipe",
                           "ui.typeText", "ui.accessibilityTree", "ui.pressHome", "ui.pressKey",
                           "ui.pressButton", "ui.setClipboard", "ui.getClipboard", "ui.screenshot",
                           "app.launch", "app.openURL", "app.list", "app.terminate"],
                "lastError": sanitizedErr,
                "note": "Fallback uses SpringBoard's RemoteCall session when lara's own com.apple.private.hid.client.event-dispatch entitlement is unavailable (for example an iLoader/SideStore signed build). Auto-init requires Allow Dangerous Writes and a healthy daemon keepalive when backgrounded.",
            ] as [String: Any]
            return rpcSuccessObject(id: id, result: out)
        case "ui.session.begin":
            guard automationAllowed() else {
                return rpcErrorObject(id: id, code: RPCErrorCode.permissionDenied,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
            }
            if laramgr.shared.appInBackground && !LaraDaemon.shared.isKeepingProcessAlive {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                    message: "UI session cannot start while lara is backgrounded without a healthy daemon keepalive")
            }
            let overlayParam: Bool?
            switch rpcOptionalBoolParam(params, "overlay") {
            case .failure(let message):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                overlayParam = value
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
                // Warm the SpringBoard RemoteCall/HID path before returning so
                // the first agent tap is not dropped after session startup.
                // Bound the warm-up well inside the session TTL so a slow or
                // stuck init can never outlive the lease or hold the RPC open
                // for the full 60s RemoteCall init timeout.
                let warmBudget = min(max(1.0, result.ttlSeconds * 0.25), 5.0)
                let warmStart = Date()
                let warmResult = self.ensureSpringBoardAutomationSession(
                    allowAutoInit: true, allowBackground: true, timeout: warmBudget)
                var warmInfo: [String: Any] = [
                    "attempted": true,
                    "timeoutSeconds": warmBudget,
                    "elapsedMs": Int(Date().timeIntervalSince(warmStart) * 1000.0),
                ]
                switch warmResult {
                case .success:
                    warmInfo["ok"] = true
                case .failure(let err):
                    warmInfo["ok"] = false
                    warmInfo["error"] = err.message
                }
                guard UIAutomationSessionManager.shared.isSessionValid(sessionId: result.sessionId) else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                          message: "UI session expired while warming up the SpringBoard automation session")
                }
                let overlayAllowed = (overlayParam ?? true) && LaraDaemon.isUIAutomationOverlayEnabled
                let overlayGeo: AutomationOverlayGeometry? = overlayAllowed
                    ? currentAutomationOverlayGeometry() : nil
                let overlayStatus = LaraUIAutomationOverlay.shared.beginSession(
                    enabled: overlayAllowed,
                    geometry: overlayGeo,
                    ttlSeconds: result.ttlSeconds
                )
                return rpcSuccessObject(id: id, result: [
                    "sessionId": result.sessionId,
                    "expiresAt": ISO8601DateFormatter().string(from: result.expiresAt),
                    "lastActivityAt": ISO8601DateFormatter().string(from: result.lastActivityAt),
                    "ttlSeconds": result.ttlSeconds,
                    "screenPower": [
                        "applied": result.screenPowerApplied,
                        "prefsApplied": result.screenPowerApplied && !result.screenPowerFallback,
                        "fallback": result.screenPowerFallback ? "active" : (result.screenPowerFallbackPending ? "pending" : "none"),
                        "fallbackActive": result.screenPowerFallback,
                        "fallbackPending": result.screenPowerFallbackPending,
                        "error": result.screenPowerError.map { $0 as Any } ?? NSNull(),
                    ] as [String: Any],
                    "overlay": overlayStatus,
                    "warmup": warmInfo,
                ])
            case .failure(.invalidTTL):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Invalid ttlSeconds")
            case .failure(.randomFailure):
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Could not generate session id")
            case .failure(.permissionDenied):
                return rpcErrorObject(id: id, code: RPCErrorCode.permissionDenied,
                    message: "UI automation is disabled; enable Daemon UI Automation in lara settings")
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
                // Also clear any leftover overlay when no session was active,
                // so a failed/expired session cannot leave the HUD stuck.
                LaraUIAutomationOverlay.shared.endSession()
                return rpcSuccessObject(id: id, result: [
                    "ended": ended,
                    "session": UIAutomationSessionManager.shared.statusObject(),
                    "overlay": LaraUIAutomationOverlay.shared.statusObject(),
                ])
            case .failure(.invalidSession):
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session is invalid or does not match the active session")
            case .failure(.invalidTTL), .failure(.randomFailure), .failure(.permissionDenied):
                return rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Unexpected session error")
            }
        case "ui.session.status":
            var sessionStatus = UIAutomationSessionManager.shared.statusObject()
            sessionStatus["overlay"] = LaraUIAutomationOverlay.shared.statusObject()
            return rpcSuccessObject(id: id, result: sessionStatus)
        case "ui.state", "ui.wake", "ui.tap", "ui.doubleTap", "ui.longPress", "ui.swipe",
             "ui.typeText", "ui.accessibilityTree", "ui.pressHome", "ui.pressKey", "ui.pressButton",
             "ui.setClipboard", "ui.getClipboard", "ui.screenshot", "ui.waitFor",
             "ui.find", "ui.snapshot", "ui.tapLabel", "ui.waitForLabel", "ui.waitForTreeChange",
             "ui.scrollToLabel", "ui.setText", "ui.clearText", "ui.hideKeyboard",
             "app.launch", "app.openURL", "app.launchAndWait", "app.openURLAndWait", "app.relaunch",
             "app.list", "app.terminate", "app.waitForForeground":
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

    private func invalidSessionError(sessionId: String, id: Any) -> [String: Any]? {
        guard UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        return nil
    }

    private func withUISessionOperation(sessionId: String, id: Any,
                                        _ body: () -> [String: Any]) -> [String: Any] {
        guard ch_remote_begin_operation() else {
            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                  message: "RemoteCall session is draining/unavailable")
        }
        defer { ch_remote_end_operation() }
        guard let token = UIAutomationSessionManager.shared.beginOperation(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        defer { UIAutomationSessionManager.shared.endOperation() }
        guard UIAutomationSessionManager.shared.isOperationValid(token) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session was ended or disabled before the action ran")
        }
        return body()
    }

    private func rpcExecuteUIMethod(method: String, params: [String: Any], id: Any, sessionId: String) -> [String: Any] {
        guard UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) else {
            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                  message: "UI session is missing, expired, or invalid; call ui.session.begin")
        }
        let maxTextBytes = USBDebugLimits.maxTextBytes
        let maxClipboardBytes = USBDebugLimits.maxClipboardBytes

        func overlayAllowedParam() -> RPCParamResult<Bool> {
            switch rpcOptionalBoolParam(params, "overlay") {
            case .failure(let message): return .failure(message)
            case .success(let value): return .success(value ?? true)
            }
        }

        func errorDetail(_ primary: String, _ fallback: String) -> String {
            return "\(primary); SpringBoard fallback: \(fallback)"
        }

        // Validate all parameters before refreshing the session lease so invalid
        // requests do not keep an idle session alive.
        switch method {
        case "ui.state":
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.springBoardUIStateResult() {
                case .success(let state):
                    return rpcSuccessObject(id: id, result: state)
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "UI state unavailable: \(err.message)")
                }
            }
        case "ui.wake":
            let onlyIfNeeded: Bool
            switch rpcOptionalBoolParam(params, "onlyIfNeeded") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): onlyIfNeeded = value ?? true
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                func stateNow() -> Result<[String: Any], SBUIFailure> {
                    return self.springBoardUIStateResult(includeGeometry: false)
                }
                let initial: [String: Any]
                switch stateNow() {
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "UI wake requires screen state: \(err.message)")
                case .success(let state):
                    initial = state
                }
                let availability = initial["availability"] as? [String: Any]
                guard (availability?["screenOn"] as? Bool) == true else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Screen on/off state is unavailable on this build")
                }
                let screen = initial["screen"] as? [String: Any] ?? [:]
                let wasOn = (screen["on"] as? Bool) ?? false
                let locked = (screen["locked"] as? Bool) ?? false
                if wasOn {
                    return rpcSuccessObject(id: id, result: [
                        "woke": false,
                        "changed": false,
                        "alreadyOn": true,
                        "onlyIfNeeded": onlyIfNeeded,
                        "screenOn": true,
                        "locked": locked,
                        "requiresUnlock": locked,
                        "provider": "springboard_rc",
                        "verified": true,
                        "note": "screen already on; onlyIfNeeded=false never toggles an on display off",
                    ])
                }
                let status = self.automationStatusObject()
                var token = self.uiGestureToken()
                let dispatchResult = self.pressNamedButtonProvider(name: "lock", holdSeconds: 0.05, status: status,
                                                                   gestureToken: token, sessionId: sessionId)
                let provider: String
                switch dispatchResult {
                case .success(let p): provider = p
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Could not wake screen: \(err.message)")
                }
                if overlayAllowed {
                    self.showAutomationOverlayAction(kind: "button", label: "WAKE", provider: provider,
                                                     geometry: AutomationOverlayGeometry(status: status))
                }
                // Poll briefly for the display to come back on.
                var finalState = initial
                let deadline = Date().addingTimeInterval(2.5)
                repeat {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while waking screen")
                    }
                    if !self.interruptibleSleep(0.15, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waking screen")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                    if case .success(let st) = stateNow() {
                        finalState = st
                        if ((st["screen"] as? [String: Any])?["on"] as? Bool) == true { break }
                    }
                } while Date() < deadline
                let finalScreen = finalState["screen"] as? [String: Any] ?? [:]
                let nowOn = (finalScreen["on"] as? Bool) ?? false
                let nowLocked = (finalScreen["locked"] as? Bool) ?? locked
                return rpcSuccessObject(id: id, result: [
                    "woke": nowOn && !wasOn,
                    "changed": nowOn != wasOn,
                    "alreadyOn": false,
                    "onlyIfNeeded": onlyIfNeeded,
                    "screenOn": nowOn,
                    "locked": nowLocked,
                    "requiresUnlock": nowLocked,
                    "provider": provider,
                    "verified": false,
                ])
            }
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let geo = geometryForStatus(status)
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let label = "TAP (\(Int(x.rounded())), \(Int(y.rounded())))"
                let token = self.uiGestureToken()
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Tap cancelled for lifecycle teardown")
                }
                if (status["available"] as? Bool) == true, lara_automation_tap(x, y) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "tap", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x, y1: y)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Tap cancelled for lifecycle teardown")
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: 0.06, status: status, gestureToken: token) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "tap", label: label, provider: "springboard_rc",
                                                         geometry: overlayGeo, x1: x, y1: y)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "springboard_rc"])
                case .failure(let err):
                    let detail = (status["available"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.doubleTap":
            let x: Double, y: Double
            switch rpcRequiredNumber(params, "x") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): x = value
            }
            switch rpcRequiredNumber(params, "y") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): y = value
            }
            let intervalMs: Int
            switch rpcOptionalIntegerParam(params, "intervalMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                guard (value ?? 120) >= 50 && (value ?? 120) <= 500 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "intervalMs must be between 50 and 500")
                }
                intervalMs = value ?? 120
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let geo = geometryForStatus(status)
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let label = "DOUBLE TAP (\(Int(x.rounded())), \(Int(y.rounded())))"
                let token = self.uiGestureToken()
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Double tap cancelled for lifecycle teardown")
                }
                if (status["available"] as? Bool) == true {
                    let first = lara_automation_tap(x, y)
                    if first {
                        if !self.interruptibleSleep(Double(intervalMs) / 1000.0, token: token) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                  message: "Double tap cancelled for lifecycle teardown")
                        }
                        if lara_automation_tap(x, y) {
                            if overlayAllowed {
                                self.showAutomationOverlayAction(kind: "doubleTap", label: label, provider: "lara_hid",
                                                                 geometry: overlayGeo, x1: x, y1: y)
                            }
                            return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                        }
                        if self.uiGestureCancelled(token) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                  message: "Double tap cancelled for lifecycle teardown")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: errorDetail(automationFailureMessage("Second tap failed"), "not attempted after direct dispatch"))
                    }
                }
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Double tap cancelled for lifecycle teardown")
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: 0.05, status: status, gestureToken: token) {
                case .failure(let err):
                    let detail = (status["available"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                case .success:
                    if !self.interruptibleSleep(Double(intervalMs) / 1000.0, token: token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Double tap cancelled for lifecycle teardown")
                    }
                    switch self.springBoardTap(x: x, y: y, holdSeconds: 0.05, status: status, gestureToken: token) {
                    case .success:
                        if overlayAllowed {
                            self.showAutomationOverlayAction(kind: "doubleTap", label: label, provider: "springboard_rc",
                                                             geometry: overlayGeo, x1: x, y1: y)
                        }
                        return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "springboard_rc"])
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Second tap failed: \(err.message)")
                    }
                }
            }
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let geo = geometryForStatus(status)
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x, y, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let label = String(format: "LONG PRESS %.2fs (%d, %d)", duration, Int(x.rounded()), Int(y.rounded()))
                let token = self.uiGestureToken()
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Long press cancelled for lifecycle teardown")
                }
                if (status["available"] as? Bool) == true, lara_automation_long_press(x, y, duration) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "longPress", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x, y1: y, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Long press cancelled for lifecycle teardown")
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: duration, status: status, gestureToken: token) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "longPress", label: label, provider: "springboard_rc",
                                                         geometry: overlayGeo, x1: x, y1: y, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "springboard_rc"])
                case .failure(let err):
                    let detail = (status["available"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let geo = geometryForStatus(status)
            guard geo.valid else {
                return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
            }
            guard pointInBounds(x1, y1, geo) && pointInBounds(x2, y2, geo) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "Coordinates out of screen bounds")
            }
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let label = "SWIPE (\(Int(x1.rounded())),\(Int(y1.rounded()))) -> (\(Int(x2.rounded())),\(Int(y2.rounded())))"
                let token = self.uiGestureToken()
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Swipe cancelled for lifecycle teardown")
                }
                if (status["available"] as? Bool) == true, lara_automation_swipe(x1, y1, x2, y2, duration) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "swipe", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x1, y1: y1, x2: x2, y2: y2, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                if self.uiGestureCancelled(token) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Swipe cancelled for lifecycle teardown")
                }
                switch self.springBoardSwipe(x1: x1, y1: y1, x2: x2, y2: y2, duration: duration, status: status, gestureToken: token) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "swipe", label: label, provider: "springboard_rc",
                                                         geometry: overlayGeo, x1: x1, y1: y1, x2: x2, y2: y2, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "springboard_rc"])
                case .failure(let err):
                    let detail = (status["available"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.typeText":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxTextBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): text = value
            }
            guard !text.isEmpty else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "text must be non-empty")
            }
            guard !text.utf8.contains(0) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "text must not contain NUL bytes")
            }
            let mode: String
            switch rpcOptionalStringParam(params, "mode", maxBytes: 16) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                let normalized = (value ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard normalized == "auto" || normalized == "paste" || normalized == "keys" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "mode must be \"auto\", \"paste\" or \"keys\"")
                }
                mode = normalized
            }
            let cadenceMs: Int
            switch rpcOptionalIntegerParam(params, "cadenceMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                let v = value ?? 0
                guard v >= 0 && v <= 200 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "cadenceMs must be between 0 and 200")
                }
                cadenceMs = v
            }
            let submit: Bool
            switch rpcOptionalBoolParam(params, "submit") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): submit = value ?? false
            }
            if mode == "keys" {
                guard text.utf8.count <= 4096 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "keys mode text must be at most 4096 UTF-8 bytes")
                }
                let keyCount = text.unicodeScalars.count + (submit ? 1 : 0)
                let estimatedMs = keyCount * (8 + cadenceMs)
                guard estimatedMs <= 30000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "keys mode typing duration is too long (estimated \(estimatedMs)ms; limit is 30000ms); reduce text length or cadenceMs")
                }
                for scalar in text.unicodeScalars {
                    guard self.asciiHIDKey(scalar) != nil else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "keys mode supports US-ASCII printable text, Tab, Return and Backspace only (unsupported U+\(String(scalar.value, radix: 16)))")
                    }
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let token = self.uiGestureToken()
                switch self.performTypeTextCore(text: text, mode: mode, cadenceMs: cadenceMs, submit: submit,
                                                overlayAllowed: overlayAllowed, overlayGeo: overlayGeo,
                                                status: status, token: token, sessionId: sessionId) {
                case .success(let result):
                    return rpcSuccessObject(id: id, result: result)
                case .failure(let err):
                    if self.uiGestureCancelled(token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "typeText cancelled for lifecycle teardown")
                    }
                    let detail = (status["keyboardAvailable"] as? Bool) == true
                        ? errorDetail(self.automationFailureMessage("UI keyboard provider unavailable or pasteboard/HID dispatch failed"), err.message)
                        : "UI keyboard provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.accessibilityTree":
            var maxDepth = 6
            switch rpcOptionalIntegerParam(params, "maxDepth") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 10 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "maxDepth must be between 1 and 10")
                    }
                    maxDepth = value
                }
            }
            var maxNodes = 300
            switch rpcOptionalIntegerParam(params, "maxNodes") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 1000 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "maxNodes must be between 1 and 1000")
                    }
                    maxNodes = value
                }
            }
            let includeInvisible: Bool
            switch rpcOptionalBoolParam(params, "includeInvisible") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): includeInvisible = value ?? false
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.springBoardAccessibilityTree(maxDepth: maxDepth, maxNodes: maxNodes,
                                                         includeInvisible: includeInvisible) {
                case .success(let tree):
                    return rpcSuccessObject(id: id, result: tree)
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Accessibility tree unavailable: \(err.message)")
                }
            }
        case "ui.pressHome":
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let token = self.uiGestureToken()
                switch self.pressNamedButtonProvider(name: "home", holdSeconds: 0.05, status: status,
                                                     gestureToken: token, sessionId: sessionId) {
                case .success(let provider):
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "button", label: "HOME", provider: provider, geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": provider])
                case .failure(let err):
                    if self.uiGestureCancelled(token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Home button cancelled for lifecycle teardown")
                    }
                    let detail = (status["keyboardAvailable"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.pressKey":
            let keyRaw: String?
            switch rpcOptionalStringParam(params, "key", maxBytes: 32) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): keyRaw = value
            }
            let usageRaw: Int?
            switch rpcOptionalIntegerParam(params, "usage") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): usageRaw = value
            }
            let page: Int
            switch rpcOptionalIntegerParam(params, "page") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                page = value ?? 7
                guard page >= 1 && page <= 255 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "page must be between 1 and 255")
                }
            }
            let durationMs: Int
            switch rpcOptionalIntegerParam(params, "durationMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                durationMs = value ?? 50
                guard durationMs >= 10 && durationMs <= 2000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "durationMs must be between 10 and 2000")
                }
            }
            var keyName: String? = nil
            var resolvedUsage: UInt32?
            var implicitShift = false
            if let keyRaw {
                let trimmed = keyRaw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "key must be non-empty")
                }
                let lower = trimmed.lowercased()
                if trimmed.count == 1, let scalar = trimmed.unicodeScalars.first,
                   scalar.value >= 65 && scalar.value <= 90 {
                    implicitShift = true
                }
                let keyMap: [String: UInt32] = [
                    "return": 0x28, "enter": 0x28, "escape": 0x29, "esc": 0x29,
                    "delete": 0x2A, "backspace": 0x2A, "tab": 0x2B, "space": 0x2C,
                    "capslock": 0x39, "insert": 0x49, "home": 0x4A, "pageup": 0x4B,
                    "forwarddelete": 0x4C, "deleteforward": 0x4C, "end": 0x4D,
                    "pagedown": 0x4E, "right": 0x4F, "arrowright": 0x4F,
                    "left": 0x50, "arrowleft": 0x50, "down": 0x51, "arrowdown": 0x51,
                    "up": 0x52, "arrowup": 0x52,
                ]
                var mapped: UInt32? = keyMap[lower]
                if mapped == nil, lower.count == 1, let scalar = lower.unicodeScalars.first {
                    let ch = Character(scalar)
                    if ch >= "a" && ch <= "z" {
                        let ascii = lower.utf8.first ?? 0
                        if ascii >= 97 && ascii <= 122 { mapped = UInt32(0x04 + (ascii - 97)) }
                    } else if ch >= "1" && ch <= "9" {
                        let ascii = lower.utf8.first ?? 0
                        if ascii >= 49 && ascii <= 57 { mapped = UInt32(0x1E + (ascii - 49)) }
                    } else if ch == "0" {
                        mapped = 0x27
                    }
                }
                guard let mapped else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "Unknown key name; use a supported name or raw usage")
                }
                keyName = trimmed
                resolvedUsage = mapped
            }
            if let usageRaw {
                guard resolvedUsage == nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "Provide either key or usage, not both")
                }
                guard usageRaw >= 1 && usageRaw <= 65535 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "usage must be between 1 and 65535")
                }
                resolvedUsage = UInt32(usageRaw)
            }
            guard let usage = resolvedUsage else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "key or usage is required")
            }
            var modifierNames: [String] = []
            var modifierUsages: [UInt32] = []
            if let rawMods = params["modifiers"], !(rawMods is NSNull) {
                guard let arr = rawMods as? [String], arr.count <= 4 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "modifiers must be an array of at most 4 strings")
                }
                let modMap: [String: UInt32] = [
                    "cmd": 0xE3, "command": 0xE3, "gui": 0xE3,
                    "shift": 0xE1,
                    "alt": 0xE2, "option": 0xE2, "opt": 0xE2,
                    "ctrl": 0xE0, "control": 0xE0,
                ]
                for item in arr {
                    let norm = item.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard let u = modMap[norm] else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "Unknown modifier '\(item)' (use cmd/shift/alt/ctrl)")
                    }
                    let canonical: String
                    switch u {
                    case 0xE3: canonical = "cmd"
                    case 0xE1: canonical = "shift"
                    case 0xE2: canonical = "alt"
                    case 0xE0: canonical = "ctrl"
                    default: canonical = norm
                    }
                    if !modifierUsages.contains(u) {
                        modifierUsages.append(u)
                        modifierNames.append(canonical)
                    }
                }
            }
            if implicitShift && !modifierUsages.contains(0xE1) {
                modifierUsages.append(0xE1)
                modifierNames.append("shift")
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let hold = Double(durationMs) / 1000.0
                let token = self.uiGestureToken()
                switch self.pressKeyProvider(page: UInt32(page), usage: usage,
                                             modifiers: modifierUsages, holdSeconds: hold, status: status,
                                             gestureToken: token, sessionId: sessionId) {
                case .success(let provider):
                    let keyLabel = keyName.map { $0.uppercased() } ?? String(format: "0x%X", usage)
                    let label = modifierNames.isEmpty ? "KEY \(keyLabel)" : "KEY \(modifierNames.joined(separator: "+"))+\(keyLabel)"
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "key", label: label, provider: provider, geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: [
                        "dispatched": true,
                        "verified": false,
                        "provider": provider,
                        "key": keyName.map { $0 as Any } ?? NSNull(),
                        "usage": Int(usage),
                        "page": page,
                        "modifiers": modifierNames,
                        "durationMs": durationMs,
                    ])
                case .failure(let err):
                    if self.uiGestureCancelled(token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Key press cancelled for lifecycle teardown")
                    }
                    let detail = (status["keyboardAvailable"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI keyboard provider unavailable"), err.message)
                        : "UI keyboard provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.pressButton":
            let name: String
            switch rpcStringParam(params, "name", maxBytes: 32) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): name = value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let buttonUsages: [String: UInt32] = [
                "home": 0x40, "lock": 0x30, "power": 0x30, "volumeUp": 0xE9,
                "volumeDown": 0xEA, "mute": 0xE2, "siri": 0xCF,
            ]
            guard buttonUsages[name] != nil else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                    message: "name must be one of: home, lock, power, volumeUp, volumeDown, mute, siri")
            }
            let duration: Double
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                duration = value ?? (name == "siri" ? 1.0 : 0.05)
                guard duration >= 0.01 && duration <= 5.0 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "duration must be between 0.01 and 5.0 seconds")
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let token = self.uiGestureToken()
                switch self.pressNamedButtonProvider(name: name, holdSeconds: duration, status: status,
                                                     gestureToken: token, sessionId: sessionId) {
                case .success(let provider):
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "button", label: name.uppercased(),
                                                         provider: provider, geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: [
                        "dispatched": true, "verified": false, "provider": provider, "button": name,
                    ])
                case .failure(let err):
                    if self.uiGestureCancelled(token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Button press cancelled for lifecycle teardown")
                    }
                    let detail = (status["keyboardAvailable"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.setClipboard":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxClipboardBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): text = value
            }
            guard !text.utf8.contains(0) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "text must not contain NUL bytes")
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? currentAutomationOverlayGeometry() : nil
            return withUISessionOperation(sessionId: sessionId, id: id) {
                self.uiClipboardOpLock.lock()
                defer { self.uiClipboardOpLock.unlock() }
                let label = "SET CLIPBOARD (\(text.utf8.count) bytes)"
                if text.withCString({ lara_automation_set_clipboard($0) }) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "clipboard", label: label, provider: "lara_automation", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["ok": true, "provider": "lara_automation"])
                }
                switch self.springBoardSetClipboard(text) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "clipboard", label: label, provider: "springboard_rc", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["ok": true, "provider": "springboard_rc"])
                case .failure(let err):
                    let detail = errorDetail(automationFailureMessage("Could not set clipboard"), err.message)
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                }
            }
        case "ui.getClipboard":
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? currentAutomationOverlayGeometry() : nil
            return withUISessionOperation(sessionId: sessionId, id: id) {
                self.uiClipboardOpLock.lock()
                defer { self.uiClipboardOpLock.unlock() }
                func showClipboardOverlay(_ label: String, provider: String) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "clipboard", label: label, provider: provider, geometry: overlayGeo)
                    }
                }
                var clipText: NSString?
                let readResult = lara_automation_read_clipboard(&clipText)
                let isTextResult = readResult.rawValue == 1
                let directText: String? = isTextResult ? (clipText as String? ?? "") : nil
                let directError = lara_automation_last_error()
                let appInBackground = UIApplication.shared.applicationState != .active
                let shouldTryFallback = readResult.rawValue == 0 || appInBackground
                if shouldTryFallback {
                    switch self.springBoardGetClipboard(maxBytes: maxClipboardBytes) {
                    case .success(.text(let text)):
                        guard text.utf8.count <= maxClipboardBytes else {
                            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                  message: "Clipboard text exceeds \(maxClipboardBytes) byte read cap")
                        }
                        showClipboardOverlay(text.isEmpty ? "GET CLIPBOARD (empty)" : "GET CLIPBOARD (\(text.count) chars)",
                                             provider: "springboard_rc")
                        return rpcSuccessObject(id: id, result: ["text": text, "available": true, "provider": "springboard_rc"])
                    case .success(.nonText):
                        showClipboardOverlay("GET CLIPBOARD (non-text)", provider: "springboard_rc")
                        return rpcSuccessObject(id: id, result: ["text": NSNull(), "available": false,
                                                                  "reason": "non-text", "provider": "springboard_rc"])
                    case .success(.tooLarge):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Clipboard text exceeds \(maxClipboardBytes) byte read cap")
                    case .success(.unavailable(let reason)):
                        if let directText {
                            showClipboardOverlay("GET CLIPBOARD", provider: "lara_automation")
                            return rpcSuccessObject(id: id, result: [
                                "text": directText, "available": true, "provider": "lara_automation",
                                "warning": "SpringBoard clipboard fallback unavailable: \(reason)",
                            ])
                        }
                        if readResult.rawValue == 2 {
                            return rpcSuccessObject(id: id, result: [
                                "text": NSNull(), "available": false,
                                "reason": "non-text", "provider": "lara_automation",
                                "warning": "SpringBoard clipboard fallback unavailable: \(reason)",
                            ])
                        }
                        return rpcSuccessObject(id: id, result: [
                            "text": NSNull(), "available": false,
                            "reason": "unavailable", "provider": "springboard_rc",
                            "detail": "SpringBoard clipboard fallback: \(reason)",
                        ])
                    case .failure(let err):
                        if let directText {
                            showClipboardOverlay("GET CLIPBOARD", provider: "lara_automation")
                            return rpcSuccessObject(id: id, result: [
                                "text": directText, "available": true, "provider": "lara_automation",
                                "warning": "SpringBoard clipboard fallback failed: \(err.message)",
                            ])
                        }
                        if readResult.rawValue == 2 {
                            return rpcSuccessObject(id: id, result: [
                                "text": NSNull(), "available": false,
                                "reason": "non-text", "provider": "lara_automation",
                                "warning": "SpringBoard clipboard fallback failed: \(err.message)",
                            ])
                        }
                        let detail = errorDetail("Clipboard read failed\(directError.map { ": \($0)" } ?? "")", err.message)
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                    }
                }
                switch readResult.rawValue {
                case 1:
                    guard let directText else {
                        return rpcSuccessObject(id: id, result: [
                            "text": NSNull(), "available": false, "reason": "unavailable",
                            "provider": "lara_automation",
                        ])
                    }
                    guard directText.utf8.count <= maxClipboardBytes else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Clipboard text exceeds \(maxClipboardBytes) byte read cap")
                    }
                    showClipboardOverlay(directText.isEmpty ? "GET CLIPBOARD (empty)" : "GET CLIPBOARD (\(directText.count) chars)",
                                         provider: "lara_automation")
                    return rpcSuccessObject(id: id, result: ["text": directText, "available": true, "provider": "lara_automation"])
                case 2:
                    showClipboardOverlay("GET CLIPBOARD (non-text)", provider: "lara_automation")
                    return rpcSuccessObject(id: id, result: ["text": NSNull(), "available": false,
                                                              "reason": "non-text", "provider": "lara_automation"])
                case 3:
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Clipboard text exceeds \(maxClipboardBytes) byte read cap")
                default:
                    return rpcSuccessObject(id: id, result: [
                        "text": NSNull(), "available": false, "reason": "unavailable",
                        "provider": "lara_automation",
                        "detail": directError.map { $0 as Any } ?? NSNull(),
                    ])
                }
            }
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
                    shotQuality = (shotFormat == "jpeg") ? value : 0.8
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
            let includeOverlay: Bool
            switch rpcOptionalBoolParam(params, "includeOverlay") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): includeOverlay = value ?? false
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let statusForShot = automationStatusObject()
            let shotOrientation = ((statusForShot["geometry"] as? [String: Any])?["orientation"] as? String) ?? "unknown"
            let overlayGeo = AutomationOverlayGeometry(status: statusForShot)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                var screenState: [String: Any]? = nil
                if case .success(let st) = self.springBoardUIStateResult(includeGeometry: false) {
                    screenState = st["screen"] as? [String: Any]
                }
                var captureStateWarning: String? = nil
                if let sc = screenState {
                    if (sc["locked"] as? Bool) == true || (sc["lockScreenVisible"] as? Bool) == true {
                        captureStateWarning = "screen is locked; capture may show the lock screen"
                    } else if (sc["on"] as? Bool) == false {
                        captureStateWarning = "screen appears off; capture may be blank or fail"
                    }
                }
                var overlayHidden = false
                if includeOverlay {
                    self.showAutomationOverlayAction(kind: "screenshot",
                                                     label: "SCREENSHOT \(shotFormat.uppercased())",
                                                     provider: "springboard_rc",
                                                     geometry: overlayGeo)
                } else {
                    overlayHidden = LaraUIAutomationOverlay.shared.beginScreenshotHide(includeOverlay: false)
                }
                var finalResult: [String: Any]?
                var finalError: [String: Any]?
                var nativeAttempts: [String] = []
                var nativeError: String? = nil
                var shotError: NSError?
                if let shot = lara_screenshot_capture(shotFormat, shotQuality, shotMaxWidth, &shotError) {
                    var result = shot
                    if let payload = result.removeValue(forKey: "data") as? Data {
                        result["bytes"] = payload.count
                        result["sha256"] = self.sha256Hex(payload)
                        result["base64"] = payload.base64EncodedString()
                        result["provider"] = "native"
                        finalResult = result
                    } else {
                        finalError = rpcErrorObject(id: id, code: RPCErrorCode.internalError,
                                                    message: "Screenshot capture returned no data")
                    }
                } else {
                    nativeError = shotError?.localizedDescription ?? "Screenshot capture failed"
                    if let raw = shotError?.userInfo["attempts"] as? [String] {
                        nativeAttempts.append(contentsOf: raw)
                    } else if let raw = shotError?.userInfo["attempts"] as? [Any] {
                        nativeAttempts.append(contentsOf: raw.map { String(describing: $0) })
                    }
                }
                if finalResult == nil && finalError == nil {
                    switch self.springBoardScreenshot(format: shotFormat, quality: shotQuality,
                                                      maxWidth: shotMaxWidth, orientation: shotOrientation) {
                    case .success(var result):
                        if let payload = result.removeValue(forKey: "data") as? Data {
                            result["bytes"] = payload.count
                            result["sha256"] = self.sha256Hex(payload)
                            result["base64"] = payload.base64EncodedString()
                            finalResult = result
                        } else {
                            finalError = rpcErrorObject(id: id, code: RPCErrorCode.internalError,
                                                        message: "SpringBoard screenshot returned no data")
                        }
                    case .failure(let sbError):
                        var attempts = nativeAttempts
                        if let nativeError { attempts.append("native: \(nativeError)") }
                        attempts.append("springboard_rc: \(sbError.message)")
                        finalError = rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                    message: sbError.message,
                                                    data: ["screenshot": self.screenshotStatusObject(),
                                                           "attempts": attempts])
                    }
                }
                if overlayHidden {
                    LaraUIAutomationOverlay.shared.endScreenshotHide(true)
                    overlayHidden = false
                }
                if finalResult != nil && !includeOverlay {
                    let captureProvider = (finalResult?["provider"] as? String) ?? "screenshot"
                    self.showAutomationOverlayAction(kind: "screenshot",
                                                     label: "SCREENSHOT \(shotFormat.uppercased())",
                                                     provider: captureProvider,
                                                     geometry: overlayGeo)
                }
                if var finalResult {
                    finalResult["screenState"] = screenState ?? NSNull()
                    if let captureStateWarning { finalResult["stateWarning"] = captureStateWarning }
                    return rpcSuccessObject(id: id, result: finalResult)
                }
                return finalError ?? rpcErrorObject(id: id, code: RPCErrorCode.internalError, message: "Screenshot failed")
            }
        case "ui.waitFor":
            guard let condRaw = params["conditions"], let conditions = condRaw as? [String: Any] else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "conditions object is required")
            }
            var wantForeground: String?
            var wantScreenOn: Bool?
            var wantLocked: Bool?
            for (key, raw) in conditions {
                switch key {
                case "foregroundBundleId":
                    guard let s = raw as? String, !s.isEmpty, s.utf8.count <= USBDebugLimits.maxBundleIdBytes,
                          s.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "conditions.foregroundBundleId must be a non-empty bundle identifier")
                    }
                    wantForeground = s
                case "screenOn", "locked":
                    guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "conditions.\(key) must be a boolean")
                    }
                    if key == "screenOn" { wantScreenOn = n.boolValue } else { wantLocked = n.boolValue }
                default:
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "Unsupported condition '\(key)' (allowed: foregroundBundleId, screenOn, locked)")
                }
            }
            guard wantForeground != nil || wantScreenOn != nil || wantLocked != nil else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "conditions must include at least one of foregroundBundleId, screenOn, locked")
            }
            let requireAll: Bool
            switch rpcOptionalBoolParam(params, "requireAll") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): requireAll = value ?? true
            }
            let timeoutMs: Int
            switch rpcOptionalIntegerParam(params, "timeoutMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                timeoutMs = value ?? 10_000
                guard timeoutMs >= 100 && timeoutMs <= 30_000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "timeoutMs must be between 100 and 30000")
                }
            }
            let pollMs: Int
            switch rpcOptionalIntegerParam(params, "pollMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                pollMs = value ?? 200
                guard pollMs >= 50 && pollMs <= 2000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "pollMs must be between 50 and 2000")
                }
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var timedOut = false
                var lastState: [String: Any]?
                var lastError: String?
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult(includeGeometry: false) {
                    case .failure(let err):
                        lastError = err.message
                    case .success(let state):
                        lastState = state
                        let fg = (state["foreground"] as? [String: Any])?["bundleId"] as? String
                        let screen = state["screen"] as? [String: Any]
                        var checks: [Bool] = []
                        if let wantForeground { checks.append(fg == wantForeground) }
                        if let wantScreenOn { checks.append((screen?["on"] as? Bool) == wantScreenOn) }
                        if let wantLocked { checks.append((screen?["locked"] as? Bool) == wantLocked) }
                        let ok = requireAll ? checks.allSatisfy { $0 } : checks.contains(true)
                        if ok { matched = true; break }
                    }
                    if matched { break }
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while waiting")
                    }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(timeoutMs) { timedOut = true; break }
                    let remainingMs = max(1, timeoutMs - Int(elapsed))
                    let sleepMs = min(pollMs, remainingMs)
                    if !self.interruptibleSleep(Double(sleepMs) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                                  message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                if let state = lastState {
                    lastState = self.enrichUIStateWithGeometry(state)
                }
                var out: [String: Any] = [
                    "matched": matched,
                    "timedOut": timedOut,
                    "elapsedMs": elapsedMs,
                    "requireAll": requireAll,
                    "provider": "springboard_rc",
                    "conditions": conditions,
                    "state": lastState.map { $0 as Any } ?? NSNull(),
                ]
                if let lastError { out["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: out)
            }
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? currentAutomationOverlayGeometry() : nil
            return withUISessionOperation(sessionId: sessionId, id: id) {
                if bundle.withCString({ lara_automation_open_app($0) }) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "app", label: "APP LAUNCH \(bundle)",
                                                         provider: "lara_automation", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["launched": true, "provider": "lara_automation"])
                }
                let directError = automationFailureMessage("Could not launch app")
                switch self.springBoardOpenApp(bundle) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "app", label: "APP LAUNCH \(bundle)",
                                                         provider: "springboard_rc", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["launched": true, "provider": "springboard_rc"])
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: errorDetail(directError, err.message))
                }
            }
        case "app.openURL":
            let url: String
            switch rpcStringParam(params, "url", maxBytes: USBDebugLimits.maxURLBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                url = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !url.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be non-empty")
                }
                guard !url.unicodeScalars.contains(where: {
                          $0.value < 0x20 || $0.value == 0x7F ||
                              CharacterSet.whitespacesAndNewlines.contains($0)
                      }),
                      let comps = URLComponents(string: url),
                      let scheme = comps.scheme,
                      !scheme.isEmpty,
                      scheme.lowercased() != "file" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be a valid non-file URL with a scheme and no whitespace or control characters")
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? currentAutomationOverlayGeometry() : nil
            let overlayLabel = safeURLOverlayLabel(url)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                if url.withCString({ lara_automation_open_url($0) }) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "url", label: overlayLabel,
                                                         provider: "lara_automation", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["opened": true, "provider": "lara_automation"])
                }
                let directError = automationFailureMessage("Could not open URL")
                switch self.springBoardOpenURL(url) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "url", label: overlayLabel,
                                                         provider: "springboard_rc", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["opened": true, "provider": "springboard_rc"])
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: errorDetail(directError, err.message))
                }
            }
        case "app.list":
            var filter: String? = nil
            switch rpcOptionalStringParam(params, "filter", maxBytes: 128) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                filter = trimmed.isEmpty ? nil : trimmed
            }
            let includeSystem: Bool
            switch rpcOptionalBoolParam(params, "includeSystem") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): includeSystem = value ?? false
            }
            let limit: Int
            switch rpcOptionalIntegerParam(params, "limit") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                limit = value ?? 500
                guard limit >= 1 && limit <= 1000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "limit must be between 1 and 1000")
                }
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.springBoardAppListResult(filter: filter, includeSystem: includeSystem, limit: limit) {
                case .success(var obj):
                    obj["filter"] = filter ?? NSNull()
                    obj["includeSystem"] = includeSystem
                    obj["limit"] = limit
                    obj["provider"] = "springboard_rc"
                    return rpcSuccessObject(id: id, result: obj)
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "App list unavailable: \(err.message)")
                }
            }
        case "app.terminate":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "bundleId must be a non-empty bundle identifier")
                }
            }
            if self.isProtectedTerminationBundle(bundle) {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "bundleId is protected from app.terminate")
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? currentAutomationOverlayGeometry() : nil
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.springBoardAppTerminateResult(bundleId: bundle) {
                case .success(var obj):
                    obj["provider"] = "springboard_rc"
                    if overlayAllowed, (obj["terminated"] as? Bool) == true {
                        self.showAutomationOverlayAction(kind: "app", label: "TERMINATE \(bundle)",
                                                         provider: "springboard_rc", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: obj)
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "App terminate failed: \(err.message)")
                }
            }
        case "app.waitForForeground":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "bundleId must be a non-empty bundle identifier")
                }
            }
            let timeoutMs: Int
            switch rpcOptionalIntegerParam(params, "timeoutMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                timeoutMs = value ?? 10_000
                guard timeoutMs >= 100 && timeoutMs <= 30_000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "timeoutMs must be between 100 and 30000")
                }
            }
            let pollMs: Int
            switch rpcOptionalIntegerParam(params, "pollMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                pollMs = value ?? 200
                guard pollMs >= 50 && pollMs <= 2000 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "pollMs must be between 50 and 2000")
                }
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var timedOut = false
                var foregroundId: String?
                var lastError: String?
                var lastState: [String: Any]?
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult(includeGeometry: false) {
                    case .failure(let err):
                        lastError = err.message
                    case .success(let state):
                        lastState = state
                        let fg = (state["foreground"] as? [String: Any])?["bundleId"] as? String
                        foregroundId = fg
                        if fg == bundle { matched = true; break }
                    }
                    if matched { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(timeoutMs) { timedOut = true; break }
                    let remainingMs = max(1, timeoutMs - Int(elapsed))
                    let sleepMs = min(pollMs, remainingMs)
                    if !self.interruptibleSleep(Double(sleepMs) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                                  message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                if let state = lastState {
                    lastState = self.enrichUIStateWithGeometry(state)
                }
                var out: [String: Any] = [
                    "matched": matched,
                    "timedOut": timedOut,
                    "bundleId": bundle,
                    "foregroundBundleId": foregroundId.map { $0 as Any } ?? NSNull(),
                    "elapsedMs": elapsedMs,
                    "provider": "springboard_rc",
                ]
                if let lastState { out["state"] = lastState }
                if let lastError { out["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: out)
            }
        case "ui.find":
            let query: UITreeQuerySpec
            switch parseTreeQuery(params, requireMatcher: true) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): query = value
            }
            let limit: Int
            switch rpcOptionalIntegerParam(params, "limit") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                limit = value ?? 50
                guard limit >= 1 && limit <= 500 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "limit must be between 1 and 500")
                }
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.fetchEnrichedTree() {
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Accessibility tree unavailable: \(err.message)")
                case .success(let tree):
                    let matches = self.matchingTreeNodes(tree, query)
                    var result: [String: Any] = [
                        "available": true, "provider": "springboard_rc_ax",
                        "application": tree["application"] ?? NSNull(),
                        "nodeCount": tree["nodeCount"] ?? 0,
                        "signature": tree["signature"] ?? NSNull(),
                        "keyboardVisible": tree["keyboardVisible"] ?? false,
                        "count": matches.count,
                        "matches": Array(matches.prefix(limit)),
                        "truncated": matches.count > limit,
                    ]
                    if let pid = tree["pid"] { result["pid"] = pid }
                    return rpcSuccessObject(id: id, result: result)
                }
            }
        case "ui.snapshot":
            var maxDepth = 6
            switch rpcOptionalIntegerParam(params, "maxDepth") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 10 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "maxDepth must be between 1 and 10")
                    }
                    maxDepth = value
                }
            }
            var maxNodes = 300
            switch rpcOptionalIntegerParam(params, "maxNodes") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 1000 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "maxNodes must be between 1 and 1000")
                    }
                    maxNodes = value
                }
            }
            let includeInvisible: Bool
            switch rpcOptionalBoolParam(params, "includeInvisible") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): includeInvisible = value ?? false
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                switch self.fetchEnrichedTree(maxDepth: maxDepth, maxNodes: maxNodes, includeInvisible: includeInvisible) {
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Accessibility tree unavailable: \(err.message)")
                case .success(let tree):
                    return rpcSuccessObject(id: id, result: self.compactSnapshot(tree, maxNodes: maxNodes))
                }
            }
        case "ui.tapLabel":
            let query: UITreeQuerySpec
            switch parseTreeQuery(params, requireMatcher: true) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): query = value
            }
            let index: Int
            switch rpcOptionalIntegerParam(params, "index") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                index = value ?? 0
                guard index >= 0 && index <= 999 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "index must be between 0 and 999")
                }
            }
            let verify: Bool
            switch rpcOptionalBoolParam(params, "verify") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): verify = value ?? true
            }
            let retryOnNoChange: Bool
            switch rpcOptionalBoolParam(params, "retryOnNoChange") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): retryOnNoChange = value ?? false
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let status = self.automationStatusObject()
                let geo = self.geometryForStatus(status)
                guard geo.valid else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
                }
                let overlayGeo = AutomationOverlayGeometry(status: status)
                let beforeTree: [String: Any]
                switch self.fetchEnrichedTree() {
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Accessibility tree unavailable: \(err.message)")
                case .success(let tree): beforeTree = tree
                }
                let matches = self.matchingVisibleTreeNodes(beforeTree, query)
                guard !matches.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "No node matched query",
                                          data: ["availableLabels": self.treeLabelsSample(beforeTree)])
                }
                guard index < matches.count else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "index \(index) out of range; \(matches.count) match(es)")
                }
                let node = matches[index]
                guard let frame = node["frame"] as? [String: Any],
                      self.treeNumber(frame["width"]) > 0,
                      self.treeNumber(frame["height"]) > 0 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Matched node has no positive frame")
                }
                let x = self.treeNumber(frame["x"]) + self.treeNumber(frame["width"]) / 2.0
                let y = self.treeNumber(frame["y"]) + self.treeNumber(frame["height"]) / 2.0
                guard self.pointInBounds(x, y, geo) else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Matched node center is outside the screen bounds")
                }
                let token = self.uiGestureToken()
                var provider: String
                switch self.dispatchTapAt(x: x, y: y, overlayAllowed: overlayAllowed,
                                          status: status, overlayGeo: overlayGeo, token: token) {
                case .success(let p): provider = p
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Tap failed: \(err.message)")
                }
                let beforeSignature = (beforeTree["signature"] as? String) ?? ""
                var changed: Bool? = nil
                var afterSignature: String? = nil
                var afterApplication: Any = NSNull()
                var retried = false
                if verify {
                    _ = self.interruptibleSleep(0.40, token: token)
                    switch self.fetchEnrichedTree() {
                    case .success(let after):
                        afterSignature = after["signature"] as? String
                        afterApplication = after["application"] ?? NSNull()
                        changed = afterSignature != beforeSignature
                    case .failure: changed = false
                    }
                    if changed == false && retryOnNoChange, !self.uiGestureCancelled(token) {
                        // A tap immediately after a scroll may only stop scroll
                        // momentum. Re-resolve the node and retry once if it is
                        // still present with the same signature.
                        if case .success(let retryTree) = self.fetchEnrichedTree() {
                            let retryMatches = self.matchingVisibleTreeNodes(retryTree, query)
                            if index < retryMatches.count,
                               let retryFrame = retryMatches[index]["frame"] as? [String: Any],
                               self.treeNumber(retryFrame["width"]) > 0,
                               self.treeNumber(retryFrame["height"]) > 0 {
                                let retryStatus = self.automationStatusObject()
                                let retryGeo = self.geometryForStatus(retryStatus)
                                let retryOverlayGeo = AutomationOverlayGeometry(status: retryStatus)
                                let rx = self.treeNumber(retryFrame["x"]) + self.treeNumber(retryFrame["width"]) / 2.0
                                let ry = self.treeNumber(retryFrame["y"]) + self.treeNumber(retryFrame["height"]) / 2.0
                                if retryGeo.valid, self.pointInBounds(rx, ry, retryGeo) {
                                    if case .success(let p2) = self.dispatchTapAt(x: rx, y: ry, overlayAllowed: overlayAllowed,
                                                                                   status: retryStatus, overlayGeo: retryOverlayGeo, token: token) {
                                        retried = true
                                        provider = p2
                                        _ = self.interruptibleSleep(0.45, token: token)
                                        if case .success(let after2) = self.fetchEnrichedTree() {
                                            afterSignature = after2["signature"] as? String
                                            afterApplication = after2["application"] ?? NSNull()
                                            changed = afterSignature != beforeSignature
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                var result: [String: Any] = [
                    "tapped": true,
                    "dispatched": true,
                    "provider": provider,
                    "node": node,
                    "index": index,
                    "x": x,
                    "y": y,
                    "retried": retried,
                    "beforeSignature": beforeSignature,
                    "afterSignature": afterSignature ?? NSNull(),
                    "afterApplication": afterApplication,
                ]
                if let changed {
                    result["changed"] = changed
                    result["verified"] = changed
                }
                return rpcSuccessObject(id: id, result: result)
            }
        case "ui.waitForLabel":
            let query: UITreeQuerySpec
            switch parseTreeQuery(params, requireMatcher: true) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): query = value
            }
            let poll: (Int, Int)
            switch parseTimeoutPoll(params, defaultTimeout: 10_000, defaultPoll: 300) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): poll = value
            }
            var waitMaxDepth = 6
            switch rpcOptionalIntegerParam(params, "maxDepth") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 10 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "maxDepth must be between 1 and 10")
                    }
                    waitMaxDepth = value
                }
            }
            var waitMaxNodes = 300
            switch rpcOptionalIntegerParam(params, "maxNodes") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let value {
                    guard value >= 1 && value <= 1000 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "maxNodes must be between 1 and 1000")
                    }
                    waitMaxNodes = value
                }
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var timedOut = false
                var foundNode: [String: Any]? = nil
                var lastTree: [String: Any]? = nil
                var lastError: String? = nil
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                    }
                    switch self.fetchEnrichedTree(maxDepth: waitMaxDepth, maxNodes: waitMaxNodes) {
                    case .failure(let err):
                        lastError = err.message
                    case .success(let tree):
                        lastTree = tree
                        let matches = self.matchingVisibleTreeNodes(tree, query)
                        if let first = matches.first {
                            matched = true
                            foundNode = first
                        }
                    }
                    if matched { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(poll.0) { timedOut = true; break }
                    let remainingMs = max(1, poll.0 - Int(elapsed))
                    if !self.interruptibleSleep(Double(min(poll.1, remainingMs)) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                var result: [String: Any] = [
                    "matched": matched,
                    "timedOut": timedOut,
                    "elapsedMs": elapsedMs,
                    "signature": lastTree?["signature"] ?? NSNull(),
                    "application": lastTree?["application"] ?? NSNull(),
                    "provider": "springboard_rc_ax",
                ]
                if let foundNode { result["node"] = foundNode }
                if let lastError { result["lastError"] = lastError }
                if !matched, let lastTree { result["availableLabels"] = self.treeLabelsSample(lastTree) }
                return rpcSuccessObject(id: id, result: result)
            }
        case "ui.waitForTreeChange":
            var expectedSignature: String? = nil
            switch rpcOptionalStringParam(params, "signature", maxBytes: 128) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): expectedSignature = value
            }
            let poll: (Int, Int)
            switch parseTimeoutPoll(params, defaultTimeout: 10_000, defaultPoll: 250) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): poll = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let start = Date()
                var token = self.uiGestureToken()
                var baseline = expectedSignature
                if baseline == nil {
                    switch self.fetchEnrichedTree() {
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Accessibility tree unavailable: \(err.message)")
                    case .success(let tree): baseline = tree["signature"] as? String
                    }
                }
                let before = baseline ?? ""
                var changed = false
                var timedOut = false
                var lastTree: [String: Any]? = nil
                var lastError: String? = nil
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                    }
                    switch self.fetchEnrichedTree() {
                    case .failure(let err): lastError = err.message
                    case .success(let tree):
                        lastTree = tree
                        let sig = (tree["signature"] as? String) ?? ""
                        if sig != before { changed = true }
                    }
                    if changed { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(poll.0) { timedOut = true; break }
                    let remainingMs = max(1, poll.0 - Int(elapsed))
                    if !self.interruptibleSleep(Double(min(poll.1, remainingMs)) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                var result: [String: Any] = [
                    "changed": changed,
                    "timedOut": timedOut,
                    "elapsedMs": elapsedMs,
                    "beforeSignature": before,
                    "afterSignature": lastTree?["signature"] ?? NSNull(),
                    "application": lastTree?["application"] ?? NSNull(),
                    "keyboardVisible": lastTree?["keyboardVisible"] ?? false,
                    "provider": "springboard_rc_ax",
                ]
                if let lastTree { result["snapshot"] = self.compactSnapshot(lastTree, maxNodes: 120) }
                if let lastError { result["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: result)
            }
        case "ui.scrollToLabel":
            let query: UITreeQuerySpec
            switch parseTreeQuery(params, requireMatcher: true) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): query = value
            }
            let maxSwipes: Int
            switch rpcOptionalIntegerParam(params, "maxSwipes") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                maxSwipes = value ?? 6
                guard maxSwipes >= 1 && maxSwipes <= 20 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "maxSwipes must be between 1 and 20")
                }
            }
            let direction: String
            switch rpcOptionalStringParam(params, "direction", maxBytes: 8) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                direction = (value ?? "up").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard direction == "up" || direction == "down" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "direction must be \"up\" or \"down\"")
                }
            }
            let duration: Double
            switch rpcNumberParam(params, "duration") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                duration = value ?? USBDebugLimits.defaultSwipeDuration
                guard duration >= USBDebugLimits.minSwipeDuration, duration <= USBDebugLimits.maxSwipeDuration else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "duration must be between \(USBDebugLimits.minSwipeDuration) and \(USBDebugLimits.maxSwipeDuration) seconds")
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let status = self.automationStatusObject()
                let geo = self.geometryForStatus(status)
                guard geo.valid else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
                }
                let overlayGeo = AutomationOverlayGeometry(status: status)
                let start = Date()
                var swipes = 0
                var lastTree: [String: Any]? = nil
                var lastError: String? = nil
                let token = self.uiGestureToken()
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while scrolling")
                    }
                    if self.uiGestureCancelled(token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Scroll cancelled for lifecycle teardown")
                    }
                    let tree: [String: Any]
                    switch self.fetchEnrichedTree() {
                    case .success(let t): tree = t; lastTree = t
                    case .failure(let err):
                        lastError = err.message
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Accessibility tree unavailable while scrolling: \(err.message)")
                    }
                    let matches = self.matchingVisibleTreeNodes(tree, query)
                    if let first = matches.first {
                        let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                        return rpcSuccessObject(id: id, result: [
                            "matched": true, "node": first, "swipes": swipes,
                            "elapsedMs": elapsedMs, "signature": tree["signature"] ?? NSNull(),
                            "application": tree["application"] ?? NSNull(),
                            "provider": "springboard_rc_ax",
                        ])
                    }
                    if swipes >= maxSwipes { break }
                    let swipeStatus = self.automationStatusObject()
                    let swipeGeo = self.geometryForStatus(swipeStatus)
                    guard swipeGeo.valid else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Screen geometry unavailable while scrolling")
                    }
                    let swipeOverlayGeo = AutomationOverlayGeometry(status: swipeStatus)
                    let x = swipeGeo.width / 2.0
                    let y1: Double, y2: Double
                    if direction == "up" {
                        y1 = swipeGeo.height * 0.72
                        y2 = swipeGeo.height * 0.32
                    } else {
                        y1 = swipeGeo.height * 0.32
                        y2 = swipeGeo.height * 0.72
                    }
                    switch self.dispatchSwipeAt(x1: x, y1: y1, x2: x, y2: y2, duration: duration,
                                                overlayAllowed: overlayAllowed, status: swipeStatus,
                                                overlayGeo: swipeOverlayGeo, token: token) {
                    case .success:
                        swipes += 1
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Swipe failed while scrolling: \(err.message)")
                    }
                    if !self.interruptibleSleep(0.70, token: token) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Scroll interrupted")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                var result: [String: Any] = [
                    "matched": false, "exhausted": true, "swipes": swipes,
                    "elapsedMs": elapsedMs, "signature": lastTree?["signature"] ?? NSNull(),
                    "application": lastTree?["application"] ?? NSNull(),
                    "provider": "springboard_rc_ax",
                ]
                if let lastTree { result["availableLabels"] = self.treeLabelsSample(lastTree) }
                if let lastError { result["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: result)
            }
        case "ui.setText":
            let text: String
            switch rpcStringParam(params, "text", maxBytes: maxTextBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): text = value
            }
            guard !text.isEmpty else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "text must be non-empty; use ui.clearText to empty a field")
            }
            guard !text.utf8.contains(0) else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "text must not contain NUL bytes")
            }
            let query: UITreeQuerySpec
            switch parseTreeQuery(params, requireMatcher: false) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): query = value
            }
            guard !query.isEmpty else {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "at least one of label, role, value, identifier is required for ui.setText")
            }
            let index: Int
            switch rpcOptionalIntegerParam(params, "index") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                index = value ?? 0
                guard index >= 0 && index <= 999 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "index must be between 0 and 999")
                }
            }
            let cadenceMs: Int
            switch rpcOptionalIntegerParam(params, "cadenceMs") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                cadenceMs = value ?? 0
                guard cadenceMs >= 0 && cadenceMs <= 200 else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "cadenceMs must be between 0 and 200")
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let status = self.automationStatusObject()
                let geo = self.geometryForStatus(status)
                let overlayGeo = AutomationOverlayGeometry(status: status)
                let token = self.uiGestureToken()
                var expectedTarget: TextFieldInfo? = nil
                if !query.isEmpty {
                    guard geo.valid else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Screen geometry unavailable")
                    }
                    let tree: [String: Any]
                    switch self.fetchEnrichedTree() {
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Accessibility tree unavailable: \(err.message)")
                    case .success(let t): tree = t
                    }
                    let matches = self.matchingVisibleTreeNodes(tree, query)
                    guard !matches.isEmpty else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "No on-screen visible field matched query",
                                              data: ["availableLabels": self.treeLabelsSample(tree)])
                    }
                    guard index < matches.count else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "index \(index) out of range; \(matches.count) match(es)")
                    }
                    let node = matches[index]
                    let nodeIndex = (node["index"] as? Int) ?? index
                    guard let targetInfo = self.textFieldInfo(fromNode: node, index: nodeIndex) else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "Matched node is not a text entry field")
                    }
                    expectedTarget = targetInfo
                    guard let frame = node["frame"] as? [String: Any],
                          self.treeNumber(frame["width"]) > 0,
                          self.treeNumber(frame["height"]) > 0 else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Matched field has no positive frame")
                    }
                    let x = self.treeNumber(frame["x"]) + self.treeNumber(frame["width"]) / 2.0
                    let y = self.treeNumber(frame["y"]) + self.treeNumber(frame["height"]) / 2.0
                    guard self.pointInBounds(x, y, geo) else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Matched field center is outside the screen bounds")
                    }
                    switch self.dispatchTapAt(x: x, y: y, overlayAllowed: overlayAllowed,
                                              status: status, overlayGeo: overlayGeo, token: token) {
                    case .success: break
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: "Field tap failed: \(err.message)")
                    }
                    _ = self.interruptibleSleep(0.25, token: token)
                }
                let liveStatus = self.automationStatusObject()
                let clearResult: [String: Any]
                switch self.clearFocusedTextCore(status: liveStatus, token: token, sessionId: sessionId,
                                                 expectedTarget: expectedTarget) {
                case .success(let r): clearResult = r
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Clear text failed: \(err.message)")
                }
                if (clearResult["verificationObservable"] as? Bool) == true,
                   (clearResult["cleared"] as? Bool) != true {
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Could not verify that the target field was cleared",
                                          data: ["clear": clearResult])
                }
                _ = self.interruptibleSleep(0.12, token: token)
                let typeResult: [String: Any]
                switch self.performTypeTextCore(text: text, mode: "auto", cadenceMs: cadenceMs, submit: false,
                                                overlayAllowed: overlayAllowed, overlayGeo: overlayGeo,
                                                status: liveStatus, token: token, sessionId: sessionId,
                                                expectedTarget: expectedTarget) {
                case .success(let r): typeResult = r
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Text entry failed: \(err.message)")
                }
                var finalFieldValue = ""
                var finalObservable = false
                let expectedSecure = expectedTarget?.secure ?? false
                if case .success(let finalSnap) = self.textEntrySnapshot() {
                    if let expected = expectedTarget,
                       let field = self.findTextField(finalSnap.fields, matching: expected) {
                        finalFieldValue = field.value
                        finalObservable = true
                    } else if let expectedTarget, expectedTarget.identity.isEmpty {
                        // Query target could not be re-identified; do not verify
                        // against a guessed field.
                        finalObservable = false
                    }
                }
                // Never return or "verify" a secure field's contents.
                let verified = !expectedSecure && finalObservable && finalFieldValue == text
                if expectedSecure {
                    finalObservable = false
                    finalFieldValue = ""
                }
                let chosenProvider = (typeResult["provider"] as? String)
                    ?? (clearResult["provider"] as? String) ?? "springboard_rc"
                var setResult: [String: Any] = [
                    "set": verified,
                    "verified": verified,
                    "verificationObservable": finalObservable,
                    "cleared": clearResult["cleared"] ?? false,
                    "clear": clearResult,
                    "typing": typeResult,
                    "provider": chosenProvider,
                ]
                if !expectedSecure { setResult["fieldValue"] = finalFieldValue }
                return rpcSuccessObject(id: id, result: setResult)
            }
        case "ui.clearText":
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let status = self.automationStatusObject()
                let overlayGeo = AutomationOverlayGeometry(status: status)
                let token = self.uiGestureToken()
                switch self.clearFocusedTextCore(status: status, token: token, sessionId: sessionId) {
                case .success(var result):
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "text", label: "CLEAR TEXT",
                                                         provider: result["provider"] as? String ?? "springboard_rc",
                                                         geometry: overlayGeo)
                    }
                    result["provider"] = result["provider"] ?? "springboard_rc"
                    return rpcSuccessObject(id: id, result: result)
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Clear text failed: \(err.message)")
                }
            }
        case "ui.hideKeyboard":
            let allowReturn: Bool
            switch rpcOptionalBoolParam(params, "allowReturn") {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): allowReturn = value ?? false
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let status = self.automationStatusObject()
                let overlayGeo = AutomationOverlayGeometry(status: status)
                let token = self.uiGestureToken()
                var before: [String: Any]? = nil
                if case .success(let t) = self.fetchEnrichedTree(maxDepth: 6, maxNodes: 1000) { before = t }
                let beforeVisible = (before?["keyboardVisible"] as? Bool) ?? false
                let beforeCount = (before?["keyboardKeyCount"] as? Int) ?? 0
                var afterVisible = beforeVisible
                var afterCount = beforeCount
                var afterTreeAvailable = false
                var providers: [String] = []
                var keysSent: [String] = []
                let beforeTruncated = (before?["truncated"] as? Bool) ?? false
                let beforeConfidence = (before?["keyboardConfidence"] as? String) ?? "low"
                if !beforeVisible {
                    // Do not send Escape when the keyboard is not confirmed
                    // visible: Escape can dismiss modal sheets/navigation.
                    let uncertain = before != nil && (beforeTruncated || beforeConfidence == "low")
                    let result: [String: Any] = [
                        "dispatched": false,
                        "verified": before != nil && !uncertain,
                        "alreadyHidden": before != nil && !uncertain,
                        "keyboardVisibleBefore": false,
                        "keyboardVisibleAfter": false,
                        "keyboardKeyCountBefore": beforeCount,
                        "keyboardKeyCountAfter": beforeCount,
                        "keyboardDetection": before?["keyboardDetection"] ?? "unavailable",
                        "keyboardConfidence": beforeConfidence,
                        "keysSent": [],
                        "provider": "none",
                        "note": before == nil
                            ? "accessibility tree unavailable; no keys sent"
                            : (uncertain
                                ? "keyboard detection was inconclusive (truncated tree or low confidence); no keys sent"
                                : "keyboard does not appear visible; no keys sent"),
                    ]
                    return rpcSuccessObject(id: id, result: result)
                }
                switch self.pressKeyProvider(page: 0x07, usage: 0x29, modifiers: [], holdSeconds: 0.05,
                                             status: status, gestureToken: token, sessionId: sessionId) {
                case .success(let p): providers.append(p); keysSent.append("escape")
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "hideKeyboard escape failed: \(err.message)")
                }
                _ = self.interruptibleSleep(0.20, token: token)
                if case .success(let t) = self.fetchEnrichedTree(maxDepth: 6, maxNodes: 1000) {
                    afterTreeAvailable = true
                    afterVisible = (t["keyboardVisible"] as? Bool) ?? beforeVisible
                    afterCount = (t["keyboardKeyCount"] as? Int) ?? 0
                }
                var returnSkipped = false
                if afterVisible {
                    var returnAllowed = allowReturn
                    if returnAllowed, case .success(let t) = self.fetchEnrichedTree(maxDepth: 6, maxNodes: 1000) {
                        // Never send Return in a multi-line field or when no
                        // single-line text field is present.
                        let nodes = (t["nodes"] as? [[String: Any]]) ?? []
                        var focusedSingleLine = false
                        if let responderIdx = t["firstResponderIndex"] as? Int,
                           responderIdx >= 0, responderIdx < nodes.count {
                            let role = nodes[responderIdx]["role"] as? String ?? ""
                            focusedSingleLine = (role == "AXTextField" || role == "AXSearchField" ||
                                                 role == "AXSecureTextField")
                        }
                        if !focusedSingleLine {
                            let textNodes = nodes.filter { ($0["textEntry"] as? Bool) == true || ($0["role"] as? String ?? "").contains("Text") }
                            let hasTextArea = textNodes.contains { ($0["role"] as? String) == "AXTextArea" }
                            let hasSingleLine = textNodes.contains {
                                let r = $0["role"] as? String ?? ""
                                return r == "AXTextField" || r == "AXSearchField" || r == "AXSecureTextField"
                            }
                            focusedSingleLine = !hasTextArea && hasSingleLine
                        }
                        returnAllowed = returnAllowed && focusedSingleLine
                        if !returnAllowed { returnSkipped = true }
                    } else if returnAllowed {
                        returnAllowed = false
                        returnSkipped = true
                    }
                    if returnAllowed {
                        switch self.pressKeyProvider(page: 0x07, usage: 0x28, modifiers: [], holdSeconds: 0.05,
                                                     status: status, gestureToken: token, sessionId: sessionId) {
                        case .success(let p): providers.append(p); keysSent.append("return")
                        case .failure(let err):
                            return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                  message: "hideKeyboard return failed: \(err.message)")
                        }
                        _ = self.interruptibleSleep(0.25, token: token)
                        if case .success(let t) = self.fetchEnrichedTree(maxDepth: 6, maxNodes: 1000) {
                            afterTreeAvailable = true
                            afterVisible = (t["keyboardVisible"] as? Bool) ?? afterVisible
                            afterCount = (t["keyboardKeyCount"] as? Int) ?? 0
                        }
                    } else if !allowReturn {
                        returnSkipped = true
                    }
                }
                let provider = providers.last ?? "none"
                let verified = beforeVisible && afterTreeAvailable && !afterVisible
                if overlayAllowed {
                    self.showAutomationOverlayAction(kind: "key", label: "HIDE KEYBOARD", provider: provider, geometry: overlayGeo)
                }
                var result: [String: Any] = [
                    "dispatched": !keysSent.isEmpty,
                    "verified": verified,
                    "alreadyHidden": false,
                    "keyboardVisibleBefore": beforeVisible,
                    "keyboardVisibleAfter": afterVisible,
                    "keyboardKeyCountBefore": beforeCount,
                    "keyboardKeyCountAfter": afterCount,
                    "keyboardDetection": before?["keyboardDetection"] ?? "unavailable",
                    "keyboardConfidence": beforeConfidence,
                    "keysSent": keysSent,
                    "provider": provider,
                    "returnAllowed": allowReturn,
                    "returnSkipped": returnSkipped,
                ]
                if afterVisible && returnSkipped {
                    result["hint"] = allowReturn ? "Return was not sent (no focused single-line text field)" : "pass allowReturn:true to send Return for a focused single-line field"
                }
                return rpcSuccessObject(id: id, result: result)
            }
        case "app.launchAndWait":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "bundleId must be a non-empty bundle identifier")
                }
            }
            let poll: (Int, Int)
            switch parseTimeoutPoll(params, defaultTimeout: 15_000, defaultPoll: 300) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): poll = value
            }
            let expectQuery: UITreeQuerySpec?
            switch parseExpectationQuery(params) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): expectQuery = value
            }
            var expectApplication: String? = nil
            switch rpcOptionalStringParam(params, "expectApplication", maxBytes: 256) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines)
                expectApplication = trimmed?.isEmpty == true ? nil : trimmed
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? self.currentAutomationOverlayGeometry() : nil
                let launchProvider: String
                if bundle.withCString({ lara_automation_open_app($0) }) {
                    launchProvider = "lara_automation"
                } else {
                    let directError = self.automationFailureMessage("Could not launch app")
                    switch self.springBoardOpenApp(bundle) {
                    case .success: launchProvider = "springboard_rc"
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: errorDetail(directError, err.message))
                    }
                }
                if overlayAllowed {
                    self.showAutomationOverlayAction(kind: "app", label: "APP LAUNCH \(bundle)",
                                                     provider: launchProvider, geometry: overlayGeo)
                }
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var foregroundMatched = false
                var expectationMatched = (expectQuery == nil && expectApplication == nil)
                var timedOut = false
                var foregroundId: String? = nil
                var expectationSignature: String? = nil
                var lastError: String? = nil
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult(includeGeometry: false) {
                    case .failure(let err): lastError = err.message
                    case .success(let state):
                        let fg = (state["foreground"] as? [String: Any])?["bundleId"] as? String
                        foregroundId = fg
                        foregroundMatched = (fg == bundle)
                    }
                    if foregroundMatched {
                        if expectQuery != nil || expectApplication != nil {
                            expectationMatched = false
                            if case .success(let tree) = self.fetchEnrichedTree() {
                                expectationSignature = tree["signature"] as? String
                                let appName = tree["application"] as? String
                                let appOK = expectApplication == nil || appName == expectApplication
                                let labelOK = expectQuery == nil || !self.matchingVisibleTreeNodes(tree, expectQuery!).isEmpty
                                expectationMatched = appOK && labelOK
                            }
                        }
                        if expectationMatched { matched = true }
                    }
                    if matched { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(poll.0) { timedOut = true; break }
                    let remainingMs = max(1, poll.0 - Int(elapsed))
                    if !self.interruptibleSleep(Double(min(poll.1, remainingMs)) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                var result: [String: Any] = [
                    "launched": true,
                    "provider": launchProvider,
                    "matched": matched,
                    "timedOut": timedOut,
                    "foregroundMatched": foregroundMatched,
                    "expectationMatched": expectationMatched,
                    "signature": expectationSignature ?? NSNull(),
                    "elapsedMs": elapsedMs,
                    "foregroundBundleId": foregroundId ?? NSNull(),
                    "bundleId": bundle,
                ]
                if let lastError { result["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: result)
            }
        case "app.openURLAndWait":
            let url: String
            switch rpcStringParam(params, "url", maxBytes: USBDebugLimits.maxURLBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                url = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !url.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be non-empty")
                }
                guard !url.unicodeScalars.contains(where: {
                          $0.value < 0x20 || $0.value == 0x7F || CharacterSet.whitespacesAndNewlines.contains($0)
                      }),
                      let comps = URLComponents(string: url), let scheme = comps.scheme, !scheme.isEmpty,
                      scheme.lowercased() != "file" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                          message: "url must be a valid non-file URL with a scheme and no whitespace or control characters")
                }
            }
            var expectBundleId: String? = nil
            switch rpcOptionalStringParam(params, "expectBundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                if let raw = value?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
                    guard raw.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "expectBundleId must be a bundle identifier")
                    }
                    expectBundleId = raw
                }
            }
            let poll: (Int, Int)
            switch parseTimeoutPoll(params, defaultTimeout: 10_000, defaultPoll: 300) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): poll = value
            }
            let expectQuery: UITreeQuerySpec?
            switch parseExpectationQuery(params) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): expectQuery = value
            }
            var expectApplication: String? = nil
            switch rpcOptionalStringParam(params, "expectApplication", maxBytes: 256) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines)
                expectApplication = trimmed?.isEmpty == true ? nil : trimmed
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? self.currentAutomationOverlayGeometry() : nil
                let hasExpectations = (expectQuery != nil || expectApplication != nil)
                let beforeState = try? self.springBoardUIStateResult(includeGeometry: false).get()
                let beforeFg = beforeState?["foreground"] as? [String: Any]
                let beforeBundle = beforeFg?["bundleId"] as? String
                let beforePid = (beforeFg?["pid"] as? NSNumber)?.intValue
                var beforeApplication: String? = nil
                if case .success(let t) = self.fetchEnrichedTree(maxDepth: 2, maxNodes: 10) {
                    beforeApplication = t["application"] as? String
                }
                var beforeExpectationSignature: String? = nil
                if hasExpectations, case .success(let t) = self.fetchEnrichedTree() {
                    beforeExpectationSignature = t["signature"] as? String
                }
                var attempts: [[String: Any]] = []
                var reportedSuccess = false
                var chosenProvider = "unconfirmed"
                if url.withCString({ lara_automation_open_url($0) }) {
                    reportedSuccess = true
                    chosenProvider = "lara_automation"
                    attempts.append(["provider": "lara_automation", "ok": true])
                } else {
                    let directError = self.automationFailureMessage("Could not open URL")
                    attempts.append(["provider": "lara_automation", "ok": false, "error": directError])
                    switch self.springBoardOpenURL(url) {
                    case .success:
                        reportedSuccess = true
                        chosenProvider = "springboard_rc"
                        attempts.append(["provider": "springboard_rc", "ok": true])
                    case .failure(let err):
                        attempts.append(["provider": "springboard_rc", "ok": false, "error": err.message])
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: errorDetail(directError, err.message),
                                              data: ["attempts": attempts])
                    }
                }
                if overlayAllowed {
                    self.showAutomationOverlayAction(kind: "url", label: self.safeURLOverlayLabel(url),
                                                     provider: chosenProvider, geometry: overlayGeo)
                }
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var foregroundMatched = false
                var expectationMatched = !hasExpectations
                var timedOut = false
                var foregroundId: String? = nil
                var foregroundPid: Int? = nil
                var application: String? = beforeApplication
                var expectationSignature: String? = nil
                var lastError: String? = nil
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult(includeGeometry: false) {
                    case .failure(let err): lastError = err.message
                    case .success(let state):
                        let fg = state["foreground"] as? [String: Any]
                        let bundleId = fg?["bundleId"] as? String
                        let pid = (fg?["pid"] as? NSNumber)?.intValue
                        foregroundId = bundleId
                        foregroundPid = pid
                        if let expect = expectBundleId {
                            foregroundMatched = (bundleId == expect)
                        } else {
                            let changedBundle = bundleId != beforeBundle
                            let pidChanged = pid != nil && beforePid != nil && pid != beforePid
                            foregroundMatched = changedBundle || pidChanged
                        }
                    }
                    if hasExpectations {
                        expectationMatched = false
                        if case .success(let tree) = self.fetchEnrichedTree() {
                            expectationSignature = tree["signature"] as? String
                            let appName = tree["application"] as? String
                            if let appName { application = appName }
                            let appOK = expectApplication == nil || appName == expectApplication
                            let labelOK = expectQuery == nil || !self.matchingVisibleTreeNodes(tree, expectQuery!).isEmpty
                            expectationMatched = appOK && labelOK
                        }
                    } else if !foregroundMatched, expectBundleId == nil {
                        if case .success(let tree) = self.fetchEnrichedTree(maxDepth: 2, maxNodes: 10) {
                            let appName = tree["application"] as? String
                            if let appName { application = appName }
                            if let appName, appName != beforeApplication { foregroundMatched = true }
                        }
                    }
                    if expectBundleId != nil {
                        matched = foregroundMatched && expectationMatched
                    } else if hasExpectations {
                        let sigChanged = expectationSignature != nil &&
                            expectationSignature != beforeExpectationSignature
                        matched = expectationMatched &&
                            (foregroundMatched || sigChanged || beforeExpectationSignature == nil)
                    } else {
                        matched = foregroundMatched
                    }
                    if matched { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(poll.0) { timedOut = true; break }
                    let remainingMs = max(1, poll.0 - Int(elapsed))
                    if !self.interruptibleSleep(Double(min(poll.1, remainingMs)) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                return rpcSuccessObject(id: id, result: [
                    "opened": reportedSuccess,
                    "dispatched": true,
                    "verified": matched,
                    "matched": matched,
                    "foregroundMatched": foregroundMatched,
                    "expectationMatched": expectationMatched,
                    "signature": expectationSignature ?? NSNull(),
                    "timedOut": timedOut,
                    "reportedSuccess": reportedSuccess,
                    "elapsedMs": elapsedMs,
                    "url": url,
                    "expectBundleId": expectBundleId ?? NSNull(),
                    "beforeBundleId": beforeBundle ?? NSNull(),
                    "beforePid": beforePid ?? NSNull(),
                    "beforeApplication": beforeApplication ?? NSNull(),
                    "foregroundBundleId": foregroundId ?? NSNull(),
                    "foregroundPid": foregroundPid ?? NSNull(),
                    "application": application ?? NSNull(),
                    "attempts": attempts,
                    "provider": chosenProvider,
                    "lastError": lastError ?? NSNull(),
                ])
            }
        case "app.relaunch":
            let bundle: String
            switch rpcStringParam(params, "bundleId", maxBytes: USBDebugLimits.maxBundleIdBytes) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value):
                bundle = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !bundle.isEmpty, bundle.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "bundleId must be a non-empty bundle identifier")
                }
            }
            if self.isProtectedTerminationBundle(bundle) {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "bundleId is protected from app.relaunch")
            }
            let poll: (Int, Int)
            switch parseTimeoutPoll(params, defaultTimeout: 15_000, defaultPoll: 300) {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): poll = value
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            return withUISessionOperation(sessionId: sessionId, id: id) {
                let overlayGeo: AutomationOverlayGeometry? = overlayAllowed ? self.currentAutomationOverlayGeometry() : nil
                let beforeState = try? self.springBoardUIStateResult(includeGeometry: false).get()
                let beforeFg = beforeState?["foreground"] as? [String: Any]
                let beforeBundle = beforeFg?["bundleId"] as? String
                let beforePid = (beforeFg?["pid"] as? NSNumber)?.intValue
                var termination: [String: Any] = ["attempted": true]
                switch self.springBoardAppTerminateResult(bundleId: bundle) {
                case .success(let obj): termination = obj
                case .failure(let err):
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Relaunch termination failed: \(err.message)")
                }
                let wasRunning = (termination["wasRunning"] as? Bool) ?? false
                let terminated = (termination["terminated"] as? Bool) ?? false
                let ambiguous = (termination["ambiguous"] as? Bool) ?? false
                if wasRunning && !terminated {
                    let reason = (termination["reason"] as? String) ?? "termination not confirmed"
                    let suffix = ambiguous ? " (dispatch ambiguous)" : ""
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Relaunch termination did not confirm app exit\(suffix): \(reason)",
                                          data: ["termination": termination])
                }
                let terminationPid = (termination["pid"] as? NSNumber)?.intValue
                let oldPid: Int? = terminationPid ?? ((beforeBundle == bundle) ? beforePid : nil)
                if overlayAllowed, terminated {
                    self.showAutomationOverlayAction(kind: "app", label: "TERMINATE \(bundle)",
                                                     provider: "springboard_rc", geometry: overlayGeo)
                }
                let pauseToken = self.uiGestureToken()
                if !self.interruptibleSleep(0.8, token: pauseToken) {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while relaunching")
                    }
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                          message: "Relaunch wait cancelled for lifecycle teardown")
                }
                if !self.waitForUISessionLease(sessionId: sessionId) {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                          message: "UI session expired while relaunching")
                }
                let launchProvider: String
                if bundle.withCString({ lara_automation_open_app($0) }) {
                    launchProvider = "lara_automation"
                } else {
                    let directError = self.automationFailureMessage("Could not launch app")
                    switch self.springBoardOpenApp(bundle) {
                    case .success: launchProvider = "springboard_rc"
                    case .failure(let err):
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: errorDetail(directError, err.message),
                                              data: ["termination": termination])
                    }
                }
                let start = Date()
                var token = self.uiGestureToken()
                var matched = false
                var timedOut = false
                var foregroundId: String? = nil
                var foregroundPid: Int? = nil
                var lastError: String? = nil
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult(includeGeometry: false) {
                    case .failure(let err): lastError = err.message
                    case .success(let state):
                        let fg = state["foreground"] as? [String: Any]
                        foregroundId = fg?["bundleId"] as? String
                        foregroundPid = (fg?["pid"] as? NSNumber)?.intValue
                        if foregroundId == bundle {
                            if let old = oldPid, let now = foregroundPid, old == now {
                                // Same process as before termination; keep waiting for a new pid.
                            } else {
                                matched = true
                            }
                        }
                    }
                    if matched { break }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(poll.0) { timedOut = true; break }
                    let remainingMs = max(1, poll.0 - Int(elapsed))
                    if !self.interruptibleSleep(Double(min(poll.1, remainingMs)) / 1000.0, token: token) {
                        if !self.waitForUISessionLease(sessionId: sessionId) {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession, message: "UI session expired while waiting")
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: "Wait cancelled for lifecycle teardown")
                    }
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
                if overlayAllowed, matched {
                    self.showAutomationOverlayAction(kind: "app", label: "APP RELAUNCH \(bundle)",
                                                     provider: launchProvider, geometry: overlayGeo)
                }
                var result: [String: Any] = [
                    "relaunched": matched,
                    "launched": true,
                    "terminated": terminated,
                    "wasRunning": wasRunning,
                    "provider": launchProvider,
                    "matched": matched,
                    "timedOut": timedOut,
                    "elapsedMs": elapsedMs,
                    "foregroundBundleId": foregroundId ?? NSNull(),
                    "foregroundPid": foregroundPid ?? NSNull(),
                    "beforePid": oldPid ?? NSNull(),
                    "termination": termination,
                    "bundleId": bundle,
                ]
                if let lastError { result["lastError"] = lastError }
                return rpcSuccessObject(id: id, result: result)
            }
        default:
            return rpcErrorObject(id: id, code: RPCErrorCode.methodNotFound, message: "Unknown UI/app method")
        }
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

    private func scriptWithRCOp(_ process: String, _ body: (RemoteCall) -> String) -> String {
        ch_remote_lock_rc()
        defer { ch_remote_unlock_rc() }
        guard let proc = rcLiveSessionLocked(process) else {
            return scriptError("no live RemoteCall session for \(process); init it first")
        }
        ch_remote_set_session(proc)
        return body(proc)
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
        let initial = mgr.stateSnapshot()
        guard let sb = initial.sbProc, sb.isTargetAlive, !sb.isBroken else {
            return ["ok": false, "error": "SpringBoard RemoteCall session required first or is broken/not alive"]
        }
        let existingInfo: [String: Any]? = withRCOp {
            guard let existing = rcLiveSessionLocked(process) else { return nil }
            let got = rcCallRaw(existing, "getpid", [])
            return ["ok": true, "already": true, "process": process,
                    "pid": Int(existing.pid), "getpid": Int(got)]
        }
        if let existingInfo { return existingInfo }

        rcSessionLock.lock()
        if rcClosedForBackground {
            rcSessionLock.unlock()
            return ["ok": false, "error": "RemoteCall sessions are closed for background teardown; return to foreground and retry", "attempts": 0]
        }
        if rcInitInProgress.contains(process) {
            rcSessionLock.unlock()
            return ["ok": false, "error": "init already in progress for \(process)", "attempts": 0]
        }
        rcInitInProgress.insert(process)
        let generation = rcGeneration
        let lifecycleGeneration = initial.lifecycleGeneration
        // Remove any stale/broken stored session before replacing it.
        var broken: RemoteCall? = nil
        if process == USBDebugTarget.daemon {
            if let p = rcDaemonProc, !(p.isTargetAlive && !p.isBroken) {
                broken = p
                rcDaemonProc = nil
            }
        } else if process != USBDebugTarget.springBoard {
            if let p = rcExtraSessions[process], !(p.isTargetAlive && !p.isBroken) {
                broken = p
                rcExtraSessions.removeValue(forKey: process)
            }
        }
        rcSessionLock.unlock()
        defer {
            rcSessionLock.lock()
            rcInitInProgress.remove(process)
            rcSessionLock.unlock()
        }
        if let broken {
            withRCOp { broken.destroy() }
        }

        let start = Date()
        var created: RemoteCall?
        var attempts = 0
        while created == nil && attempts < USBDebugLimits.rcInitMaxAttempts
                && Date().timeIntervalSince(start) < USBDebugLimits.rcInitMaxSeconds {
            attempts += 1
            let current = mgr.stateSnapshot()
            guard current.lifecycleGeneration == lifecycleGeneration else {
                return ["ok": false, "error": "lifecycle changed during RC init", "attempts": attempts]
            }
            guard sb.isTargetAlive, !sb.isBroken else {
                return ["ok": false, "error": "SpringBoard RemoteCall session became unusable", "attempts": attempts]
            }
            // Make sure the target is already running and settled before touching it.
            if !processExists(process) {
                USBDebugServer.shared.withRCOperationLock {
                    wake_up_daemon(sb, service, framework)
                }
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
                    "error": RemoteCall.lastInitError() ?? mgr.stateSnapshot().rcLastError ?? "init returned nil",
                    "attempts": attempts]
        }
        let lifecycleNow = mgr.stateSnapshot().lifecycleGeneration
        rcSessionLock.lock()
        var stored = false
        if !rcClosedForBackground && rcGeneration == generation && lifecycleNow == lifecycleGeneration {
            if process == USBDebugTarget.daemon {
                rcDaemonProc = proc
            } else {
                rcExtraSessions[process] = proc
            }
            stored = true
        }
        rcSessionLock.unlock()
        guard stored else {
            withRCOp { proc.destroy() }
            return ["ok": false, "error": "lifecycle changed during RC init; new session discarded", "attempts": attempts]
        }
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
        let pid: pid_t? = withRCOp {
            guard let proc = rcLiveSessionLocked(process) else { return nil }
            return proc.pid
        }
        guard let pid else {
            return scriptJSON(["ok": true, "pid": NSNull()])
        }
        return scriptJSON(["ok": true, "pid": Int(pid)])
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
        guard str.utf8.count + 1 <= USBDebugLimits.maxRCTargetBytes else {
            return scriptError("string exceeds \(USBDebugLimits.maxRCTargetBytes) byte cap")
        }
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
        let work: () -> Void = { [weak self] in
            guard let self else { return }
            self.performDaemonSessionsDestroy(markClosed: false)
        }
        if DispatchQueue.getSpecific(key: rcDestroyQueueKey) != nil {
            work()
        } else {
            rcDestroyQueue.sync(execute: work)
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
        guard data.count <= USBDebugLimits.maxKernelBufferBytes else {
            return scriptError("invalid size (max \(USBDebugLimits.maxKernelBufferBytes) bytes)")
        }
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
        let name = USBDebugPaths.toolkitResourceName
        let ext = USBDebugPaths.toolkitResourceExtension
        let candidates: [URL?] = [
            Bundle.main.url(forResource: name, withExtension: ext),
            Bundle.main.url(forResource: name, withExtension: ext, subdirectory: "classes"),
            Bundle.main.url(forResource: name, withExtension: ext, subdirectory: "lara/classes"),
        ]
        for case let url? in candidates {
            if let source = try? String(contentsOf: url, encoding: .utf8) {
                return source
            }
        }
        print("[usbdebug] bundled toolkit resource missing: \(name).\(ext)")
        return nil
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
                guard s.utf8.count + 1 <= USBDebugLimits.maxHostAllocBytes else {
                    return scriptError("invalid size (max \(USBDebugLimits.maxHostAllocBytes) bytes)")
                }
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
                guard d.count <= USBDebugLimits.maxMemoryTransferBytes else {
                    return scriptError("invalid size (max \(USBDebugLimits.maxMemoryTransferBytes) bytes)")
                }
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
        let preexistingSessions = daemonSessionIdentitySet()
        defer {
            if !keepRC { destroyDaemonSessions(createdAfter: preexistingSessions) }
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

// MARK: - SpringBoard RemoteCall UI-automation fallback
//
// iLoader/SideStore re-sign lara with a normal Apple developer profile, which
// strips com.apple.private.hid.client.event-dispatch. SpringBoard itself has
// that entitlement (plus screen-capture access), so when lara's own HID
// provider is unavailable the UI RPC falls back to a small call stub executed
// inside SpringBoard's existing RemoteCall session.

extension USBDebugServer {
    struct SBUIFailure: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private static let sbRtldDefault: UInt64 = UInt64(bitPattern: Int64(-2))
    private static let sbDigitizerSenderID: UInt64 = 0x8000000817319372
    private static let sbRawScreenshotMaxBytes = 64 * 1024 * 1024

    // MARK: Gesture cancellation / interruptible sleeps

    /// Called by lifecycle teardown before waiting for in-flight RC work so a
    /// long press/swipe releases its touch/keys promptly instead of holding
    /// rcOpLock across a multi-second sleep.
    func cancelActiveUIGestures() {
        uiGestureCancelLock.lock()
        uiGestureCancelGeneration &+= 1
        uiGestureCancelLock.unlock()
        lara_automation_cancel_active_gestures()
    }

    private func uiGestureToken() -> UInt64 {
        uiGestureCancelLock.lock()
        let gen = uiGestureCancelGeneration
        uiGestureCancelLock.unlock()
        return gen
    }

    private func uiGestureCancelled(_ token: UInt64) -> Bool {
        uiGestureCancelLock.lock()
        let cancelled = uiGestureCancelGeneration != token
        uiGestureCancelLock.unlock()
        return cancelled
    }

    private func gestureCancelledFailure() -> SBUIFailure {
        return SBUIFailure(message: "gesture cancelled for lifecycle teardown")
    }

    @discardableResult
    private func interruptibleSleep(_ seconds: Double, token: UInt64? = nil) -> Bool {
        if let token, uiGestureCancelled(token) { return false }
        guard seconds > 0, seconds.isFinite else { return true }
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(min(seconds, 30.0) * 1_000_000_000.0)
        while true {
            if let token, uiGestureCancelled(token) { return false }
            let now = DispatchTime.now().uptimeNanoseconds
            if now >= deadline { return true }
            let remain = min(deadline - now, 50_000_000)
            var req = timespec(tv_sec: Int(remain / 1_000_000_000), tv_nsec: Int(remain % 1_000_000_000))
            var rem = timespec()
            let r = nanosleep(&req, &rem)
            if r == -1 && errno == EINTR { continue }
            if r != 0 { return false }
        }
    }

    // MARK: Session init (coalesced, gated, lifecycle-aware)

    private func sbSanitizedError(_ raw: String?, fallback: String = "SpringBoard RemoteCall unavailable") -> String {
        guard let raw, !raw.isEmpty else { return fallback }
        let noAddr = raw.replacingOccurrences(of: "0x[0-9a-fA-F]+", with: "0x…", options: .regularExpression)
        let oneLine = noAddr.replacingOccurrences(of: "\n", with: " ")
        return String(oneLine.prefix(240))
    }

    private func requestSpringBoardInitOnMain(allowBackground: Bool,
                                              completion: @escaping (Bool) -> Void) {
        if rcSession(process: USBDebugTarget.springBoard) != nil {
            completion(true)
            return
        }
        sbInitWaiters.append(completion)
        if allowBackground { sbInitAllowBackground = true }
        if !sbInitPumping {
            sbInitPumping = true
            pumpSpringBoardInitOnMain()
        }
    }

    private func pumpSpringBoardInitOnMain() {
        if rcSession(process: USBDebugTarget.springBoard) != nil {
            finishSBInit(true, message: nil)
            return
        }
        let snap = laramgr.shared.stateSnapshot()
        guard snap.dsready else {
            finishSBInit(false, message: "run Exploit + Initialize System first")
            return
        }
        if snap.rcrunning {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                self?.pumpSpringBoardInitOnMain()
            }
            return
        }
        let allowBg = sbInitAllowBackground
        laramgr.shared.rcinit(process: USBDebugTarget.springBoard,
                              migbypass: false,
                              allowBackground: allowBg) { [weak self] success in
            guard let self else { return }
            let finish = {
                if success, self.rcSession(process: USBDebugTarget.springBoard) != nil {
                    self.finishSBInit(true, message: nil)
                    return
                }
                let snap2 = laramgr.shared.stateSnapshot()
                if snap2.rcrunning {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                        self?.pumpSpringBoardInitOnMain()
                    }
                    return
                }
                let msg = success
                    ? "SpringBoard RemoteCall init succeeded but no live session is available"
                    : self.sbSanitizedError(snap2.rcLastError, fallback: "SpringBoard RemoteCall init failed")
                self.finishSBInit(false, message: msg)
            }
            if Thread.isMainThread { finish() } else { DispatchQueue.main.async(execute: finish) }
        }
    }

    private func finishSBInit(_ success: Bool, message: String?) {
        sbInitLastError = success ? nil : (message ?? "SpringBoard RemoteCall init failed")
        sbInitPumping = false
        sbInitAllowBackground = false
        let waiters = sbInitWaiters
        sbInitWaiters.removeAll()
        for waiter in waiters { waiter(success) }
    }

    /// Synchronous ensure usable from HTTP worker threads. Never call on the
    /// main thread (completion is delivered on main); fails fast there.
    func ensureSpringBoardAutomationSession(allowAutoInit: Bool = true,
                                            allowBackground: Bool = true,
                                            timeout: TimeInterval = USBDebugLimits.rcInitTimeout)
        -> Result<RemoteCall, SBUIFailure> {
        if let proc = rcSession(process: USBDebugTarget.springBoard) {
            return .success(proc)
        }
        guard allowAutoInit else {
            return .failure(SBUIFailure(message: "SpringBoard RemoteCall session required"))
        }
        guard Self.mutationsAllowed() else {
            return .failure(SBUIFailure(message: "SpringBoard RemoteCall auto-init requires Allow Dangerous Writes; enable it or initialize SpringBoard RemoteCall explicitly"))
        }
        guard !Thread.isMainThread else {
            return .failure(SBUIFailure(message: "SpringBoard RemoteCall init must not block the main thread"))
        }
        guard laramgr.shared.stateSnapshot().dsready else {
            return .failure(SBUIFailure(message: "SpringBoard RemoteCall fallback unavailable: run Exploit + Initialize System first"))
        }
        let sem = DispatchSemaphore(value: 0)
        let boxLock = NSLock()
        var ok = false
        var err: String?
        DispatchQueue.main.async {
            self.requestSpringBoardInitOnMain(allowBackground: allowBackground) { success in
                boxLock.lock()
                ok = success
                err = self.sbInitLastError
                boxLock.unlock()
                sem.signal()
            }
        }
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            return .failure(SBUIFailure(message: "SpringBoard RemoteCall init still in progress after \(Int(timeout))s; check /status and retry"))
        }
        boxLock.lock()
        let success = ok
        let rawErr = err
        boxLock.unlock()
        if success, let proc = rcSession(process: USBDebugTarget.springBoard) {
            return .success(proc)
        }
        return .failure(SBUIFailure(message: sbSanitizedError(rawErr, fallback: "SpringBoard RemoteCall init failed")))
    }

    private func sbEnsureSessionForUI() -> Result<RemoteCall, SBUIFailure> {
        ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true)
    }

    private func sbWithUIProc<T>(_ body: (RemoteCall) -> Result<T, SBUIFailure>) -> Result<T, SBUIFailure> {
        switch sbEnsureSessionForUI() {
        case .failure(let err):
            return .failure(err)
        case .success(let expected):
            return withRCOperationLock {
                guard let live = rcSession(process: USBDebugTarget.springBoard),
                      live === expected, live.isTargetAlive, !live.isBroken else {
                    return .failure(SBUIFailure(message: "SpringBoard RemoteCall session is no longer live"))
                }
                ch_remote_set_session(live)
                return body(live)
            }
        }
    }

    private func withSpringBoardSupport<T>(_ body: () -> Result<T, SBUIFailure>) -> Result<T, SBUIFailure> {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure(let err):
            return .failure(err)
        case .success(let expected):
            return withRCOperationLock {
                guard let live = rcSession(process: USBDebugTarget.springBoard),
                      live === expected, live.isTargetAlive, !live.isBroken else {
                    return .failure(SBUIFailure(message: "SpringBoard RemoteCall session is no longer live"))
                }
                ch_remote_set_session(live)
                return body()
            }
        }
    }

    // MARK: Target symbol / message helpers

    private func sbSymbolCachePrepare(_ proc: RemoteCall) {
        let pid = proc.pid
        let task = proc.taskAddr
        if sbUISymbolPid != pid || sbUISymbolTask != task {
            sbUISymbolPid = pid
            sbUISymbolTask = task
            sbUISymbols.removeAll()
            sbUISelectors.removeAll()
        }
    }

    private func sbSymbol(_ proc: RemoteCall, _ name: String) -> UInt64 {
        sbSymbolCachePrepare(proc)
        if let cached = sbUISymbols[name] { return cached }
        let addr = rcWithTargetString(proc, name) { mem -> UInt64 in
            rcCallRaw(proc, "dlsym", [Self.sbRtldDefault, mem])
        } ?? 0
        if addr != 0 { sbUISymbols[name] = addr }
        return addr
    }

    private func sbSelector(_ proc: RemoteCall, _ name: String) -> UInt64 {
        sbSymbolCachePrepare(proc)
        if let cached = sbUISelectors[name] { return cached }
        let addr = rcWithTargetString(proc, name) { mem -> UInt64 in
            rcCallRaw(proc, "sel_registerName", [mem])
        } ?? 0
        if addr != 0 { sbUISelectors[name] = addr }
        return addr
    }

    private func sbClass(_ proc: RemoteCall, _ name: String) -> UInt64 {
        rcWithTargetString(proc, name) { mem -> UInt64 in
            rcCallRaw(proc, "objc_getClass", [mem])
        } ?? 0
    }

    private func sbResponds(_ proc: RemoteCall, _ obj: UInt64, _ selector: String) -> Bool {
        guard obj != 0 else { return false }
        let sel = sbSelector(proc, selector)
        let respSel = sbSelector(proc, "respondsToSelector:")
        let fn = sbSymbol(proc, "objc_msgSend")
        guard sel != 0, respSel != 0, fn != 0 else { return false }
        return rcCallPointer(proc, fn, [obj, respSel, sel]) != 0
    }

    private func sbMsgSend(_ proc: RemoteCall, _ obj: UInt64, _ selector: String,
                           _ args: [UInt64] = []) -> UInt64 {
        guard obj != 0 else { return 0 }
        let sel = sbSelector(proc, selector)
        guard sel != 0 else { return 0 }
        let fn = sbSymbol(proc, "objc_msgSend")
        guard fn != 0 else { return 0 }
        let respSel = sbSelector(proc, "respondsToSelector:")
        guard respSel != 0, rcCallPointer(proc, fn, [obj, respSel, sel]) != 0 else { return 0 }
        return rcCallPointer(proc, fn, [obj, sel] + args)
    }

    private func sbNSString(_ proc: RemoteCall, _ text: String) -> UInt64 {
        let cstr = rcAllocTargetString(proc, text)
        guard cstr != 0 else { return 0 }
        defer { _ = rcCallRaw(proc, "free", [cstr]) }
        let cls = sbClass(proc, "NSString")
        guard cls != 0 else { return 0 }
        let alloc = sbMsgSend(proc, cls, "alloc")
        guard alloc != 0 else { return 0 }
        return sbMsgSend(proc, alloc, "initWithUTF8String:", [cstr])
    }

    private func sbRelease(_ proc: RemoteCall, _ obj: UInt64) {
        guard obj != 0 else { return }
        _ = rcCallRaw(proc, "CFRelease", [obj])
    }

    private func sbJSONObject(_ raw: String) -> [String: Any]? {
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj
    }

    // MARK: Target-side resources (keyed by SpringBoard pid)

    // SpringBoard HID events are constructed/dispatched in ObjC on the
    // SpringBoard RemoteCall session (LaraUIAutomationSupport.m) using normal
    // NSInvocation calls, never executable mmap pages. The helpers cache their
    // target-side client/invocations per SpringBoard process generation.

    // MARK: Touch / keyboard / button events

    private func sbTouchPhase(_ proc: RemoteCall, phase: String, nx: Double, ny: Double) -> SBUIFailure? {
        _ = proc
        let phaseNum: Int
        switch phase {
        case "down": phaseNum = 0
        case "move": phaseNum = 1
        case "up": phaseNum = 2
        default: return SBUIFailure(message: "invalid touch phase")
        }
        let raw = lara_sb_hid_touch_phase_json(nx, ny, phaseNum)
        guard let obj = sbJSONObject(raw) else {
            return SBUIFailure(message: "SpringBoard HID touch returned invalid response")
        }
        if (obj["ok"] as? Bool) == true { return nil }
        return SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard HID touch dispatch failed")
    }

    private func sbSendKeyEvent(page: UInt32, usage: UInt32, down: Bool) -> Bool {
        let raw = lara_sb_hid_key_event_json(page, usage, down, Self.sbDigitizerSenderID)
        guard let obj = sbJSONObject(raw) else { return false }
        return (obj["ok"] as? Bool) == true
    }

    private func sbReleaseKeyEvent(page: UInt32, usage: UInt32) -> Bool {
        for _ in 0..<4 {
            if sbSendKeyEvent(page: page, usage: usage, down: false) { return true }
            usleep(15_000)
        }
        return false
    }

    private func sbReleaseTouch(_ proc: RemoteCall, nx: Double, ny: Double) -> Bool {
        for _ in 0..<4 {
            if sbTouchPhase(proc, phase: "up", nx: nx, ny: ny) == nil { return true }
            usleep(15_000)
        }
        return false
    }

    private func normalizedUIPoint(x: Double, y: Double, status: [String: Any]) -> (Double, Double)? {
        guard let geo = status["geometry"] as? [String: Any],
              (geo["valid"] as? Bool) == true,
              let width = (geo["screenWidth"] as? NSNumber)?.doubleValue,
              let height = (geo["screenHeight"] as? NSNumber)?.doubleValue,
              width > 0, height > 0,
              x >= 0, x <= width, y >= 0, y <= height else {
            return nil
        }
        let nx0 = x / width
        let ny0 = y / height
        let orientation = (geo["orientation"] as? String) ?? "portrait"
        switch orientation {
        case "portraitUpsideDown":
            return (1.0 - nx0, 1.0 - ny0)
        case "landscapeLeft":
            return (ny0, 1.0 - nx0)
        case "landscapeRight":
            return (1.0 - ny0, nx0)
        default:
            return (nx0, ny0)
        }
    }

    private func springBoardTap(x: Double, y: Double, holdSeconds: Double,
                                status: [String: Any],
                                gestureToken: UInt64? = nil) -> Result<Void, SBUIFailure> {
        guard let (nx, ny) = normalizedUIPoint(x: x, y: y, status: status) else {
            return .failure(SBUIFailure(message: "Screen geometry unavailable or coordinates out of bounds"))
        }
        let token = gestureToken ?? uiGestureToken()
        return sbWithUIProc { proc in
            if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
            if let err = sbTouchPhase(proc, phase: "down", nx: nx, ny: ny) {
                return .failure(err)
            }
            var down = true
            var upDone = false
            func sendUp() -> Bool {
                if upDone { return true }
                if sbReleaseTouch(proc, nx: nx, ny: ny) {
                    upDone = true
                    down = false
                    return true
                }
                return false
            }
            defer { if down && !upDone { _ = sendUp() } }
            let hold = max(0.0, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                _ = sendUp()
                return .failure(gestureCancelledFailure())
            }
            if !sendUp() {
                return .failure(SBUIFailure(message: "SpringBoard touch up failed after retries; inputMaybeStuck=true"))
            }
            return .success(())
        }
    }

    private func springBoardSwipe(x1: Double, y1: Double, x2: Double, y2: Double,
                                  duration: Double, status: [String: Any],
                                  gestureToken: UInt64? = nil) -> Result<Void, SBUIFailure> {
        guard let (nx1, ny1) = normalizedUIPoint(x: x1, y: y1, status: status),
              let (nx2, ny2) = normalizedUIPoint(x: x2, y: y2, status: status) else {
            return .failure(SBUIFailure(message: "Screen geometry unavailable or coordinates out of bounds"))
        }
        let steps = 12
        let stepPause = max(0.0, min(duration, 10.0)) / Double(steps)
        let token = gestureToken ?? uiGestureToken()
        return sbWithUIProc { proc in
            if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
            if let err = sbTouchPhase(proc, phase: "down", nx: nx1, ny: ny1) {
                return .failure(err)
            }
            var lastNx = nx1, lastNy = ny1
            var down = true
            var upDone = false
            func sendUp() -> Bool {
                if upDone { return true }
                if sbReleaseTouch(proc, nx: lastNx, ny: lastNy) {
                    upDone = true
                    down = false
                    return true
                }
                return false
            }
            defer { if down && !upDone { _ = sendUp() } }
            for i in 1...steps {
                let t = Double(i) / Double(steps)
                let nx = nx1 + (nx2 - nx1) * t
                let ny = ny1 + (ny2 - ny1) * t
                if let err = sbTouchPhase(proc, phase: "move", nx: nx, ny: ny) {
                    _ = sendUp()
                    return .failure(err)
                }
                lastNx = nx; lastNy = ny
                if !interruptibleSleep(max(0.001, stepPause), token: token) {
                    _ = sendUp()
                    return .failure(gestureCancelledFailure())
                }
            }
            lastNx = nx2; lastNy = ny2
            if !sendUp() {
                return .failure(SBUIFailure(message: "SpringBoard touch up failed after retries; inputMaybeStuck=true"))
            }
            return .success(())
        }
    }

    private func springBoardPressConsumer(usage: UInt32, holdSeconds: Double,
                                          gestureToken: UInt64? = nil) -> Result<Void, SBUIFailure> {
        let token = gestureToken ?? uiGestureToken()
        return sbWithUIProc { _ in
            if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
            var down = false
            var upDone = false
            func sendUp() -> Bool {
                if upDone { return true }
                if sbReleaseKeyEvent(page: 0x0C, usage: usage) {
                    upDone = true
                    down = false
                    return true
                }
                return false
            }
            defer { if down && !upDone { _ = sendUp() } }
            guard sbSendKeyEvent(page: 0x0C, usage: usage, down: true) else {
                return .failure(SBUIFailure(message: "SpringBoard button down event failed"))
            }
            down = true
            let hold = max(0.01, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                _ = sendUp()
                return .failure(gestureCancelledFailure())
            }
            if !sendUp() {
                return .failure(SBUIFailure(message: "SpringBoard button up failed after retries; inputMaybeStuck=true"))
            }
            return .success(())
        }
    }

    private func springBoardPressKey(page: UInt32, usage: UInt32, modifiers: [UInt32],
                                     holdSeconds: Double,
                                     gestureToken: UInt64? = nil) -> Result<Void, SBUIFailure> {
        let token = gestureToken ?? uiGestureToken()
        return sbWithUIProc { _ in
            if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
            var downMods: [UInt32] = []
            var keyDown = false
            var keyUpDone = false
            func releaseMods() {
                var remaining: [UInt32] = []
                for mod in downMods.reversed() {
                    if !sbReleaseKeyEvent(page: 0x07, usage: mod) { remaining.append(mod) }
                }
                downMods = Array(remaining.reversed())
            }
            defer {
                if keyDown && !keyUpDone {
                    if sbReleaseKeyEvent(page: page, usage: usage) { keyDown = false; keyUpDone = true }
                }
                releaseMods()
            }
            for mod in modifiers {
                if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
                guard sbSendKeyEvent(page: 0x07, usage: mod, down: true) else {
                    return .failure(SBUIFailure(message: "SpringBoard modifier key down failed"))
                }
                downMods.append(mod)
            }
            guard sbSendKeyEvent(page: page, usage: usage, down: true) else {
                return .failure(SBUIFailure(message: "SpringBoard key down event failed"))
            }
            keyDown = true
            let hold = max(0.01, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                return .failure(gestureCancelledFailure())
            }
            let upOK = sbReleaseKeyEvent(page: page, usage: usage)
            if upOK { keyUpDone = true; keyDown = false }
            releaseMods()
            if !upOK || !downMods.isEmpty {
                return .failure(SBUIFailure(message: "SpringBoard key/modifier up failed after retries; inputMaybeStuck=true"))
            }
            return .success(())
        }
    }

    // MARK: Clipboard / typeText helpers (main-thread via CHRemote)

    private func sbPrepareSupportSession() -> SBUIFailure? {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure(let err):
            return err
        case .success(let proc):
            ch_remote_set_session(proc)
            return nil
        }
    }

    private enum SBClipboardRead {
        case text(String)
        case nonText
        case tooLarge
        case unavailable(String)
    }

    private func springBoardSetClipboard(_ text: String) -> Result<Void, SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_sb_clipboard_set_json(text)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard clipboard fallback returned invalid response"))
            }
            if (obj["ok"] as? Bool) == true { return .success(()) }
            return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard pasteboard write failed"))
        }
    }

    private func springBoardGetClipboard(maxBytes: Int) -> Result<SBClipboardRead, SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_sb_clipboard_get_json(maxBytes)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard clipboard fallback returned invalid response"))
            }
            if let err = obj["error"] as? String, (obj["available"] as? Bool) != true {
                return .failure(SBUIFailure(message: err))
            }
            let available = (obj["available"] as? Bool) == true
            let text = obj["text"] as? String
            let reason = obj["reason"] as? String
            if available, let text { return .success(.text(text)) }
            switch reason {
            case "non-text": return .success(.nonText)
            case "too-large": return .success(.tooLarge)
            default: return .success(.unavailable(reason ?? (obj["error"] as? String) ?? "unavailable"))
            }
        }
    }

    private func springBoardTypeText(_ text: String,
                                     gestureToken: UInt64? = nil)
        -> Result<(restored: Bool, restoreError: String?), SBUIFailure> {
        let token = gestureToken ?? uiGestureToken()
        if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
        return withSpringBoardSupport {
            let beginRaw = lara_sb_clipboard_replace_begin_json(text)
            guard let begin = sbJSONObject(beginRaw), (begin["ok"] as? Bool) == true else {
                let err = (sbJSONObject(beginRaw)?["error"] as? String) ?? "SpringBoard clipboard replace begin failed"
                return .failure(SBUIFailure(message: err))
            }
            let tokenText = (begin["snapshotToken"] as? String) ?? ""
            let snapshotToken = UInt64(tokenText) ?? 0
            guard snapshotToken != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard clipboard replace begin returned no snapshot token"))
            }
            let expectedChange = (begin["expectedChangeCount"] as? NSNumber)?.int64Value ?? 0
            let keyResult: Result<Void, SBUIFailure>
            if uiGestureCancelled(token) {
                keyResult = .failure(gestureCancelledFailure())
            } else {
                keyResult = sbWithUIProc { _ in
                    if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
                    func send(_ usage: UInt64, _ down: Bool) -> Bool {
                        sbSendKeyEvent(page: 0x07, usage: UInt32(usage), down: down)
                    }
                    var cmdDown = false, vDown = false
                    defer {
                        if vDown { _ = sbReleaseKeyEvent(page: 0x07, usage: 0x1A) }
                        if cmdDown { _ = sbReleaseKeyEvent(page: 0x07, usage: 0xE3) }
                    }
                    guard interruptibleSleep(0.04, token: token) else {
                        return .failure(gestureCancelledFailure())
                    }
                    guard send(0xE3, true) else {
                        return .failure(SBUIFailure(message: "SpringBoard Cmd down failed"))
                    }
                    cmdDown = true
                    guard interruptibleSleep(0.02, token: token) else {
                        return .failure(gestureCancelledFailure())
                    }
                    guard send(0x1A, true) else {
                        return .failure(SBUIFailure(message: "SpringBoard V down failed"))
                    }
                    vDown = true
                    guard interruptibleSleep(0.02, token: token) else {
                        return .failure(gestureCancelledFailure())
                    }
                    let vUpOK = sbReleaseKeyEvent(page: 0x07, usage: 0x1A)
                    if vUpOK { vDown = false }
                    let cmdUpOK = sbReleaseKeyEvent(page: 0x07, usage: 0xE3)
                    if cmdUpOK { cmdDown = false }
                    guard vUpOK && cmdUpOK else {
                        return .failure(SBUIFailure(message: "SpringBoard typeText key-up failed; inputMaybeStuck=true"))
                    }
                    return .success(())
                }
            }
            if case .success = keyResult {
                _ = interruptibleSleep(0.15, token: token)
            }
            let restoreRaw = lara_sb_clipboard_replace_restore_json(snapshotToken, expectedChange)
            let restoreObj = sbJSONObject(restoreRaw)
            let restoreOK = (restoreObj?["ok"] as? Bool) == true
            switch keyResult {
            case .failure(let err):
                // restore already consumed the token; nothing else to release.
                return .failure(err)
            case .success:
                let why: String? = restoreOK ? nil : ((restoreObj?["error"] as? String) ?? "unknown error")
                if let why { print("[ui-fallback] typeText dispatched but clipboard restore failed: \(why)") }
                return .success((restoreOK, why))
            }
        }
    }

    // Map US-ASCII to HID keyboard usage + Shift. Returns nil for non-ASCII or
    // unsupported control characters (keys mode rejects them instead of
    // silently dropping characters).
    private func asciiHIDKey(_ scalar: UnicodeScalar) -> (usage: UInt32, shift: Bool)? {
        let v = scalar.value
        if v >= 0x61 && v <= 0x7A { return (0x04 + (v - 0x61), false) } // a-z
        if v >= 0x41 && v <= 0x5A { return (0x04 + (v - 0x41), true) }  // A-Z
        if v >= 0x31 && v <= 0x39 { return (0x1E + (v - 0x31), false) } // 1-9
        if v == 0x30 { return (0x27, false) }                            // 0
        switch scalar {
        case " ": return (0x2C, false)
        case "\t": return (0x2B, false)
        case "\n", "\r": return (0x28, false)
        case "\u{08}": return (0x2A, false)
        case "\u{7F}": return (0x4C, false)
        case "!": return (0x1E, true)
        case "@": return (0x1F, true)
        case "#": return (0x20, true)
        case "$": return (0x21, true)
        case "%": return (0x22, true)
        case "^": return (0x23, true)
        case "&": return (0x24, true)
        case "*": return (0x25, true)
        case "(": return (0x26, true)
        case ")": return (0x27, true)
        case "-": return (0x2D, false)
        case "_": return (0x2D, true)
        case "=": return (0x2E, false)
        case "+": return (0x2E, true)
        case "[": return (0x2F, false)
        case "{": return (0x2F, true)
        case "]": return (0x30, false)
        case "}": return (0x30, true)
        case "\\": return (0x31, false)
        case "|": return (0x31, true)
        case ";": return (0x33, false)
        case ":": return (0x33, true)
        case "'": return (0x34, false)
        case "\"": return (0x34, true)
        case "`": return (0x35, false)
        case "~": return (0x35, true)
        case ",": return (0x36, false)
        case "<": return (0x36, true)
        case ".": return (0x37, false)
        case ">": return (0x37, true)
        case "/": return (0x38, false)
        case "?": return (0x38, true)
        default: return nil
        }
    }

    private func springBoardTypeTextKeys(_ text: String, cadenceMs: Int,
                                         submit: Bool,
                                         gestureToken: UInt64? = nil) -> Result<Void, SBUIFailure> {
        var keys: [(usage: UInt32, shift: Bool)] = []
        keys.reserveCapacity(text.unicodeScalars.count + (submit ? 1 : 0))
        for scalar in text.unicodeScalars {
            guard let mapped = asciiHIDKey(scalar) else {
                return .failure(SBUIFailure(message: "keys mode supports US-ASCII printable text, Tab, Return and Backspace only (unsupported scalar 0x\(String(scalar.value, radix: 16)))"))
            }
            keys.append(mapped)
        }
        if submit { keys.append((0x28, false)) }
        let pause = Double(max(0, min(cadenceMs, 200))) / 1000.0
        let token = gestureToken ?? uiGestureToken()
        return sbWithUIProc { _ in
            if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
            var sent = 0
            var shiftDown = false
            var keyDownUsage: UInt32? = nil
            defer {
                if let usage = keyDownUsage {
                    _ = sbReleaseKeyEvent(page: 0x07, usage: usage)
                }
                if shiftDown {
                    _ = sbReleaseKeyEvent(page: 0x07, usage: 0xE1)
                }
            }
            for item in keys {
                if !interruptibleSleep(0.008, token: token) {
                    return .failure(gestureCancelledFailure())
                }
                if item.shift {
                    guard sbSendKeyEvent(page: 0x07, usage: 0xE1, down: true) else {
                        return .failure(SBUIFailure(message: "SpringBoard Shift down failed"))
                    }
                    shiftDown = true
                }
                var usageDown = sbSendKeyEvent(page: 0x07, usage: item.usage, down: true)
                if !usageDown { usageDown = sbSendKeyEvent(page: 0x07, usage: item.usage, down: true) }
                if !usageDown {
                    if shiftDown && sbReleaseKeyEvent(page: 0x07, usage: 0xE1) { shiftDown = false }
                    return .failure(SBUIFailure(message: "SpringBoard key down failed at key \(sent + 1)"))
                }
                keyDownUsage = item.usage
                let usageUp = sbReleaseKeyEvent(page: 0x07, usage: item.usage)
                if usageUp { keyDownUsage = nil }
                if item.shift {
                    if sbReleaseKeyEvent(page: 0x07, usage: 0xE1) { shiftDown = false }
                }
                if !usageUp || shiftDown {
                    return .failure(SBUIFailure(message: "SpringBoard key up failed at key \(sent + 1); inputMaybeStuck=true"))
                }
                sent += 1
                if pause > 0 && !interruptibleSleep(pause, token: token) {
                    return .failure(gestureCancelledFailure())
                }
            }
            return .success(())
        }
    }

    // MARK: App launch / open URL / screenshot

    private func springBoardOpenApp(_ bundle: String) -> Result<Void, SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_sb_open_app_json(bundle)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard app launch returned invalid response"))
            }
            if (obj["ok"] as? Bool) == true { return .success(()) }
            return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard openApplicationWithBundleID failed"))
        }
    }

    private func springBoardOpenURL(_ url: String) -> Result<Void, SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_sb_open_url_json(url)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard openURL returned invalid response"))
            }
            if (obj["ok"] as? Bool) == true { return .success(()) }
            return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard openURL failed"))
        }
    }

    private func springBoardScreenshot(format: String, quality: Double, maxWidth: Double,
                                       orientation: String) -> Result<[String: Any], SBUIFailure> {
        let capture: Result<Data, SBUIFailure> = sbWithUIProc { proc in
            let createSym = sbSymbol(proc, "_UICreateScreenUIImage")
            let pngSym = sbSymbol(proc, "UIImagePNGRepresentation")
            guard createSym != 0, pngSym != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard screen capture symbols unavailable"))
            }
            // Drain target-side autoreleased objects (notably the NSData from
            // UIImagePNGRepresentation) by wrapping the capture in an explicit
            // Objective-C autorelease pool.
            let poolPush = sbSymbol(proc, "objc_autoreleasePoolPush")
            let poolPop = sbSymbol(proc, "objc_autoreleasePoolPop")
            let pool = (poolPush != 0 && poolPop != 0) ? rcCallPointer(proc, poolPush, []) : 0
            defer {
                if poolPush != 0 && poolPop != 0 {
                    _ = rcCallPointer(proc, poolPop, [pool])
                } else {
                    _ = poolPush
                }
            }
            let img = rcCallPointer(proc, createSym, [])
            guard img != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard _UICreateScreenUIImage returned nil"))
            }
            // UIKit objects created in SpringBoard must be released on its main thread.
            defer { _ = ch_r_msg2_main(img, "release", 0, 0, 0, 0) }
            let nsdata = rcCallPointer(proc, pngSym, [img])
            guard nsdata != 0 else {
                return .failure(SBUIFailure(message: "UIImagePNGRepresentation returned nil"))
            }
            let length = sbMsgSend(proc, nsdata, "length")
            guard length > 0, length <= UInt64(Self.sbRawScreenshotMaxBytes) else {
                return .failure(SBUIFailure(message: "SpringBoard screenshot payload is empty or exceeds \(Self.sbRawScreenshotMaxBytes) bytes"))
            }
            let buf = rcCallRaw(proc, "malloc", [length])
            guard buf != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard screenshot buffer allocation failed"))
            }
            defer { _ = rcCallRaw(proc, "free", [buf]) }
            guard sbResponds(proc, nsdata, "getBytes:length:") else {
                return .failure(SBUIFailure(message: "NSData getBytes:length: unavailable in SpringBoard"))
            }
            _ = sbMsgSend(proc, nsdata, "getBytes:length:", [buf, length])
            var data = Data(count: Int(length))
            let ok = data.withUnsafeMutableBytes { raw -> Bool in
                guard let base = raw.baseAddress else { return false }
                return proc.remoteRead(buf, to: base, size: length)
            }
            guard ok else {
                return .failure(SBUIFailure(message: "could not copy SpringBoard screenshot bytes"))
            }
            return .success(data)
        }
        let rawData: Data
        switch capture {
        case .failure(let err): return .failure(err)
        case .success(let d): rawData = d
        }
        var encodeError: NSError?
        guard let encoded = lara_screenshot_encode_captured_data(rawData,
                                                                format, quality, maxWidth,
                                                                orientation,
                                                                "springboard_rc_screenshot",
                                                                &encodeError) else {
            return .failure(SBUIFailure(message: encodeError?.localizedDescription ?? "SpringBoard screenshot encode failed"))
        }
        var result = (encoded as? [String: Any]) ?? [:]
        result["verified"] = false
        result["provider"] = "springboard_rc"
        return .success(result)
    }

    // MARK: SpringBoard idle timer

    private func springBoardSetIdleTimerLocked(_ proc: RemoteCall, _ disabled: Bool,
                                                allowDraining: Bool = false) -> Bool {
        // UIKit idle-timer state must be written/read on SpringBoard's main
        // thread; calling it from the RemoteCall synthetic thread can crash or
        // silently fail the readback.
        if !allowDraining && ch_remote_is_quiesced() { return false }
        guard proc.isTargetAlive, !proc.isBroken else { return false }
        ch_remote_set_session(proc)
        let raw = lara_sb_set_idle_timer_json(disabled, allowDraining)
        if let obj = sbJSONObject(raw), (obj["ok"] as? Bool) == true {
            sbUIIdleTimerOwned = disabled
            return true
        }
        return false
    }

    func springBoardSetIdleTimerDisabled(_ disabled: Bool) -> Bool {
        guard ch_remote_begin_operation() else { return false }
        defer { ch_remote_end_operation() }
        return withRCOperationLock {
            guard let proc = rcSession(process: USBDebugTarget.springBoard),
                  proc.isTargetAlive, !proc.isBroken else { return false }
            ch_remote_set_session(proc)
            return springBoardSetIdleTimerLocked(proc, disabled)
        }
    }

    func springBoardSetIdleTimerDisabled(on proc: RemoteCall, _ disabled: Bool) -> Bool {
        withRCOperationLock {
            guard proc.isTargetAlive, !proc.isBroken else { return false }
            return springBoardSetIdleTimerLocked(proc, disabled, allowDraining: true)
        }
    }

    func springBoardEnsureIdleTimerDisabled(_ disabled: Bool) -> Bool {
        if rcSession(process: USBDebugTarget.springBoard) != nil {
            return springBoardSetIdleTimerDisabled(disabled)
        }
        if !disabled { return false }
        switch sbEnsureSessionForUI() {
        case .failure:
            return false
        case .success:
            return springBoardSetIdleTimerDisabled(disabled)
        }
    }

    private func springBoardReleaseIdleTimerLocked(expectedPid: Int32)
        -> (released: Bool, pidChanged: Bool, message: String?) {
        guard let live = rcSession(process: USBDebugTarget.springBoard),
              live.isTargetAlive, !live.isBroken else {
            return (false, false, "no live SpringBoard RemoteCall session")
        }
        if expectedPid > 0 && live.pid != expectedPid {
            return (true, true, nil)
        }
        let ok = springBoardSetIdleTimerLocked(live, false)
        return (ok, false, ok ? nil : "SpringBoard did not confirm idleTimerDisabled=false")
    }

    /// Release a previously acquired SpringBoard idle-timer override. Uses an
    /// existing session if present; otherwise (off-main) may auto-initialize
    /// SpringBoard RemoteCall when Allow Dangerous Writes is enabled so a
    /// leftover crash marker can be cleaned up. If the SpringBoard pid changed,
    /// the old override died with the old process and is treated as released.
    func springBoardReleaseIdleTimer(expectedPid: Int32)
        -> (released: Bool, pidChanged: Bool, message: String?) {
        // If the SpringBoard RemoteCall session is gone (background teardown or
        // respawn), the persisted idle-timer marker cannot be released without
        // a session. Off the main thread, try a bounded auto-init so the
        // restore path cannot leak an active idle-timer override forever.
        if rcSession(process: USBDebugTarget.springBoard) == nil {
            guard !Thread.isMainThread else {
                return (false, false, "no live SpringBoard RemoteCall session")
            }
            guard Self.mutationsAllowed() else {
                return (false, false, "SpringBoard RemoteCall auto-init requires Allow Dangerous Writes")
            }
            guard !laramgr.shared.backgroundSuspendInFlight,
                  !laramgr.shared.lifecycleTeardownInFlight,
                  !ch_remote_is_quiesced() else {
                return (false, false, "SpringBoard RemoteCall auto-init skipped during lifecycle teardown")
            }
            guard laramgr.shared.stateSnapshot().dsready else {
                return (false, false, "no live SpringBoard RemoteCall session (Exploit/Initialize System not ready)")
            }
            switch ensureSpringBoardAutomationSession(allowAutoInit: true,
                                                     allowBackground: true,
                                                     timeout: 5.0) {
            case .failure(let err):
                return (false, false, "no live SpringBoard RemoteCall session: \(err.message)")
            case .success:
                break
            }
        }
        return withRCOperationLock { springBoardReleaseIdleTimerLocked(expectedPid: expectedPid) }
    }

    // MARK: Overlay target-file helper

    func ensureOverlaySpringBoardSession() -> Bool {
        guard ch_remote_begin_operation() else { return false }
        defer { ch_remote_end_operation() }
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure:
            return false
        case .success(let expected):
            return withRCOperationLock {
                guard let live = rcSession(process: USBDebugTarget.springBoard),
                      live === expected, live.isTargetAlive, !live.isBroken else { return false }
                ch_remote_set_session(live)
                return true
            }
        }
    }

    /// Create a retained (+1) SpringBoard UIImage from PNG data via target
    /// memory + main-thread NSData/UIImage initializers. Returns 0 on failure.
    func automationOverlayCreateImage(_ data: Data) -> UInt64 {
        guard !data.isEmpty else { return 0 }
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure:
            return 0
        case .success(let expected):
            return withRCOperationLock {
                guard let live = rcSession(process: USBDebugTarget.springBoard),
                      live === expected, live.isTargetAlive, !live.isBroken else { return 0 }
                let len = UInt64(data.count)
                let buf = rcCallRaw(live, "malloc", [len])
                guard buf != 0 else { return 0 }
                defer { _ = rcCallRaw(live, "free", [buf]) }
                let wrote = data.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    return live.remote_write(buf, from: base, size: len)
                }
                guard wrote else { return 0 }
                ch_remote_set_session(live)
                let nsDataCls = ch_r_class("NSData")
                guard nsDataCls != 0, ch_r_responds(nsDataCls, "alloc") else { return 0 }
                let nsDataAlloc = ch_r_msg2_main(nsDataCls, "alloc", 0, 0, 0, 0)
                guard nsDataAlloc != 0, ch_r_responds(nsDataAlloc, "initWithBytes:length:") else {
                    if nsDataAlloc != 0 { _ = ch_r_msg2_main(nsDataAlloc, "release", 0, 0, 0, 0) }
                    return 0
                }
                let nsData = ch_r_msg2_main(nsDataAlloc, "initWithBytes:length:", buf, len, 0, 0)
                guard nsData != 0 else {
                    _ = ch_r_msg2_main(nsDataAlloc, "release", 0, 0, 0, 0)
                    return 0
                }
                defer { _ = ch_r_msg2_main(nsData, "release", 0, 0, 0, 0) }
                let imageCls = ch_r_class("UIImage")
                guard imageCls != 0, ch_r_responds(imageCls, "alloc") else { return 0 }
                let imageAlloc = ch_r_msg2_main(imageCls, "alloc", 0, 0, 0, 0)
                guard imageAlloc != 0, ch_r_responds(imageAlloc, "initWithData:") else {
                    if imageAlloc != 0 { _ = ch_r_msg2_main(imageAlloc, "release", 0, 0, 0, 0) }
                    return 0
                }
                let image = ch_r_msg2_main(imageAlloc, "initWithData:", nsData, 0, 0, 0)
                if image == 0 { _ = ch_r_msg2_main(imageAlloc, "release", 0, 0, 0, 0) }
                return image
            }
        }
    }

    func automationOverlayWriteTargetFile(_ path: String, _ data: Data) -> Bool {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure:
            return false
        case .success(let expected):
            return withRCOperationLock {
                guard let live = rcSession(process: USBDebugTarget.springBoard),
                      live === expected, live.isTargetAlive, !live.isBroken else { return false }
                switch rcWriteFile(live, path, data) {
                case .success: return true
                case .failure: return false
                }
            }
        }
    }
}

// MARK: - UI automation state / wait / key helpers

extension USBDebugServer {
    func rpcOptionalBoolParam(_ params: [String: Any], _ key: String) -> RPCParamResult<Bool?> {
        guard let raw = params[key] else { return .success(nil) }
        if raw is NSNull { return .failure("\(key) must be a boolean") }
        guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else {
            return .failure("\(key) must be a boolean")
        }
        return .success(n.boolValue)
    }

    func rpcOptionalIntegerParam(_ params: [String: Any], _ key: String) -> RPCParamResult<Int?> {
        guard let raw = params[key] else { return .success(nil) }
        if raw is NSNull { return .failure("\(key) must be an integer") }
        guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else {
            return .failure("\(key) must be an integer")
        }
        let d = n.doubleValue
        guard d.isFinite, d.rounded(.towardZero) == d, d >= Double(Int.min), d <= Double(Int.max) else {
            return .failure("\(key) must be an integer")
        }
        return .success(Int(d))
    }

    func currentAutomationOverlayGeometry() -> AutomationOverlayGeometry? {
        let status = automationStatusObject()
        if let geo = AutomationOverlayGeometry(status: status) { return geo }
        let screen = UIScreen.main.bounds
        guard screen.width > 0, screen.height > 0 else { return nil }
        let orientation = screen.width > screen.height ? "landscapeRight" : "portrait"
        return AutomationOverlayGeometry(width: screen.width, height: screen.height, orientation: orientation)
    }

    @discardableResult
    func showAutomationOverlayAction(kind: String, label: String, provider: String,
                                     geometry: AutomationOverlayGeometry?,
                                     x1: Double = 0, y1: Double = 0,
                                     x2: Double = 0, y2: Double = 0,
                                     duration: Double? = nil) -> Bool {
        guard let geo = geometry ?? currentAutomationOverlayGeometry() else { return false }
        return LaraUIAutomationOverlay.shared.showAction(kind: kind, label: label, provider: provider,
                                                         geometry: geo, x1: x1, y1: y1,
                                                         x2: x2, y2: y2, duration: duration)
    }

    /// Adds lara-local orientation/display geometry to a SpringBoard state
    /// dictionary. Kept separate so polling loops can skip the extra
    /// status/main-thread geometry query until they actually return a state.
    func enrichUIStateWithGeometry(_ state: [String: Any]) -> [String: Any] {
        var out = state
        let status = automationStatusObject()
        if let geo = status["geometry"] as? [String: Any] {
            out["orientation"] = geo["orientation"] ?? "unknown"
            let w = (geo["screenWidth"] as? NSNumber)?.doubleValue ?? 0
            let h = (geo["screenHeight"] as? NSNumber)?.doubleValue ?? 0
            out["display"] = [
                "width": w,
                "height": h,
                "scale": Double(UIScreen.main.scale),
                "points": true,
            ]
        }
        out["provider"] = "springboard_rc"
        return out
    }

    func springBoardUIStateResult(includeGeometry: Bool = true) -> Result<[String: Any], SBUIFailure> {
        let stateResult: Result<[String: Any], SBUIFailure> = withSpringBoardSupport {
            let raw = lara_ui_state_json()
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard state returned invalid JSON"))
            }
            if let err = obj["error"] as? String, obj["screen"] == nil {
                return .failure(SBUIFailure(message: err))
            }
            var out = obj
            out["provider"] = "springboard_rc"
            return .success(out)
        }
        // Add lara-local geometry after releasing the RemoteCall lock so a
        // dispatch_sync(main) here can never deadlock with a main-thread caller
        // waiting for the RC lock.
        switch stateResult {
        case .failure(let err):
            return .failure(err)
        case .success(let out):
            return .success(includeGeometry ? enrichUIStateWithGeometry(out) : out)
        }
    }

    func springBoardAccessibilityTree(maxDepth: Int, maxNodes: Int,
                                      includeInvisible: Bool) -> Result<[String: Any], SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_ui_accessibility_tree_json(maxDepth, maxNodes, includeInvisible)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard accessibility tree returned invalid JSON"))
            }
            if let err = obj["error"] as? String, (obj["available"] as? Bool) != true {
                return .failure(SBUIFailure(message: err))
            }
            guard (obj["available"] as? Bool) == true else {
                let msg = (obj["error"] as? String) ?? (obj["partialError"] as? String) ??
                    "SpringBoard accessibility tree unavailable"
                return .failure(SBUIFailure(message: msg))
            }
            return .success(obj)
        }
    }

    private func treeNumber(_ value: Any?) -> Double {
        if let d = value as? Double { return d }
        if let n = value as? NSNumber { return n.doubleValue }
        if let s = value as? String, let d = Double(s) { return d }
        return 0
    }

    private func treeString(_ value: Any?) -> String? {
        if let s = value as? String { return s }
        if let n = value as? NSNumber { return n.stringValue }
        return nil
    }

    private func isTextEntryRole(_ role: String) -> Bool {
        return role == "AXTextField" || role == "AXTextArea" || role == "AXSecureTextField" ||
            role == "AXSearchField"
    }

    private func stableTreeSignature(_ nodes: [[String: Any]], application: String? = nil) -> String {
        var hash: UInt64 = 14695981039346656037
        func mix(_ value: String) {
            for byte in value.utf8 {
                hash ^= UInt64(byte)
                hash = hash &* 1099511628211
            }
            hash ^= 0x1f
            hash = hash &* 1099511628211
        }
        if let application { mix("app:\(application)") }
        for node in nodes {
            mix(node["role"] as? String ?? "")
            mix(node["label"] as? String ?? "")
            mix(node["value"] as? String ?? "")
            mix(node["identifier"] as? String ?? "")
            mix(node["placeholder"] as? String ?? "")
            mix((node["secure"] as? Bool) == true ? "sec1" : "sec0")
            mix((node["textEntry"] as? Bool) == true ? "te1" : "te0")
            if let frame = node["frame"] as? [String: Any] {
                mix("\(Int(treeNumber(frame["x"]).rounded())),\(Int(treeNumber(frame["y"]).rounded())),\(Int(treeNumber(frame["width"]).rounded())),\(Int(treeNumber(frame["height"]).rounded()))")
            } else {
                mix("noframe")
            }
            mix((node["selected"] as? Bool) == true ? "1" : "0")
            mix((node["visible"] as? Bool) == true ? "1" : "0")
            mix((node["enabled"] as? Bool) == true ? "1" : "0")
            mix((node["focused"] as? Bool) == true ? "1" : "0")
            mix((node["firstResponder"] as? Bool) == true ? "1" : "0")
        }
        return String(format: "%016llx", hash)
    }

    private func enrichAccessibilityTree(_ raw: [String: Any], status: [String: Any]? = nil) -> [String: Any] {
        var out = raw
        let nodes = (raw["nodes"] as? [[String: Any]]) ?? []
        let st = status ?? automationStatusObject()
        let geo = geometryForStatus(st)
        // Never fabricate a device screen size when geometry is unavailable.
        // Fall back to the bounding box of observed node frames, leaving the
        // screen invalid/zero if there are no frames at all.
        var inferredWidth = 0.0
        var inferredHeight = 0.0
        if !geo.valid {
            for rawNode in nodes {
                guard let frame = rawNode["frame"] as? [String: Any] else { continue }
                let x = treeNumber(frame["x"])
                let y = treeNumber(frame["y"])
                let w = treeNumber(frame["width"])
                let h = treeNumber(frame["height"])
                if w > 0 && h > 0 {
                    inferredWidth = max(inferredWidth, x + w)
                    inferredHeight = max(inferredHeight, y + h)
                }
            }
        }
        let screenWidth = geo.valid ? geo.width : ceil(inferredWidth)
        let screenHeight = geo.valid ? geo.height : ceil(inferredHeight)
        let interactiveRoles: Set<String> = [
            "AXButton", "AXLink", "AXTextField", "AXTextArea", "AXSecureTextField",
            "AXSearchField", "AXAdjustable", "AXPicker"
        ]
        var enriched: [[String: Any]] = []
        enriched.reserveCapacity(nodes.count)
        var scrollAreas: [[String: Any]] = []
        var firstResponderIndex: Int? = nil
        var keyboardKeys = 0
        var hasKeyboardRole = false
        let keyboardLabels: Set<String> = ["shift", "delete", "return", "space", "123", "abc", "emoji", "dictation"]
        for (index, rawNode) in nodes.enumerated() {
            var node = rawNode
            let role = node["role"] as? String ?? ""
            let label = node["label"] as? String ?? ""
            let visible = (node["visible"] as? Bool) ?? true
            let enabled = (node["enabled"] as? Bool) ?? true
            let focused = (node["focused"] as? Bool) ?? false
            let textEntry = (node["textEntry"] as? Bool) == true || isTextEntryRole(role)
            let secure = (node["secure"] as? Bool) == true || role == "AXSecureTextField"
            let frame = node["frame"] as? [String: Any]
            let x = treeNumber(frame?["x"])
            let y = treeNumber(frame?["y"])
            let w = treeNumber(frame?["width"])
            let h = treeNumber(frame?["height"])
            let hasFrame = w > 0 && h > 0
            let hasScreen = screenWidth > 0 && screenHeight > 0
            let inScreen = hasScreen && hasFrame && x < screenWidth && y < screenHeight && x + w > 0 && y + h > 0
            let clipped = inScreen && (x < 0 || y < 0 || x + w > screenWidth || y + h > screenHeight)
            let fullyOnScreen = hasScreen && hasFrame && x >= 0 && y >= 0 && x + w <= screenWidth && y + h <= screenHeight
            let scrollable = role == "AXScrollArea"
            let fullWidthRow = role == "AXStaticText" && !label.isEmpty && w >= screenWidth * 0.85 && h >= 24
            let tappable = interactiveRoles.contains(role) || fullWidthRow
            let hittable = visible && enabled && inScreen && !clipped
            var actions: [String] = []
            if tappable { actions.append("tap") }
            if textEntry { actions.append("type") }
            if scrollable { actions.append("scroll") }
            if role == "AXAdjustable" { actions.append("adjust") }
            if role == "AXLink" { actions.append("open") }
            node["index"] = index
            node["inScreen"] = inScreen
            node["clipped"] = clipped
            node["fullyOnScreen"] = fullyOnScreen
            node["scrollable"] = scrollable
            node["tappable"] = tappable
            node["hittable"] = hittable
            node["textEntry"] = textEntry
            node["secure"] = secure
            node["actions"] = actions
            node["firstResponder"] = false
            node["coveredBy"] = NSNull()
            if focused && firstResponderIndex == nil && textEntry {
                firstResponderIndex = index
            }
            if scrollable {
                scrollAreas.append(["index": index, "frame": frame ?? [:]])
            }
            let lowerRole = role.lowercased()
            let lowerLabel = label.lowercased()
            let nodeIdentifier = (node["identifier"] as? String ?? "").lowercased()
            let isKeyboardRole = lowerRole.contains("keyboard") || lowerRole == "axkey" || lowerRole == "axkeyrow"
            if isKeyboardRole {
                hasKeyboardRole = true
                keyboardKeys += 1
            } else if role == "AXButton" || lowerRole == "axkey" {
                let inKeyboardZone = screenHeight > 0 && hasFrame &&
                    (y + h / 2.0) > screenHeight * 0.45
                if keyboardLabels.contains(lowerLabel) {
                    keyboardKeys += 1
                } else if nodeIdentifier.contains("keyboard") || nodeIdentifier.contains("key-") {
                    keyboardKeys += 1
                } else if inKeyboardZone && hasFrame && w <= screenWidth * 0.35 && h <= 140 &&
                            (label.count == 1 || lowerLabel == "go" || lowerLabel == "next" ||
                             lowerLabel == "done" || lowerLabel == "search") {
                    keyboardKeys += 1
                }
            }
            enriched.append(node)
        }
        if let idx = firstResponderIndex, idx < enriched.count {
            var responderNode = enriched[idx]
            responderNode["firstResponder"] = true
            enriched[idx] = responderNode
        }
        let keyboardVisible = hasKeyboardRole || keyboardKeys >= 2
        out["keyboardKeyCount"] = keyboardKeys
        out["keyboardDetection"] = hasKeyboardRole ? "ax_keyboard_role" : "heuristic_keyboard_keys"
        out["keyboardConfidence"] = (hasKeyboardRole || keyboardKeys >= 5) ? "high"
            : (keyboardVisible ? "medium" : "low")
        out["nodes"] = enriched
        out["nodeCount"] = enriched.count
        out["signature"] = stableTreeSignature(enriched, application: raw["application"] as? String)
        out["screen"] = [
            "width": screenWidth,
            "height": screenHeight,
            "valid": geo.valid,
            "source": geo.valid ? "geometry" : "inferred_from_tree",
        ]
        out["geometryAvailable"] = geo.valid
        out["scrollAreas"] = scrollAreas
        out["firstResponderIndex"] = firstResponderIndex.map { $0 as Any } ?? NSNull()
        out["keyboardVisible"] = keyboardVisible
        out["hitTestAvailable"] = false
        out["hitTestNote"] = "hittable/clipped use screen bounds, visibility and enablement only; verify covered controls by checking the tree after action"
        return out
    }

    private func fetchEnrichedTree(maxDepth: Int = 6, maxNodes: Int = 300,
                                   includeInvisible: Bool = false,
                                   status: [String: Any]? = nil) -> Result<[String: Any], SBUIFailure> {
        switch springBoardAccessibilityTree(maxDepth: maxDepth, maxNodes: maxNodes,
                                            includeInvisible: includeInvisible) {
        case .failure(let err):
            return .failure(err)
        case .success(let tree):
            return .success(enrichAccessibilityTree(tree, status: status))
        }
    }

    private func compactSnapshot(_ tree: [String: Any], maxNodes: Int = 200) -> [String: Any] {
        var out = tree
        let nodes = (tree["nodes"] as? [[String: Any]]) ?? []
        let filtered = nodes.filter { node in
            let label = node["label"] as? String ?? ""
            let value = node["value"] as? String ?? ""
            return !label.isEmpty || !value.isEmpty ||
                (node["tappable"] as? Bool) == true ||
                (node["scrollable"] as? Bool) == true ||
                (node["textEntry"] as? Bool) == true ||
                (node["focused"] as? Bool) == true
        }
        let returned = Array(filtered.prefix(maxNodes))
        out["nodes"] = returned
        out["returnedCount"] = returned.count
        out["filteredCount"] = filtered.count
        out["compact"] = true
        out["fullNodeCount"] = nodes.count
        out["nodeCount"] = returned.count
        out["nodeCountNote"] = "nodeCount is the compact returned array count; fullNodeCount is the original tree count"
        out["truncatedCompact"] = filtered.count > maxNodes
        return out
    }

    private func parseTreeQuery(_ params: [String: Any], requireMatcher: Bool = true) -> RPCParamResult<UITreeQuerySpec> {
        let label: String?
        switch rpcOptionalStringParam(params, "label", maxBytes: 512) {
        case .failure(let message): return .failure(message)
        case .success(let value): label = value?.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let role: String?
        switch rpcOptionalStringParam(params, "role", maxBytes: 64) {
        case .failure(let message): return .failure(message)
        case .success(let value): role = value?.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let value: String?
        switch rpcOptionalStringParam(params, "value", maxBytes: 1024) {
        case .failure(let message): return .failure(message)
        case .success(let v): value = v
        }
        let identifier: String?
        switch rpcOptionalStringParam(params, "identifier", maxBytes: 256) {
        case .failure(let message): return .failure(message)
        case .success(let v): identifier = v?.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let contains: Bool
        switch rpcOptionalBoolParam(params, "contains") {
        case .failure(let message): return .failure(message)
        case .success(let v): contains = v ?? false
        }
        let spec = UITreeQuerySpec(label: label?.isEmpty == true ? nil : label,
                                   role: role?.isEmpty == true ? nil : role,
                                   value: value?.isEmpty == true ? nil : value,
                                   identifier: identifier?.isEmpty == true ? nil : identifier,
                                   contains: contains)
        if requireMatcher && spec.isEmpty {
            return .failure("at least one of label, role, value, identifier is required")
        }
        return .success(spec)
    }

    private func parseExpectationQuery(_ params: [String: Any]) -> RPCParamResult<UITreeQuerySpec?> {
        let label: String?
        switch rpcOptionalStringParam(params, "expectLabel", maxBytes: 512) {
        case .failure(let message): return .failure(message)
        case .success(let value):
            let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines)
            label = trimmed?.isEmpty == true ? nil : trimmed
        }
        let role: String?
        switch rpcOptionalStringParam(params, "expectRole", maxBytes: 64) {
        case .failure(let message): return .failure(message)
        case .success(let value):
            let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines)
            role = trimmed?.isEmpty == true ? nil : trimmed
        }
        if label == nil && role == nil { return .success(nil) }
        return .success(UITreeQuerySpec(label: label, role: role, value: nil, identifier: nil, contains: false))
    }

    private func nodeMatchesQuery(_ node: [String: Any], _ query: UITreeQuerySpec) -> Bool {
        func matchesText(_ actual: String?, _ wanted: String, caseInsensitiveExact: Bool = false) -> Bool {
            guard let actual else { return false }
            if query.contains {
                return actual.lowercased().contains(wanted.lowercased())
            }
            if caseInsensitiveExact {
                return actual.caseInsensitiveCompare(wanted) == .orderedSame
            }
            return actual == wanted
        }
        if let label = query.label, !matchesText(node["label"] as? String, label) { return false }
        if let role = query.role, !matchesText(node["role"] as? String, role, caseInsensitiveExact: true) { return false }
        if let value = query.value, !matchesText(treeString(node["value"]), value) { return false }
        if let identifier = query.identifier, !matchesText(node["identifier"] as? String, identifier) { return false }
        return true
    }

    private func matchingTreeNodes(_ tree: [String: Any], _ query: UITreeQuerySpec) -> [[String: Any]] {
        let nodes = (tree["nodes"] as? [[String: Any]]) ?? []
        return nodes.filter { nodeMatchesQuery($0, query) }
    }

    /// Matches that are actually visible and on-screen. Used by label waits,
    /// taps and scroll-to-label so off-screen/invisible tree nodes do not
    /// satisfy an interaction or terminate a scroll early.
    private func matchingVisibleTreeNodes(_ tree: [String: Any], _ query: UITreeQuerySpec) -> [[String: Any]] {
        return matchingTreeNodes(tree, query).filter { node in
            let visible = (node["visible"] as? Bool) ?? true
            let enabled = (node["enabled"] as? Bool) ?? true
            let inScreen = (node["inScreen"] as? Bool) ?? false
            return visible && enabled && inScreen
        }
    }

    private func isProtectedTerminationBundle(_ bundle: String) -> Bool {
        let protected = Set([
            "com.apple.springboard", "com.apple.pineboard", "com.apple.AccessibilityUIServer",
            "com.apple.InCallService", "com.apple.CarPlayTemplateUIHost",
            "com.apple.mobilesms.compose", "com.apple.Passcode",
            Bundle.main.bundleIdentifier ?? "",
        ].map { $0.lowercased() })
        return protected.contains(bundle.lowercased())
    }

    private func treeLabelsSample(_ tree: [String: Any], limit: Int = 25) -> [String] {
        let nodes = (tree["nodes"] as? [[String: Any]]) ?? []
        var seen = Set<String>()
        var labels: [String] = []
        for node in nodes {
            if let label = node["label"] as? String, !label.isEmpty, seen.insert(label).inserted {
                labels.append(label)
                if labels.count >= limit { break }
            }
        }
        return labels
    }

    private func parseTimeoutPoll(_ params: [String: Any], defaultTimeout: Int = 10_000,
                                  defaultPoll: Int = 300) -> RPCParamResult<(Int, Int)> {
        let timeoutMs: Int
        switch rpcOptionalIntegerParam(params, "timeoutMs") {
        case .failure(let message): return .failure(message)
        case .success(let value):
            timeoutMs = value ?? defaultTimeout
            guard timeoutMs >= 100 && timeoutMs <= 30_000 else {
                return .failure("timeoutMs must be between 100 and 30000")
            }
        }
        let pollMs: Int
        switch rpcOptionalIntegerParam(params, "pollMs") {
        case .failure(let message): return .failure(message)
        case .success(let value):
            pollMs = value ?? defaultPoll
            guard pollMs >= 50 && pollMs <= 2000 else {
                return .failure("pollMs must be between 50 and 2000")
            }
        }
        return .success((timeoutMs, pollMs))
    }

    private func dispatchTapAt(x: Double, y: Double, overlayAllowed: Bool,
                               status: [String: Any],
                               overlayGeo: AutomationOverlayGeometry?,
                               token: UInt64) -> Result<String, SBUIFailure> {
        let label = "TAP (\(Int(x.rounded())), \(Int(y.rounded())))"
        if uiGestureCancelled(token) {
            return .failure(SBUIFailure(message: "Tap cancelled for lifecycle teardown"))
        }
        if (status["available"] as? Bool) == true, lara_automation_tap(x, y) {
            if overlayAllowed {
                showAutomationOverlayAction(kind: "tap", label: label, provider: "lara_hid",
                                            geometry: overlayGeo, x1: x, y1: y)
            }
            return .success("lara_hid")
        }
        if uiGestureCancelled(token) {
            return .failure(SBUIFailure(message: "Tap cancelled for lifecycle teardown"))
        }
        switch springBoardTap(x: x, y: y, holdSeconds: 0.06, status: status, gestureToken: token) {
        case .success:
            if overlayAllowed {
                showAutomationOverlayAction(kind: "tap", label: label, provider: "springboard_rc",
                                            geometry: overlayGeo, x1: x, y1: y)
            }
            return .success("springboard_rc")
        case .failure(let err):
            return .failure(err)
        }
    }

    private func dispatchSwipeAt(x1: Double, y1: Double, x2: Double, y2: Double,
                                 duration: Double, overlayAllowed: Bool,
                                 status: [String: Any],
                                 overlayGeo: AutomationOverlayGeometry?,
                                 token: UInt64) -> Result<String, SBUIFailure> {
        let label = "SWIPE (\(Int(x1.rounded())),\(Int(y1.rounded()))) -> (\(Int(x2.rounded())),\(Int(y2.rounded())))"
        if uiGestureCancelled(token) {
            return .failure(SBUIFailure(message: "Swipe cancelled for lifecycle teardown"))
        }
        if (status["available"] as? Bool) == true, lara_automation_swipe(x1, y1, x2, y2, duration) {
            if overlayAllowed {
                showAutomationOverlayAction(kind: "swipe", label: label, provider: "lara_hid",
                                            geometry: overlayGeo, x1: x1, y1: y1, x2: x2, y2: y2, duration: duration)
            }
            return .success("lara_hid")
        }
        if uiGestureCancelled(token) {
            return .failure(SBUIFailure(message: "Swipe cancelled for lifecycle teardown"))
        }
        switch springBoardSwipe(x1: x1, y1: y1, x2: x2, y2: y2, duration: duration,
                                status: status, gestureToken: token) {
        case .success:
            if overlayAllowed {
                showAutomationOverlayAction(kind: "swipe", label: label, provider: "springboard_rc",
                                            geometry: overlayGeo, x1: x1, y1: y1, x2: x2, y2: y2, duration: duration)
            }
            return .success("springboard_rc")
        case .failure(let err):
            return .failure(err)
        }
    }

    private struct TextFieldInfo {
        let identity: String
        let role: String
        let label: String
        let identifier: String
        let value: String
        let placeholder: String
        let focused: Bool
        let secure: Bool
        let index: Int
        let frameX: Double
        let frameY: Double
    }

    private func textFieldIdentity(role: String, label: String, identifier: String,
                                   placeholder: String, frame: [String: Any]?) -> String {
        // Prefer a frame-independent identity: opening the keyboard can shift
        // or scroll the field, so a coordinate-based key would stop matching.
        // AX identifiers are frequently just "0"; treat that as absent and
        // combine the stable attributes that actually exist.
        let usableIdentifier = (!identifier.isEmpty && identifier != "0") ? identifier : ""
        if !label.isEmpty || !placeholder.isEmpty || !usableIdentifier.isEmpty {
            return "\(role)|l:\(label)|p:\(placeholder)|i:\(usableIdentifier)"
        }
        // Anonymous fields still need a non-global identity; callers that get
        // multiple matches disambiguate by nearest frame in findTextField.
        return "anon:\(role)"
    }

    private func textFieldInfo(fromNode node: [String: Any], index: Int) -> TextFieldInfo? {
        let role = node["role"] as? String ?? ""
        guard isTextEntryRole(role) || (node["textEntry"] as? Bool) == true else { return nil }
        let label = node["label"] as? String ?? ""
        let identifier = node["identifier"] as? String ?? ""
        let value = treeString(node["value"]) ?? ""
        let placeholder = treeString(node["placeholder"]) ?? ""
        let focused = (node["focused"] as? Bool) == true || (node["firstResponder"] as? Bool) == true
        let secure = (node["secure"] as? Bool) == true || role == "AXSecureTextField"
        let frame = node["frame"] as? [String: Any]
        return TextFieldInfo(identity: textFieldIdentity(role: role, label: label,
                                                         identifier: identifier,
                                                         placeholder: placeholder, frame: frame),
                             role: role, label: label, identifier: identifier, value: value,
                             placeholder: placeholder, focused: focused, secure: secure, index: index,
                             frameX: treeNumber(frame?["x"]), frameY: treeNumber(frame?["y"]))
    }

    private func textEntrySnapshot(maxDepth: Int = 6, maxNodes: Int = 300)
        -> Result<(fields: [TextFieldInfo], signature: String), SBUIFailure> {
        switch fetchEnrichedTree(maxDepth: maxDepth, maxNodes: maxNodes, includeInvisible: false) {
        case .failure(let err):
            return .failure(err)
        case .success(let tree):
            let nodes = (tree["nodes"] as? [[String: Any]]) ?? []
            var fields: [TextFieldInfo] = []
            for (i, node) in nodes.enumerated() {
                if let info = textFieldInfo(fromNode: node, index: i) { fields.append(info) }
            }
            return .success((fields, (tree["signature"] as? String) ?? ""))
        }
    }

    private func findTextField(_ fields: [TextFieldInfo], matching target: TextFieldInfo) -> TextFieldInfo? {
        let same = fields.filter { $0.identity == target.identity }
        if same.count <= 1 { return same.first }
        if let focused = same.first(where: { $0.focused }) { return focused }
        if let sameIndex = same.first(where: { $0.index == target.index }) { return sameIndex }
        // Anonymous fields can shift when the keyboard opens; pick the nearest
        // frame center instead of always falling back to the first match.
        if target.frameX != 0 || target.frameY != 0 {
            let nearest = same.min { a, b in
                let da = abs(a.frameX - target.frameX) + abs(a.frameY - target.frameY)
                let db = abs(b.frameX - target.frameX) + abs(b.frameY - target.frameY)
                return da < db
            }
            if let nearest { return nearest }
        }
        return same.first
    }

    private func textFieldIsCleared(_ field: TextFieldInfo) -> Bool {
        if field.value.isEmpty { return true }
        if !field.placeholder.isEmpty && field.value == field.placeholder { return true }
        return false
    }

    private func performTypeTextCore(text: String, mode: String, cadenceMs: Int, submit: Bool,
                                     overlayAllowed: Bool,
                                     overlayGeo: AutomationOverlayGeometry?,
                                     status: [String: Any],
                                     token: UInt64,
                                     sessionId: String,
                                     expectedTarget: TextFieldInfo? = nil)
        -> Result<[String: Any], SBUIFailure> {
        let beforeResult = textEntrySnapshot()
        let beforeFields: [TextFieldInfo]?
        let beforeSignature: String
        switch beforeResult {
        case .success(let snap):
            beforeFields = snap.fields
            beforeSignature = snap.signature
        case .failure:
            beforeFields = nil
            beforeSignature = ""
        }
        let beforeTarget: TextFieldInfo? = {
            if let expected = expectedTarget, let fields = beforeFields,
               let found = findTextField(fields, matching: expected) { return found }
            if let focused = beforeFields?.first(where: { $0.focused }) { return focused }
            if let fields = beforeFields, fields.count == 1 { return fields[0] }
            return nil
        }()
        var attempts: [[String: Any]] = []
        var dispatched = false
        var usedMode = ""
        var provider = ""
        var clipboardRestored = true
        var clipboardRestoreError: String? = nil
        var lastError: String?
        let trimmedMode = mode

        func verifyTyped() -> (changed: Bool, verified: Bool, observable: Bool,
                               fieldValue: String?, identity: String?) {
            _ = interruptibleSleep(0.24, token: token)
            guard let beforeFields, case .success(let afterSnap) = textEntrySnapshot() else {
                return (false, false, false, nil, nil)
            }
            let changed = beforeSignature != afterSnap.signature
            // Only verify against a deterministic target. With multiple
            // unfocused fields, never guess the first one; allow the uniquely
            // changed field to identify the target instead.
            var target: TextFieldInfo? = beforeTarget
            if target == nil {
                if let focused = beforeFields.first(where: { $0.focused }) {
                    target = focused
                } else if beforeFields.count == 1 {
                    target = beforeFields[0]
                } else if let focusedAfter = afterSnap.fields.first(where: { $0.focused }) {
                    target = beforeFields.first(where: { $0.identity == focusedAfter.identity })
                } else {
                    var changedPairs: [(TextFieldInfo, TextFieldInfo)] = []
                    for after in afterSnap.fields {
                        if let old = beforeFields.first(where: { $0.identity == after.identity }),
                           old.value != after.value {
                            changedPairs.append((old, after))
                        }
                    }
                    if changedPairs.count == 1 {
                        let (old, after) = changedPairs[0]
                        if old.secure {
                            return (changed, false, false, nil, old.identity)
                        }
                        let value = after.value
                        let exact = value == text
                        let appended = value != old.value && value.hasSuffix(text)
                        return (changed, exact || appended, true, value, old.identity)
                    }
                    return (changed, false, false, nil, nil)
                }
            }
            guard let target else { return (changed, false, false, nil, nil) }
            guard let after = findTextField(afterSnap.fields, matching: target) else {
                return (changed, false, false, nil, target.identity)
            }
            if target.secure {
                // Never expose the secret field's value or claim verification.
                return (changed, false, false, nil, target.identity)
            }
            let beforeValue = target.value
            let afterValue = after.value
            let exact = afterValue == text
            let appended = afterValue != beforeValue && afterValue.hasSuffix(text)
            return (changed, exact || appended, true, afterValue, target.identity)
        }

        if trimmedMode == "paste" || trimmedMode == "auto" {
            uiClipboardOpLock.lock()
            var pasteResult: Result<(provider: String, restored: Bool, restoreError: String?), SBUIFailure>
            if uiGestureCancelled(token) {
                pasteResult = .failure(gestureCancelledFailure())
            } else if (status["keyboardAvailable"] as? Bool) == true,
                      text.withCString({ lara_automation_type_text($0) }) {
                let restored = lara_automation_last_text_clipboard_restored()
                pasteResult = .success(("lara_hid", restored,
                                        restored ? nil : lara_automation_last_error()))
            } else if uiGestureCancelled(token) {
                pasteResult = .failure(gestureCancelledFailure())
            } else {
                switch springBoardTypeText(text, gestureToken: token) {
                case .success(let r): pasteResult = .success(("springboard_rc", r.restored, r.restoreError))
                case .failure(let err): pasteResult = .failure(err)
                }
            }
            uiClipboardOpLock.unlock()
            switch pasteResult {
            case .failure(let err):
                lastError = err.message
                attempts.append(["mode": "paste", "error": err.message])
                if trimmedMode == "paste" { return .failure(err) }
            case .success(let result):
                dispatched = true
                usedMode = "paste"
                provider = result.provider
                clipboardRestored = result.restored
                clipboardRestoreError = result.restoreError
                var attemptInfo: [String: Any] = ["mode": "paste", "provider": result.provider,
                                                  "ok": true, "clipboardRestored": result.restored]
                if let e = result.restoreError { attemptInfo["clipboardRestoreError"] = e }
                attempts.append(attemptInfo)
                if trimmedMode == "auto" {
                    let verified = verifyTyped()
                    if verified.observable && !verified.changed && !verified.verified {
                        attempts.append(["mode": "paste", "error": "no observable text-field change"])
                        dispatched = false
                        usedMode = ""
                        provider = ""
                        clipboardRestored = true
                        clipboardRestoreError = nil
                    } else if !verified.observable {
                        attempts.append(["mode": "paste", "verification": "unavailable"])
                    }
                }
            }
        }

        if !dispatched && (trimmedMode == "keys" || trimmedMode == "auto") {
            var keyError: String?
            for scalar in text.unicodeScalars where asciiHIDKey(scalar) == nil {
                keyError = "keys mode supports US-ASCII printable text, Tab, Return and Backspace only (unsupported U+\(String(scalar.value, radix: 16)))"
                break
            }
            if keyError == nil {
                let keyCount = text.unicodeScalars.count + (submit ? 1 : 0)
                let estimatedMs = keyCount * (8 + cadenceMs)
                if estimatedMs > 30_000 {
                    keyError = "keys mode typing duration is too long (estimated \(estimatedMs)ms; limit is 30000ms)"
                }
            }
            if let keyError {
                lastError = keyError
                attempts.append(["mode": "keys", "error": keyError])
                if trimmedMode == "keys" {
                    return .failure(SBUIFailure(message: keyError))
                }
            } else {
                var keyProvider: String? = nil
                var directFailure: String? = nil
                if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
                var directCharsSent = 0
                if (status["keyboardAvailable"] as? Bool) == true {
                    var allOK = true
                    for scalar in text.unicodeScalars {
                        if uiGestureCancelled(token) { allOK = false; break }
                        guard let mapped = asciiHIDKey(scalar) else { allOK = false; break }
                        let mods: [UInt32] = mapped.shift ? [0xE1] : []
                        let sent: Bool = mods.withUnsafeBufferPointer { buf in
                            lara_automation_press_key(0x07, mapped.usage, buf.baseAddress,
                                                      UInt32(buf.count), 0.015)
                        }
                        if !sent { allOK = false; break }
                        directCharsSent += 1
                        if cadenceMs > 0 &&
                           !interruptibleSleep(Double(cadenceMs) / 1000.0, token: token) {
                            if !waitForUISessionLease(sessionId: sessionId) {
                                return .failure(SBUIFailure(message: "UI session expired while typing"))
                            }
                            allOK = false
                            break
                        }
                    }
                    if allOK {
                        keyProvider = "lara_hid"
                    } else {
                        let why = lara_automation_last_error() ?? "direct HID key dispatch failed"
                        if directCharsSent > 0 {
                            // Some characters were already delivered; falling
                            // back would duplicate them.
                            keyError = "direct HID keys failed after \(directCharsSent) character(s): \(why)"
                        } else {
                            directFailure = why
                        }
                    }
                }
                if keyProvider == nil && keyError == nil {
                    switch springBoardTypeTextKeys(text, cadenceMs: cadenceMs, submit: false,
                                                   gestureToken: token) {
                    case .success:
                        keyProvider = "springboard_rc"
                    case .failure(let err):
                        keyError = directFailure.map { "\($0); SpringBoard fallback: \(err.message)" } ?? err.message
                    }
                }
                if let keyError {
                    lastError = keyError
                    attempts.append(["mode": "keys", "error": keyError])
                    if trimmedMode == "keys" { return .failure(SBUIFailure(message: keyError)) }
                } else if let keyProvider {
                    dispatched = true
                    usedMode = "keys"
                    provider = keyProvider
                    clipboardRestored = true
                    attempts.append(["mode": "keys", "provider": keyProvider, "ok": true])
                }
            }
        }

        guard dispatched else {
            return .failure(SBUIFailure(message: lastError ?? "typing dispatch failed"))
        }
        let finalVerified = verifyTyped()
        var result: [String: Any] = [
            "dispatched": true,
            "verified": finalVerified.verified,
            "verificationObservable": finalVerified.observable,
            "provider": provider,
            "mode": mode,
            "usedMode": usedMode,
            "clipboardRestored": clipboardRestored,
            "fieldChanged": finalVerified.changed,
            "attempts": attempts,
        ]
        if let fieldValue = finalVerified.fieldValue {
            result["fieldValue"] = fieldValue
        }
        if let identity = finalVerified.identity {
            result["fieldIdentity"] = identity
        }
        if let clipboardRestoreError {
            result["clipboardRestoreError"] = clipboardRestoreError
        }
        if usedMode == "keys" {
            result["keysSent"] = text.unicodeScalars.count
        }
        if submit {
            switch pressKeyProvider(page: 0x07, usage: 0x28, modifiers: [], holdSeconds: 0.05,
                                    status: status, gestureToken: token, sessionId: sessionId) {
            case .success(let keyProvider):
                result["submitDispatched"] = true
                result["submitProvider"] = keyProvider
            case .failure:
                result["submitDispatched"] = false
            }
        }
        if overlayAllowed {
            showAutomationOverlayAction(kind: "text", label: "TYPE TEXT \(text.count) chars",
                                        provider: provider, geometry: overlayGeo)
        }
        return .success(result)
    }

    private func clearFocusedTextCore(status: [String: Any], token: UInt64,
                                      sessionId: String,
                                      expectedTarget: TextFieldInfo? = nil)
        -> Result<[String: Any], SBUIFailure> {
        let beforeResult = textEntrySnapshot()
        let beforeFields: [TextFieldInfo]?
        switch beforeResult {
        case .success(let snap): beforeFields = snap.fields
        case .failure: beforeFields = nil
        }
        let beforeTarget: TextFieldInfo? = {
            if let expected = expectedTarget, let fields = beforeFields,
               let found = findTextField(fields, matching: expected) { return found }
            if let focused = beforeFields?.first(where: { $0.focused }) { return focused }
            if let fields = beforeFields, fields.count == 1 { return fields[0] }
            return nil
        }()
        var dispatchProvider = "springboard_rc"
        guard !uiGestureCancelled(token) else { return .failure(gestureCancelledFailure()) }
        switch pressKeyProvider(page: 0x07, usage: 0x04, modifiers: [0xE3],
                                holdSeconds: 0.05, status: status,
                                gestureToken: token, sessionId: sessionId) {
        case .success(let p): dispatchProvider = p
        case .failure(let err):
            return .failure(SBUIFailure(message: "Select-all key failed: \(err.message)"))
        }
        _ = interruptibleSleep(0.04, token: token)
        var deleteFailed = false
        var lastDeleteError: String? = nil
        switch pressKeyProvider(page: 0x07, usage: 0x2A, modifiers: [], holdSeconds: 0.05,
                                status: status, gestureToken: token, sessionId: sessionId) {
        case .success: break
        case .failure(let err):
            switch pressKeyProvider(page: 0x07, usage: 0x2A, modifiers: [], holdSeconds: 0.05,
                                    status: status, gestureToken: token, sessionId: sessionId) {
            case .success: break
            case .failure(let err2):
                deleteFailed = true
                lastDeleteError = "\(err.message); retry: \(err2.message)"
            }
        }
        if deleteFailed {
            return .failure(SBUIFailure(message: "Clear backspace failed: \(lastDeleteError ?? "unknown")"))
        }
        _ = interruptibleSleep(0.16, token: token)
        var afterResult = textEntrySnapshot()
        var observable = false
        var cleared = false
        var fieldValue = ""
        func evaluate(_ result: Result<(fields: [TextFieldInfo], signature: String), SBUIFailure>)
            -> (Bool, Bool, String) {
            guard case .success(let snap) = result else { return (false, false, "") }
            if let beforeTarget, let field = findTextField(snap.fields, matching: beforeTarget) {
                return (textFieldIsCleared(field), true, beforeTarget.secure ? "" : field.value)
            }
            if let fields = beforeFields, fields.count == 1 {
                if let field = findTextField(snap.fields, matching: fields[0]) {
                    return (textFieldIsCleared(field), true, fields[0].secure ? "" : field.value)
                }
            }
            if let fields = beforeFields {
                var changed: [(TextFieldInfo, TextFieldInfo)] = []
                for old in fields {
                    if let field = findTextField(snap.fields, matching: old), field.value != old.value {
                        changed.append((old, field))
                    }
                }
                if changed.count == 1 {
                    let (old, field) = changed[0]
                    return (textFieldIsCleared(field), true, old.secure ? "" : field.value)
                }
            }
            return (false, false, "")
        }
        (cleared, observable, fieldValue) = evaluate(afterResult)
        var usedFallbackDeletes = 0
        if observable && !cleared, let beforeTarget, !beforeTarget.value.isEmpty {
            let maxLen = min(256, beforeTarget.value.count)
            deleteLoop: for _ in 0..<(maxLen + 2) {
                if uiGestureCancelled(token) { return .failure(gestureCancelledFailure()) }
                switch pressKeyProvider(page: 0x07, usage: 0x2A, modifiers: [],
                                        holdSeconds: 0.02, status: status,
                                        gestureToken: token, sessionId: sessionId) {
                case .success:
                    usedFallbackDeletes += 1
                    _ = interruptibleSleep(0.008, token: token)
                case .failure:
                    break deleteLoop
                }
            }
            _ = interruptibleSleep(0.12, token: token)
            afterResult = textEntrySnapshot()
            (cleared, observable, fieldValue) = evaluate(afterResult)
        }
        return .success([
            "dispatched": true,
            "cleared": cleared,
            "verified": cleared,
            "verificationObservable": observable,
            "provider": dispatchProvider,
            "fallbackDeletes": usedFallbackDeletes,
            "fieldValue": fieldValue,
        ])
    }

    func pressNamedButtonProvider(name: String, holdSeconds: Double,
                                  status: [String: Any],
                                  gestureToken: UInt64? = nil,
                                  sessionId: String? = nil) -> Result<String, SBUIFailure> {
        let usage: UInt32
        switch name {
        case "home": usage = 0x40
        case "lock", "power": usage = 0x30
        case "volumeUp": usage = 0xE9
        case "volumeDown": usage = 0xEA
        case "mute": usage = 0xE2
        case "siri": usage = 0xCF
        default:
            return .failure(SBUIFailure(message: "unsupported button name"))
        }
        if let token = gestureToken, uiGestureCancelled(token) {
            return .failure(gestureCancelledFailure())
        }
        if (status["keyboardAvailable"] as? Bool) == true,
           name.withCString({ lara_automation_press_button($0, holdSeconds) }) {
            return .success("lara_hid")
        }
        if let token = gestureToken, uiGestureCancelled(token) {
            return .failure(gestureCancelledFailure())
        }
        if let sessionId, !UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) {
            return .failure(SBUIFailure(message: "UI session ended before SpringBoard fallback"))
        }
        switch springBoardPressConsumer(usage: usage, holdSeconds: holdSeconds, gestureToken: gestureToken) {
        case .success: return .success("springboard_rc")
        case .failure(let err): return .failure(err)
        }
    }

    func pressKeyProvider(page: UInt32, usage: UInt32, modifiers: [UInt32],
                          holdSeconds: Double, status: [String: Any],
                          gestureToken: UInt64? = nil,
                          sessionId: String? = nil) -> Result<String, SBUIFailure> {
        if let token = gestureToken, uiGestureCancelled(token) {
            return .failure(gestureCancelledFailure())
        }
        if (status["keyboardAvailable"] as? Bool) == true {
            let ok: Bool = modifiers.withUnsafeBufferPointer { buf in
                lara_automation_press_key(page, usage, buf.baseAddress, UInt32(buf.count), holdSeconds)
            }
            if ok { return .success("lara_hid") }
        }
        if let token = gestureToken, uiGestureCancelled(token) {
            return .failure(gestureCancelledFailure())
        }
        if let sessionId, !UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId) {
            return .failure(SBUIFailure(message: "UI session ended before SpringBoard fallback"))
        }
        switch springBoardPressKey(page: page, usage: usage, modifiers: modifiers,
                                   holdSeconds: holdSeconds, gestureToken: gestureToken) {
        case .success: return .success("springboard_rc")
        case .failure(let err): return .failure(err)
        }
    }

    func springBoardAppListResult(filter: String?, includeSystem: Bool,
                                  limit: Int) -> Result<[String: Any], SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_ui_app_list_json(filter, includeSystem, limit)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard app list returned invalid JSON"))
            }
            if let err = obj["error"] as? String {
                return .failure(SBUIFailure(message: err))
            }
            return .success(obj)
        }
    }

    func springBoardAppTerminateResult(bundleId: String) -> Result<[String: Any], SBUIFailure> {
        return withSpringBoardSupport {
            let raw = lara_ui_app_terminate_json(bundleId)
            guard let obj = sbJSONObject(raw) else {
                return .failure(SBUIFailure(message: "SpringBoard app terminate returned invalid JSON"))
            }
            if let err = obj["error"] as? String {
                return .failure(SBUIFailure(message: err))
            }
            return .success(obj)
        }
    }

    func safeURLOverlayLabel(_ url: String) -> String {
        guard let comps = URLComponents(string: url), let scheme = comps.scheme else {
            return "OPEN URL"
        }
        if let host = comps.host, !host.isEmpty {
            return "OPEN URL \(scheme)://\(host)"
        }
        return "OPEN URL \(scheme)"
    }

    func waitForUISessionLease(sessionId: String) -> Bool {
        // Deliberately does not take transitionLock: background teardown holds
        // transitionLock while waiting for in-flight operations to end.
        UIAutomationSessionManager.shared.isSessionValid(sessionId: sessionId)
    }

    func pollSleep(milliseconds: Int) {
        let us = useconds_t(max(1, min(milliseconds, 5000)) * 1000)
        usleep(us)
    }
}
