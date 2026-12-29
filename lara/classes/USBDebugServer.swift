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
    private let rcOpLock = NSLock()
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

    // SpringBoard RemoteCall UI-automation fallback resources. Protected by
    // rcOpLock (all access happens inside withRCOperationLock).
    private var sbUIPid: Int32 = 0
    private var sbUIStubPage: UInt64 = 0
    private var sbUIStubExec: UInt64 = 0
    private var sbUIStubIntBuf: UInt64 = 0
    private var sbUIStubDblBuf: UInt64 = 0
    private var sbUIHIDClient: UInt64 = 0
    private var sbUISymbolPid: Int32 = 0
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
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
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
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        guard let proc = rcLiveSessionLocked(procName) else {
            return .conflict("No live RemoteCall session for \(procName). Init SpringBoard first (POST /cmd rcinit_springboard), then \(procName == USBDebugTarget.daemon ? "POST /cmd rcinit_remotemanagementd" : "it is the SpringBoard session").")
        }
        switch rcReadFile(proc, target, maxBytes: maxBytes) {
        case .success(let data): return .bytes(data, headers: headers)
        case .failure(let err): return .from(err, headers: headers)
        }
    }

    private func handleRCWrite(_ procName: String, _ target: String, _ data: Data) -> Response {
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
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
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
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
                     params: ["text", "overlay", "sessionId"]),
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
    USBRPCMethodSpec("app.launch", mutating: true, ui: true, session: true,
                     params: ["bundleId", "overlay", "sessionId"]),
    USBRPCMethodSpec("app.openURL", mutating: true, ui: true, session: true,
                     params: ["url", "overlay", "sessionId"]),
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
                           "ui.typeText", "ui.pressHome", "ui.pressKey", "ui.pressButton",
                           "ui.setClipboard", "ui.getClipboard", "ui.screenshot", "app.launch",
                           "app.openURL", "app.list", "app.terminate"],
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
                let overlayAllowed = (overlayParam ?? true) && LaraDaemon.isUIAutomationOverlayEnabled
                let overlayStatus = LaraUIAutomationOverlay.shared.beginSession(
                    enabled: overlayAllowed,
                    geometry: currentAutomationOverlayGeometry(),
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
                if ended { LaraUIAutomationOverlay.shared.endSession() }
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
             "ui.typeText", "ui.pressHome", "ui.pressKey", "ui.pressButton",
             "ui.setClipboard", "ui.getClipboard", "ui.screenshot", "ui.waitFor",
             "app.launch", "app.openURL", "app.list", "app.terminate", "app.waitForForeground":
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
                    return self.springBoardUIStateResult()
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
                    ])
                }
                let status = self.automationStatusObject()
                let dispatchResult = self.pressNamedButtonProvider(name: "lock", holdSeconds: 0.05, status: status)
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
                    self.pollSleep(milliseconds: 150)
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
                if (status["available"] as? Bool) == true, lara_automation_tap(x, y) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "tap", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x, y1: y)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: 0.06, status: status) {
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
                if (status["available"] as? Bool) == true {
                    let first = lara_automation_tap(x, y)
                    if first {
                        self.pollSleep(milliseconds: intervalMs)
                        if lara_automation_tap(x, y) {
                            if overlayAllowed {
                                self.showAutomationOverlayAction(kind: "doubleTap", label: label, provider: "lara_hid",
                                                                 geometry: overlayGeo, x1: x, y1: y)
                            }
                            return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                        }
                        return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                              message: errorDetail(automationFailureMessage("Second tap failed"), "not attempted after direct dispatch"))
                    }
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: 0.05, status: status) {
                case .failure(let err):
                    let detail = (status["available"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI input provider unavailable"), err.message)
                        : "UI input provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
                case .success:
                    self.pollSleep(milliseconds: intervalMs)
                    switch self.springBoardTap(x: x, y: y, holdSeconds: 0.05, status: status) {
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
                if (status["available"] as? Bool) == true, lara_automation_long_press(x, y, duration) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "longPress", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x, y1: y, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                switch self.springBoardTap(x: x, y: y, holdSeconds: duration, status: status) {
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
                if (status["available"] as? Bool) == true, lara_automation_swipe(x1, y1, x2, y2, duration) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "swipe", label: label, provider: "lara_hid",
                                                         geometry: overlayGeo, x1: x1, y1: y1, x2: x2, y2: y2, duration: duration)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                switch self.springBoardSwipe(x1: x1, y1: y1, x2: x2, y2: y2, duration: duration, status: status) {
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let status = automationStatusObject()
            let overlayGeo = AutomationOverlayGeometry(status: status)
            return withUISessionOperation(sessionId: sessionId, id: id) {
                self.uiClipboardOpLock.lock()
                defer { self.uiClipboardOpLock.unlock() }
                let label = "TYPE TEXT \(text.count) chars"
                if (status["keyboardAvailable"] as? Bool) == true,
                   text.withCString({ lara_automation_type_text($0) }) {
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "text", label: label, provider: "lara_hid", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "lara_hid"])
                }
                switch self.springBoardTypeText(text) {
                case .success:
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "text", label: label, provider: "springboard_rc", geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": "springboard_rc"])
                case .failure(let err):
                    let detail = (status["keyboardAvailable"] as? Bool) == true
                        ? errorDetail(automationFailureMessage("UI keyboard provider unavailable or pasteboard/HID dispatch failed"), err.message)
                        : "UI keyboard provider unavailable: \(err.message)"
                    return rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable, message: detail)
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
                switch self.pressNamedButtonProvider(name: "home", holdSeconds: 0.05, status: status) {
                case .success(let provider):
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "button", label: "HOME", provider: provider, geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: ["dispatched": true, "verified": false, "provider": provider])
                case .failure(let err):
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
            if let keyRaw {
                let trimmed = keyRaw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "key must be non-empty")
                }
                let lower = trimmed.lowercased()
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
                switch self.pressKeyProvider(page: UInt32(page), usage: usage,
                                             modifiers: modifierUsages, holdSeconds: hold, status: status) {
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
                switch self.pressNamedButtonProvider(name: name, holdSeconds: duration, status: status) {
                case .success(let provider):
                    if overlayAllowed {
                        self.showAutomationOverlayAction(kind: "button", label: name.uppercased(),
                                                         provider: provider, geometry: overlayGeo)
                    }
                    return rpcSuccessObject(id: id, result: [
                        "dispatched": true, "verified": false, "provider": provider, "button": name,
                    ])
                case .failure(let err):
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
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo = currentAutomationOverlayGeometry()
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
            let overlayGeo = currentAutomationOverlayGeometry()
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
                let shouldTryFallback = readResult.rawValue == 0 ||
                    (isTextResult && (directText?.isEmpty ?? true) && appInBackground)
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
                                "warning": "SpringBoard clipboard fallback unavailable in background: \(reason)",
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
                    if shotFormat == "jpeg" {
                        guard value >= 0.0 && value <= 1.0 else {
                            return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "quality must be between 0 and 1")
                        }
                        shotQuality = value
                    } else {
                        shotQuality = 0.8
                    }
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
                    let shotStatus = self.screenshotStatusObject()
                    guard (shotStatus["available"] as? Bool) == true else {
                        finalError = rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                            message: "Screenshot capture unavailable: \(sbError.message)",
                            data: ["screenshot": shotStatus, "attempts": ["springboard_rc: \(sbError.message)"]])
                        break
                    }
                    var shotError: NSError?
                    guard let shot = lara_screenshot_capture(shotFormat, shotQuality, shotMaxWidth, &shotError) else {
                        let message = shotError?.localizedDescription ?? "Screenshot capture failed"
                        var attempts: [String] = ["springboard_rc: \(sbError.message)"]
                        if let raw = shotError?.userInfo["attempts"] as? [String] {
                            attempts.append(contentsOf: raw)
                        } else if let raw = shotError?.userInfo["attempts"] as? [Any] {
                            attempts.append(contentsOf: raw.map { String(describing: $0) })
                        }
                        let data: [String: Any] = [
                            "screenshot": self.screenshotStatusObject(),
                            "attempts": attempts,
                        ]
                        finalError = rpcErrorObject(id: id, code: RPCErrorCode.providerUnavailable,
                                                    message: message, data: data)
                        break
                    }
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
                if let finalResult { return rpcSuccessObject(id: id, result: finalResult) }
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
                case "screenOn":
                    guard let b = raw as? Bool else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "conditions.screenOn must be a boolean")
                    }
                    wantScreenOn = b
                case "locked":
                    guard let b = raw as? Bool else {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                              message: "conditions.locked must be a boolean")
                    }
                    wantLocked = b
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
                var matched = false
                var timedOut = false
                var lastState: [String: Any]?
                var lastError: String?
                while true {
                    if !self.waitForUISessionLease(sessionId: sessionId) {
                        return rpcErrorObject(id: id, code: RPCErrorCode.invalidSession,
                                              message: "UI session expired while waiting")
                    }
                    switch self.springBoardUIStateResult() {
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
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(timeoutMs) { timedOut = true; break }
                    self.pollSleep(milliseconds: pollMs)
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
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
            let overlayGeo = currentAutomationOverlayGeometry()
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
                guard !url.contains(where: { $0.isWhitespace || $0.isNewline }),
                      let comps = URLComponents(string: url),
                      let scheme = comps.scheme,
                      !scheme.isEmpty,
                      scheme.lowercased() != "file" else {
                    return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: "url must be a valid non-file URL with a scheme")
                }
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo = currentAutomationOverlayGeometry()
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
            let protected = Set([
                "com.apple.springboard", "com.apple.PineBoard", "com.apple.AccessibilityUIServer",
                "com.apple.InCallService", "com.apple.CarPlayTemplateUIHost",
                "com.apple.mobilesms.compose", "com.apple.Passcode",
                Bundle.main.bundleIdentifier ?? "",
            ].map { $0.lowercased() })
            if protected.contains(bundle.lowercased()) {
                return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams,
                                      message: "bundleId is protected from app.terminate")
            }
            let overlayAllowed: Bool
            switch overlayAllowedParam() {
            case .failure(let message): return rpcErrorObject(id: id, code: RPCErrorCode.invalidParams, message: message)
            case .success(let value): overlayAllowed = value
            }
            if let err = invalidSessionError(sessionId: sessionId, id: id) { return err }
            let overlayGeo = currentAutomationOverlayGeometry()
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
                    switch self.springBoardUIStateResult() {
                    case .failure(let err):
                        lastError = err.message
                    case .success(let state):
                        lastState = state
                        let fg = (state["foreground"] as? [String: Any])?["bundleId"] as? String
                        foregroundId = fg
                        if fg == bundle { matched = true; break }
                    }
                    let elapsed = Date().timeIntervalSince(start) * 1000.0
                    if elapsed >= Double(timeoutMs) { timedOut = true; break }
                    self.pollSleep(milliseconds: pollMs)
                }
                let elapsedMs = Int((Date().timeIntervalSince(start) * 1000.0).rounded())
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
        rcOpLock.lock()
        defer { rcOpLock.unlock() }
        guard let proc = rcLiveSessionLocked(process) else {
            return scriptError("no live RemoteCall session for \(process); init it first")
        }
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

    // void *call_double_stub(void *fn, uint64_t *ints, double *doubles)
    // Loads x0-x7 from the 10-entry int array (ints[8..9] become stack args),
    // d0-d4 from the 5-entry double array, calls fn, and returns x0.
    private static let springBoardStubBytes: [UInt8] = [
        0xe9, 0x03, 0x00, 0xaa, 0xea, 0x03, 0x01, 0xaa,
        0xeb, 0x03, 0x02, 0xaa, 0xff, 0x83, 0x00, 0xd1,
        0x4c, 0x21, 0x40, 0xf9, 0x4d, 0x25, 0x40, 0xf9,
        0xec, 0x03, 0x00, 0xf9, 0xed, 0x07, 0x00, 0xf9,
        0xfe, 0x0b, 0x00, 0xf9, 0x40, 0x05, 0x40, 0xa9,
        0x42, 0x0d, 0x41, 0xa9, 0x44, 0x15, 0x42, 0xa9,
        0x46, 0x1d, 0x43, 0xa9, 0x60, 0x05, 0x40, 0x6d,
        0x62, 0x0d, 0x41, 0x6d, 0x64, 0x11, 0x40, 0xfd,
        0x20, 0x01, 0x3f, 0xd6, 0xfe, 0x0b, 0x40, 0xf9,
        0xff, 0x83, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6,
    ]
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
                return body(live)
            }
        }
    }

    // MARK: Target symbol / message helpers

    private func sbSymbolCachePrepare(_ proc: RemoteCall) {
        let pid = proc.pid
        if sbUISymbolPid != pid {
            sbUISymbolPid = pid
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

    private func sbShadowPid(_ proc: RemoteCall) {
        let pid = proc.pid
        if sbUIPid == pid { return }
        // A different SpringBoard pid means the old process (and any synthetic
        // resources in it) is gone; do not touch stale pointers.
        sbUIPid = pid
        sbUIStubPage = 0
        sbUIStubExec = 0
        sbUIStubIntBuf = 0
        sbUIStubDblBuf = 0
        sbUIHIDClient = 0
    }

    private func sbReleaseStubLocked(_ proc: RemoteCall) {
        if sbUIStubPage != 0 { _ = rcCallRaw(proc, "munmap", [sbUIStubPage, 4096]) }
        if sbUIStubIntBuf != 0 { _ = rcCallRaw(proc, "free", [sbUIStubIntBuf]) }
        if sbUIStubDblBuf != 0 { _ = rcCallRaw(proc, "free", [sbUIStubDblBuf]) }
        sbUIStubPage = 0
        sbUIStubExec = 0
        sbUIStubIntBuf = 0
        sbUIStubDblBuf = 0
    }

    private func sbReleaseUIDeviceResourcesLocked(_ proc: RemoteCall) {
        sbReleaseStubLocked(proc)
        if sbUIHIDClient != 0 {
            _ = rcCallRaw(proc, "CFRelease", [sbUIHIDClient])
            sbUIHIDClient = 0
        }
    }

    private func sbEnsureHIDClientLocked(_ proc: RemoteCall) -> Result<Void, SBUIFailure> {
        sbShadowPid(proc)
        if sbUIHIDClient != 0 { return .success(()) }
        let createSimple = sbSymbol(proc, "IOHIDEventSystemClientCreateSimpleClient")
        var client: UInt64 = createSimple != 0 ? rcCallPointer(proc, createSimple, [0]) : 0
        if client == 0 {
            let create = sbSymbol(proc, "IOHIDEventSystemClientCreate")
            if create != 0 { client = rcCallPointer(proc, create, [0]) }
        }
        guard client != 0 else {
            return .failure(SBUIFailure(message: "SpringBoard could not create an IOHID event system client"))
        }
        sbUIHIDClient = client
        return .success(())
    }

    private func sbEnsureCallStubLocked(_ proc: RemoteCall) -> Result<Void, SBUIFailure> {
        sbShadowPid(proc)
        if sbUIStubExec != 0 && sbUIStubIntBuf != 0 && sbUIStubDblBuf != 0 {
            return .success(())
        }
        // Partial/failed previous setup (same live pid): release before retry.
        sbReleaseStubLocked(proc)

        let page = rcCallRaw(proc, "mmap", [0, 4096, 7, 0x1002, UInt64.max, 0])
        guard page != 0, page != UInt64.max else {
            return .failure(SBUIFailure(message: "SpringBoard fallback mmap failed"))
        }
        var keepPage = false
        var intBuf: UInt64 = 0
        var dblBuf: UInt64 = 0
        defer {
            if !keepPage {
                _ = rcCallRaw(proc, "munmap", [page, 4096])
                if intBuf != 0 { _ = rcCallRaw(proc, "free", [intBuf]) }
                if dblBuf != 0 { _ = rcCallRaw(proc, "free", [dblBuf]) }
            }
        }
        _ = rcCallRaw(proc, "memset", [page, 0, 4096])
        let stub = Data(Self.springBoardStubBytes)
        let wrote = stub.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(page, from: base, size: UInt64(stub.count))
        }
        guard wrote else {
            return .failure(SBUIFailure(message: "SpringBoard fallback stub write failed"))
        }
        let flush = sbSymbol(proc, "sys_icache_invalidate")
        if flush != 0 { _ = rcCallPointer(proc, flush, [page, 4096]) }

        intBuf = rcCallRaw(proc, "malloc", [80])
        dblBuf = rcCallRaw(proc, "malloc", [48])
        guard intBuf != 0, dblBuf != 0 else {
            return .failure(SBUIFailure(message: "SpringBoard fallback buffer allocation failed"))
        }
        _ = rcCallRaw(proc, "memset", [intBuf, 0, 80])
        _ = rcCallRaw(proc, "memset", [dblBuf, 0, 48])
        sbUIStubPage = page
        sbUIStubExec = page
        sbUIStubIntBuf = intBuf
        sbUIStubDblBuf = dblBuf
        keepPage = true
        return .success(())
    }

    private func sbCallDouble(_ proc: RemoteCall, _ fn: UInt64,
                              ints: [UInt64], doubles: [Double]) -> UInt64 {
        guard fn != 0, sbUIStubExec != 0, sbUIStubIntBuf != 0, sbUIStubDblBuf != 0 else { return 0 }
        var intData = Data()
        for i in 0..<10 {
            var v: UInt64 = i < ints.count ? ints[i] : 0
            intData.append(contentsOf: withUnsafeBytes(of: &v) { Array($0) })
        }
        var dblData = Data()
        for i in 0..<5 {
            var bits: UInt64 = (i < doubles.count ? doubles[i] : 0.0).bitPattern
            dblData.append(contentsOf: withUnsafeBytes(of: &bits) { Array($0) })
        }
        let wroteInts = intData.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(sbUIStubIntBuf, from: base, size: UInt64(intData.count))
        }
        let wroteDoubles = dblData.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return proc.remote_write(sbUIStubDblBuf, from: base, size: UInt64(dblData.count))
        }
        guard wroteInts && wroteDoubles else { return 0 }
        return rcCallPointer(proc, sbUIStubExec, [fn, sbUIStubIntBuf, sbUIStubDblBuf])
    }

    // MARK: Touch / keyboard / button events

    private func sbTouchPhase(_ proc: RemoteCall, phase: String, nx: Double, ny: Double) -> SBUIFailure? {
        if case .failure(let err) = sbEnsureHIDClientLocked(proc) { return err }
        if case .failure(let err) = sbEnsureCallStubLocked(proc) { return err }
        let digitizer = sbSymbol(proc, "IOHIDEventCreateDigitizerEvent")
        let finger = sbSymbol(proc, "IOHIDEventCreateDigitizerFingerEvent")
        let setInt = sbSymbol(proc, "IOHIDEventSetIntegerValue")
        let append = sbSymbol(proc, "IOHIDEventAppendEvent")
        let setSender = sbSymbol(proc, "IOHIDEventSetSenderID")
        let dispatch = sbSymbol(proc, "IOHIDEventSystemClientDispatchEvent")
        let release = sbSymbol(proc, "CFRelease")
        guard digitizer != 0, finger != 0, setInt != 0, append != 0,
              setSender != 0, dispatch != 0 else {
            return SBUIFailure(message: "SpringBoard IOHID symbols unavailable")
        }
        let ts = rcCallRaw(proc, "mach_absolute_time", [])
        let isUp = phase == "up"
        let isMove = phase == "move"
        let range: UInt64 = isUp ? 0 : 1
        let touch: UInt64 = isUp ? 0 : 1
        let childMask: UInt64 = isMove ? 0x4 : 0x3
        let parentMask: UInt64 = isMove ? 0x4 : 0x23
        let parent = sbCallDouble(proc, digitizer,
                                  ints: [0, ts, 3, 0, 0, childMask, 0, range, touch, 0],
                                  doubles: [0, 0, 0, 0, 0])
        guard parent != 0 else {
            return SBUIFailure(message: "SpringBoard parent HID event creation failed")
        }
        _ = rcCallPointer(proc, setInt, [parent, 0x000b0019, 1])
        let child = sbCallDouble(proc, finger,
                                 ints: [0, ts, 0, 1, childMask, range, touch, 0],
                                 doubles: [nx, ny, 0, touch != 0 ? 1.0 : 0.0, 0])
        guard child != 0 else {
            if release != 0 { _ = rcCallPointer(proc, release, [parent]) }
            return SBUIFailure(message: "SpringBoard finger HID event creation failed")
        }
        let setFloat = sbSymbol(proc, "IOHIDEventSetFloatValue")
        if setFloat != 0 {
            _ = sbCallDouble(proc, setFloat, ints: [child, 0x000b0014, 0], doubles: [0.04])
            _ = sbCallDouble(proc, setFloat, ints: [child, 0x000b0015, 0], doubles: [0.04])
        }
        _ = rcCallPointer(proc, append, [parent, child])
        _ = rcCallPointer(proc, setInt, [parent, 0x000b0007, parentMask])
        _ = rcCallPointer(proc, setInt, [parent, 0x000b0008, range])
        _ = rcCallPointer(proc, setInt, [parent, 0x000b0009, touch])
        _ = rcCallPointer(proc, setSender, [parent, Self.sbDigitizerSenderID])
        _ = rcCallPointer(proc, dispatch, [sbUIHIDClient, parent])
        if release != 0 {
            _ = rcCallPointer(proc, release, [child])
            _ = rcCallPointer(proc, release, [parent])
        }
        return nil
    }

    private func sbSendKeyEvent(_ proc: RemoteCall, createKey: UInt64, dispatch: UInt64,
                                release: UInt64, page: UInt64, usage: UInt64,
                                down: Bool) -> Bool {
        let ts = rcCallRaw(proc, "mach_absolute_time", [])
        let ev = rcCallPointer(proc, createKey,
                               [0, ts, page, usage, down ? 1 : 0, 0])
        guard ev != 0 else { return false }
        _ = rcCallPointer(proc, dispatch, [sbUIHIDClient, ev])
        if release != 0 { _ = rcCallPointer(proc, release, [ev]) }
        return true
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
                                status: [String: Any]) -> Result<Void, SBUIFailure> {
        guard let (nx, ny) = normalizedUIPoint(x: x, y: y, status: status) else {
            return .failure(SBUIFailure(message: "Screen geometry unavailable or coordinates out of bounds"))
        }
        let token = uiGestureToken()
        return sbWithUIProc { proc in
            if let err = sbTouchPhase(proc, phase: "down", nx: nx, ny: ny) {
                return .failure(err)
            }
            var upSent = false
            defer {
                if !upSent {
                    if sbTouchPhase(proc, phase: "up", nx: nx, ny: ny) != nil {
                        _ = sbTouchPhase(proc, phase: "up", nx: nx, ny: ny)
                    }
                }
            }
            let hold = max(0.0, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                _ = sbTouchPhase(proc, phase: "up", nx: nx, ny: ny)
                upSent = true
                return .failure(SBUIFailure(message: "gesture cancelled for lifecycle teardown"))
            }
            var upErr = sbTouchPhase(proc, phase: "up", nx: nx, ny: ny)
            if upErr != nil { upErr = sbTouchPhase(proc, phase: "up", nx: nx, ny: ny) }
            upSent = true
            if let err = upErr { return .failure(err) }
            return .success(())
        }
    }

    private func springBoardSwipe(x1: Double, y1: Double, x2: Double, y2: Double,
                                  duration: Double, status: [String: Any]) -> Result<Void, SBUIFailure> {
        guard let (nx1, ny1) = normalizedUIPoint(x: x1, y: y1, status: status),
              let (nx2, ny2) = normalizedUIPoint(x: x2, y: y2, status: status) else {
            return .failure(SBUIFailure(message: "Screen geometry unavailable or coordinates out of bounds"))
        }
        let steps = 12
        let stepPause = max(0.0, min(duration, 10.0)) / Double(steps)
        let token = uiGestureToken()
        return sbWithUIProc { proc in
            if let err = sbTouchPhase(proc, phase: "down", nx: nx1, ny: ny1) {
                return .failure(err)
            }
            var lastNx = nx1, lastNy = ny1
            var upSent = false
            func sendUp() {
                if upSent { return }
                upSent = true
                if sbTouchPhase(proc, phase: "up", nx: lastNx, ny: lastNy) != nil {
                    _ = sbTouchPhase(proc, phase: "up", nx: lastNx, ny: lastNy)
                }
            }
            defer { sendUp() }
            for i in 1...steps {
                let t = Double(i) / Double(steps)
                let nx = nx1 + (nx2 - nx1) * t
                let ny = ny1 + (ny2 - ny1) * t
                if let err = sbTouchPhase(proc, phase: "move", nx: nx, ny: ny) {
                    lastNx = nx; lastNy = ny
                    sendUp()
                    return .failure(err)
                }
                lastNx = nx; lastNy = ny
                if !interruptibleSleep(max(0.001, stepPause), token: token) {
                    sendUp()
                    return .failure(SBUIFailure(message: "gesture cancelled for lifecycle teardown"))
                }
            }
            if let err = sbTouchPhase(proc, phase: "up", nx: nx2, ny: ny2) {
                if sbTouchPhase(proc, phase: "up", nx: nx2, ny: ny2) != nil {
                    return .failure(err)
                }
            }
            upSent = true
            return .success(())
        }
    }

    private func springBoardPressConsumer(usage: UInt32, holdSeconds: Double) -> Result<Void, SBUIFailure> {
        let token = uiGestureToken()
        return sbWithUIProc { proc in
            if case .failure(let err) = sbEnsureHIDClientLocked(proc) { return .failure(err) }
            let createKey = sbSymbol(proc, "IOHIDEventCreateKeyboardEvent")
            let dispatch = sbSymbol(proc, "IOHIDEventSystemClientDispatchEvent")
            let release = sbSymbol(proc, "CFRelease")
            guard createKey != 0, dispatch != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard keyboard HID symbols unavailable"))
            }
            var downSent = false
            var upSent = false
            func send(_ down: Bool) -> Bool {
                sbSendKeyEvent(proc, createKey: createKey, dispatch: dispatch, release: release,
                               page: 0x0C, usage: UInt64(usage), down: down)
            }
            func sendUp() {
                if !downSent || upSent { return }
                if send(false) { upSent = true; return }
                upSent = send(false)
            }
            defer { sendUp() }
            guard send(true) else {
                return .failure(SBUIFailure(message: "SpringBoard button down event failed"))
            }
            downSent = true
            let hold = max(0.01, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                sendUp()
                return .failure(SBUIFailure(message: "button press cancelled for lifecycle teardown"))
            }
            if !send(false) { _ = send(false) }
            upSent = true
            return .success(())
        }
    }

    private func springBoardPressKey(page: UInt32, usage: UInt32, modifiers: [UInt32],
                                     holdSeconds: Double) -> Result<Void, SBUIFailure> {
        let token = uiGestureToken()
        return sbWithUIProc { proc in
            if case .failure(let err) = sbEnsureHIDClientLocked(proc) { return .failure(err) }
            let createKey = sbSymbol(proc, "IOHIDEventCreateKeyboardEvent")
            let dispatch = sbSymbol(proc, "IOHIDEventSystemClientDispatchEvent")
            let release = sbSymbol(proc, "CFRelease")
            guard createKey != 0, dispatch != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard keyboard HID symbols unavailable"))
            }
            func send(_ page: UInt64, _ usage: UInt64, _ down: Bool) -> Bool {
                sbSendKeyEvent(proc, createKey: createKey, dispatch: dispatch, release: release,
                               page: page, usage: usage, down: down)
            }
            var downMods: [UInt32] = []
            var keyDown = false
            var keyUpDone = false
            defer {
                if keyDown && !keyUpDone {
                    if !send(UInt64(page), UInt64(usage), false) {
                        _ = send(UInt64(page), UInt64(usage), false)
                    }
                }
                for mod in downMods.reversed() {
                    if !send(0x07, UInt64(mod), false) { _ = send(0x07, UInt64(mod), false) }
                }
            }
            for mod in modifiers {
                guard send(0x07, UInt64(mod), true) else {
                    return .failure(SBUIFailure(message: "SpringBoard modifier key down failed"))
                }
                downMods.append(mod)
            }
            guard send(UInt64(page), UInt64(usage), true) else {
                return .failure(SBUIFailure(message: "SpringBoard key down event failed"))
            }
            keyDown = true
            let hold = max(0.01, min(holdSeconds, 5.0))
            if !interruptibleSleep(hold, token: token) {
                return .failure(SBUIFailure(message: "key press cancelled for lifecycle teardown"))
            }
            var upOK = send(UInt64(page), UInt64(usage), false)
            if !upOK { upOK = send(UInt64(page), UInt64(usage), false) }
            keyUpDone = true
            for mod in downMods.reversed() {
                if !send(0x07, UInt64(mod), false) { _ = send(0x07, UInt64(mod), false) }
            }
            downMods.removeAll()
            return upOK ? .success(()) : .failure(SBUIFailure(message: "SpringBoard key up event failed"))
        }
    }

    // MARK: Clipboard / typeText helpers (main-thread via CHRemote)

    private enum SBClipboardRead {
        case text(String)
        case nonText
        case tooLarge
        case unavailable(String)
    }

    private func springBoardSetClipboard(_ text: String) -> Result<Void, SBUIFailure> {
        let raw = lara_sb_clipboard_set_json(text)
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard clipboard fallback returned invalid response"))
        }
        if (obj["ok"] as? Bool) == true { return .success(()) }
        return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard pasteboard write failed"))
    }

    private func springBoardGetClipboard(maxBytes: Int) -> Result<SBClipboardRead, SBUIFailure> {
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

    private func springBoardTypeText(_ text: String) -> Result<Void, SBUIFailure> {
        let beginRaw = lara_sb_clipboard_replace_begin_json(text)
        guard let begin = sbJSONObject(beginRaw), (begin["ok"] as? Bool) == true else {
            let err = (sbJSONObject(beginRaw)?["error"] as? String) ?? "SpringBoard clipboard replace begin failed"
            return .failure(SBUIFailure(message: err))
        }
        let prevHex = (begin["previousItems"] as? String) ?? ""
        let previousItems = UInt64(prevHex.hasPrefix("0x") ? String(prevHex.dropFirst(2)) : prevHex, radix: 16) ?? 0
        let expectedChange = (begin["expectedChangeCount"] as? NSNumber)?.int64Value ?? 0
        let keyResult: Result<Void, SBUIFailure> = sbWithUIProc { proc in
            if case .failure(let err) = sbEnsureHIDClientLocked(proc) { return .failure(err) }
            let createKey = sbSymbol(proc, "IOHIDEventCreateKeyboardEvent")
            let dispatch = sbSymbol(proc, "IOHIDEventSystemClientDispatchEvent")
            let release = sbSymbol(proc, "CFRelease")
            guard createKey != 0, dispatch != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard keyboard HID symbols unavailable"))
            }
            func send(_ usage: UInt64, _ down: Bool) -> Bool {
                sbSendKeyEvent(proc, createKey: createKey, dispatch: dispatch, release: release,
                               page: 0x07, usage: usage, down: down)
            }
            var cmdDown = false, vDown = false
            defer {
                if vDown { if !send(0x1A, false) { _ = send(0x1A, false) } }
                if cmdDown { if !send(0xE3, false) { _ = send(0xE3, false) } }
            }
            _ = interruptibleSleep(0.04, token: nil)
            guard send(0xE3, true) else {
                return .failure(SBUIFailure(message: "SpringBoard Cmd down failed"))
            }
            cmdDown = true
            _ = interruptibleSleep(0.02, token: nil)
            guard send(0x1A, true) else {
                return .failure(SBUIFailure(message: "SpringBoard V down failed"))
            }
            vDown = true
            _ = interruptibleSleep(0.02, token: nil)
            var vUpOK = send(0x1A, false)
            if !vUpOK { vUpOK = send(0x1A, false) }
            vDown = false
            var cmdUpOK = send(0xE3, false)
            if !cmdUpOK { cmdUpOK = send(0xE3, false) }
            cmdDown = false
            guard vUpOK && cmdUpOK else {
                return .failure(SBUIFailure(message: "SpringBoard typeText key-up failed"))
            }
            return .success(())
        }
        if case .success = keyResult {
            _ = interruptibleSleep(0.15, token: nil)
        }
        let restoreRaw = lara_sb_clipboard_replace_restore_json(previousItems, expectedChange)
        let restoreOK = (sbJSONObject(restoreRaw)?["ok"] as? Bool) == true
        switch keyResult {
        case .failure(let err):
            return .failure(err)
        case .success:
            if !restoreOK {
                print("[ui-fallback] typeText dispatched but clipboard restore failed: \(restoreRaw)")
            }
            return .success(())
        }
    }

    // MARK: App launch / open URL / screenshot

    private func springBoardOpenApp(_ bundle: String) -> Result<Void, SBUIFailure> {
        let raw = lara_sb_open_app_json(bundle)
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard app launch returned invalid response"))
        }
        if (obj["ok"] as? Bool) == true { return .success(()) }
        return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard openApplicationWithBundleID failed"))
    }

    private func springBoardOpenURL(_ url: String) -> Result<Void, SBUIFailure> {
        let raw = lara_sb_open_url_json(url)
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard openURL returned invalid response"))
        }
        if (obj["ok"] as? Bool) == true { return .success(()) }
        return .failure(SBUIFailure(message: (obj["error"] as? String) ?? "SpringBoard openURL failed"))
    }

    private func springBoardScreenshot(format: String, quality: Double, maxWidth: Double,
                                       orientation: String) -> Result<[String: Any], SBUIFailure> {
        let capture: Result<Data, SBUIFailure> = sbWithUIProc { proc in
            let createSym = sbSymbol(proc, "_UICreateScreenUIImage")
            let pngSym = sbSymbol(proc, "UIImagePNGRepresentation")
            guard createSym != 0, pngSym != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard screen capture symbols unavailable"))
            }
            let img = rcCallPointer(proc, createSym, [])
            guard img != 0 else {
                return .failure(SBUIFailure(message: "SpringBoard _UICreateScreenUIImage returned nil"))
            }
            defer { sbRelease(proc, img) }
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

    private func springBoardSetIdleTimerLocked(_ proc: RemoteCall, _ disabled: Bool) -> Bool {
        let cls = sbClass(proc, "UIApplication")
        guard cls != 0 else { return false }
        let app = sbMsgSend(proc, cls, "sharedApplication")
        guard app != 0, sbResponds(proc, app, "setIdleTimerDisabled:"),
              sbResponds(proc, app, "isIdleTimerDisabled") else { return false }
        _ = sbMsgSend(proc, app, "setIdleTimerDisabled:", [disabled ? 1 : 0])
        let readBack = sbMsgSend(proc, app, "isIdleTimerDisabled") != 0
        guard readBack == disabled else { return false }
        sbUIIdleTimerOwned = disabled
        return true
    }

    func springBoardSetIdleTimerDisabled(_ disabled: Bool) -> Bool {
        withRCOperationLock {
            guard let proc = rcSession(process: USBDebugTarget.springBoard),
                  proc.isTargetAlive, !proc.isBroken else { return false }
            return springBoardSetIdleTimerLocked(proc, disabled)
        }
    }

    func springBoardSetIdleTimerDisabled(on proc: RemoteCall, _ disabled: Bool) -> Bool {
        withRCOperationLock {
            guard proc.isTargetAlive, !proc.isBroken else { return false }
            return springBoardSetIdleTimerLocked(proc, disabled)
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
        // Never auto-initialize RemoteCall from the restore path: restore runs
        // during session invalidation/teardown while holding transitionLock,
        // and a main-thread init wait there could deadlock. If no session is
        // live, the persisted fallback marker stays for a later release.
        guard rcSession(process: USBDebugTarget.springBoard) != nil else {
            return (false, false, "no live SpringBoard RemoteCall session")
        }
        return withRCOperationLock { springBoardReleaseIdleTimerLocked(expectedPid: expectedPid) }
    }

    // MARK: Overlay target-file helper

    func ensureOverlaySpringBoardSession() -> Bool {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure:
            return false
        case .success(let proc):
            ch_remote_set_session(proc)
            return true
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

    func springBoardUIStateResult() -> Result<[String: Any], SBUIFailure> {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure(let err):
            return .failure(err)
        case .success(let proc):
            ch_remote_set_session(proc)
        }
        let raw = lara_ui_state_json()
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard state returned invalid JSON"))
        }
        if let err = obj["error"] as? String, obj["screen"] == nil {
            return .failure(SBUIFailure(message: err))
        }
        var out = obj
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
        return .success(out)
    }

    func pressNamedButtonProvider(name: String, holdSeconds: Double,
                                  status: [String: Any]) -> Result<String, SBUIFailure> {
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
        if (status["keyboardAvailable"] as? Bool) == true,
           name.withCString({ lara_automation_press_button($0, holdSeconds) }) {
            return .success("lara_hid")
        }
        switch springBoardPressConsumer(usage: usage, holdSeconds: holdSeconds) {
        case .success: return .success("springboard_rc")
        case .failure(let err): return .failure(err)
        }
    }

    func pressKeyProvider(page: UInt32, usage: UInt32, modifiers: [UInt32],
                          holdSeconds: Double, status: [String: Any]) -> Result<String, SBUIFailure> {
        if (status["keyboardAvailable"] as? Bool) == true {
            let ok: Bool = modifiers.withUnsafeBufferPointer { buf in
                lara_automation_press_key(page, usage, buf.baseAddress, UInt32(buf.count), holdSeconds)
            }
            if ok { return .success("lara_hid") }
        }
        switch springBoardPressKey(page: page, usage: usage, modifiers: modifiers, holdSeconds: holdSeconds) {
        case .success: return .success("springboard_rc")
        case .failure(let err): return .failure(err)
        }
    }

    func springBoardAppListResult(filter: String?, includeSystem: Bool,
                                  limit: Int) -> Result<[String: Any], SBUIFailure> {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure(let err):
            return .failure(err)
        case .success(let proc):
            ch_remote_set_session(proc)
        }
        let raw = lara_ui_app_list_json(filter, includeSystem, limit)
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard app list returned invalid JSON"))
        }
        if let err = obj["error"] as? String {
            return .failure(SBUIFailure(message: err))
        }
        return .success(obj)
    }

    func springBoardAppTerminateResult(bundleId: String) -> Result<[String: Any], SBUIFailure> {
        switch ensureSpringBoardAutomationSession(allowAutoInit: true, allowBackground: true) {
        case .failure(let err):
            return .failure(err)
        case .success(let proc):
            ch_remote_set_session(proc)
        }
        let raw = lara_ui_app_terminate_json(bundleId)
        guard let obj = sbJSONObject(raw) else {
            return .failure(SBUIFailure(message: "SpringBoard app terminate returned invalid JSON"))
        }
        if let err = obj["error"] as? String {
            return .failure(SBUIFailure(message: err))
        }
        return .success(obj)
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
