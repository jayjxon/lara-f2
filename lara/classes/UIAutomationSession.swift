//
//  UIAutomationSession.swift
//  lara-f2
//
//  Lease-based UI automation sessions. A session is an explicit, expiring
//  window during which UI/app RPC methods are accepted. While a session is
//  active, SpringBoard's screen lock/idle sleep and auto-dim preferences are
//  enabled and restored when the session ends, expires, automation is
//  disabled, the daemon stops, or leftover state is found on next launch.
//

import Foundation
import Combine
import Security
import UIKit
import CoreFoundation
import Darwin

final class UIAutomationSessionManager: ObservableObject {
    static let shared = UIAutomationSessionManager()

    static let defaultTTL: TimeInterval = 60
    static let minTTL: TimeInterval = 10
    static let maxTTL: TimeInterval = 300
    static let idleSleepKey = "SBDisableIdleSleep"
    static let autoDimKey = "SBDisableAutoDim"
    static let screenAwakeKeys = [UIAutomationSessionManager.idleSleepKey,
                                  UIAutomationSessionManager.autoDimKey]

    private static let markerKey = "lara.daemon.uiSession.active"
    private static let savedKey = "lara.daemon.screenPower.saved"
    private static let hadIdleKey = "lara.daemon.screenPower.hadIdleSleep"
    private static let originalIdleKey = "lara.daemon.screenPower.originalIdleSleep"
    private static let hadAutoDimKey = "lara.daemon.screenPower.hadAutoDim"
    private static let originalAutoDimKey = "lara.daemon.screenPower.originalAutoDim"
    private static let hadPaddingKey = "lara.daemon.screenPower.hadPadding"
    private static let fallbackKey = "lara.daemon.screenPower.idleTimerFallback"
    private static let fallbackPidKey = "lara.daemon.screenPower.idleTimerFallbackPid"
    private static let paddingPlistKey = "laraPrefsPadding"

    private struct Session {
        let id: String
        let ttlSeconds: TimeInterval
        let createdAt: Date
        var lastActivityAt: Date
        var expiresAt: Date
    }

    private struct SavedScreenPower {
        let hadIdle: Bool
        let originalIdle: Any?
        let hadAutoDim: Bool
        let originalAutoDim: Any?
        let hadPadding: Bool
        let idleTimerFallback: Bool
        let springBoardPid: Int32
    }

    struct BeginResult {
        let sessionId: String
        let expiresAt: Date
        let lastActivityAt: Date
        let ttlSeconds: TimeInterval
        let screenPowerApplied: Bool
        let screenPowerError: String?
        let screenPowerFallback: Bool
        let screenPowerFallbackPending: Bool
    }

    enum SessionError: Error {
        case randomFailure
        case invalidSession
        case invalidTTL
        case permissionDenied
    }

    @Published private(set) var hasActiveSession = false
    @Published private(set) var activeSessionId: String?
    @Published private(set) var sessionExpiresAt: Date?
    @Published private(set) var sessionLastActivityAt: Date?
    @Published private(set) var sessionTTLSeconds: TimeInterval = UIAutomationSessionManager.defaultTTL
    @Published private(set) var screenPowerApplied = false
    @Published private(set) var screenPowerError: String?
    @Published private(set) var screenPowerRestorePending = false

    private let stateQueue = DispatchQueue(label: "com.roooot.lara.uiautomation.session")
    private let prefsQueue = DispatchQueue(label: "com.roooot.lara.uiautomation.screenpower")
    private let timerQueue = DispatchQueue(label: "com.roooot.lara.uiautomation.timer")
    // Serializes session transitions (begin/end/disable/expire) and in-flight
    // action barriers without ever holding stateQueue while waiting.
    private let transitionLock = NSRecursiveLock()
    private let opCondition = NSCondition()
    private var inFlightOperations = 0
    private let idleTimerLock = NSLock()
    private var idleTimerGeneration: UInt64 = 0
    private var idleTimerDesired = false
    private var activeSession: Session?
    private var operationEpoch: UInt64 = 0
    private var timer: DispatchSourceTimer?
    private var prefsApplied = false
    private var prefsError: String?
    private var idleTimerFallback = false
    private var fallbackPending = false
    private var fallbackPid: Int32 = 0
    private var fallbackError: String?
    private var overlaySessionActive = false
    private var cancellables = Set<AnyCancellable>()

    private init() {
        Publishers.CombineLatest(laramgr.shared.$vfsready, laramgr.shared.$sbxready)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.retryPendingIfNeeded()
            }
            .store(in: &cancellables)

        NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.retryPendingIfNeeded()
        }
        NotificationCenter.default.addObserver(
            forName: UIApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleWillTerminate()
        }
        // Do not decide here whether to end the UI session on background:
        // LaraDaemon owns the one-shot keepalive re-arm decision so a
        // background observer cannot tear the lease down before handlebg
        // re-arms keepalive.
        NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { _ in
            LaraDaemon.shared.handleBackgroundNotification()
        }
    }

    private var journalURL: URL {
        USBDebugPaths.documentsDirectory.appendingPathComponent("lara_ui_screenpower_journal.plist")
    }

    // MARK: - Public API

    func begin(ttlSeconds: TimeInterval = UIAutomationSessionManager.defaultTTL) -> Result<BeginResult, SessionError> {
        guard ttlSeconds.isFinite,
              ttlSeconds >= Self.minTTL,
              ttlSeconds <= Self.maxTTL else {
            return .failure(.invalidTTL)
        }
        guard let sessionId = Self.randomHex(16) else {
            print("[ui-session] SecRandomCopyBytes failed; refusing to create session")
            return .failure(.randomFailure)
        }
        transitionLock.lock()
        defer { transitionLock.unlock() }
        let now = Date()
        return stateQueue.sync {
            guard LaraDaemon.isUIAutomationEnabled else {
                return .failure(.permissionDenied)
            }
            let session = Session(
                id: sessionId,
                ttlSeconds: ttlSeconds,
                createdAt: now,
                lastActivityAt: now,
                expiresAt: now.addingTimeInterval(ttlSeconds)
            )
            operationEpoch &+= 1
            activeSession = session
            UserDefaults.standard.set(true, forKey: Self.markerKey)
            scheduleTimerLocked(for: session.expiresAt)
            applyScreenPowerLocked()
            publishLocked()
            print("[ui-session] began id=\(sessionId) ttl=\(Int(ttlSeconds))s screenPowerApplied=\(prefsApplied || idleTimerFallback) fallbackPending=\(fallbackPending)")
            fflush(stdout)
            return .success(BeginResult(
                sessionId: sessionId,
                expiresAt: session.expiresAt,
                lastActivityAt: session.lastActivityAt,
                ttlSeconds: session.ttlSeconds,
                screenPowerApplied: prefsApplied || idleTimerFallback,
                screenPowerError: prefsError,
                screenPowerFallback: idleTimerFallback,
                screenPowerFallbackPending: fallbackPending
            ))
        }
    }

    /// Ends the active session. If sessionId is nil, any active session is ended.
    /// Waits for any in-flight UI/app action so no action can execute after
    /// disable/end returns. Returns true if an active session was ended.
    func end(sessionId: String? = nil) -> Result<Bool, SessionError> {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        return endLocked(sessionId: sessionId)
    }

    private func endLocked(sessionId: String?) -> Result<Bool, SessionError> {
        var failure: SessionError?
        var ended = false
        var needRestore = false
        stateQueue.sync {
            let defaults = UserDefaults.standard
            if let session = activeSession, Date() >= session.expiresAt {
                activeSession = nil
                operationEpoch &+= 1
                cancelTimerLocked()
                defaults.removeObject(forKey: Self.markerKey)
                print("[ui-session] expired id=\(session.id) reason=expired")
                needRestore = true
                publishLocked()
            } else if let session = activeSession {
                if let sessionId, session.id != sessionId {
                    failure = .invalidSession
                    return
                }
                activeSession = nil
                operationEpoch &+= 1
                cancelTimerLocked()
                defaults.removeObject(forKey: Self.markerKey)
                print("[ui-session] ended id=\(session.id)")
                fflush(stdout)
                ended = true
                needRestore = true
                publishLocked()
            } else {
                defaults.removeObject(forKey: Self.markerKey)
                if hasSavedScreenPowerLocked() {
                    needRestore = true
                    publishLocked()
                }
            }
        }
        if let failure { return .failure(failure) }
        if needRestore {
            restoreAfterInvalidation()
        }
        return .success(ended)
    }

    func endAll(reason: String) {
        _ = reason
        transitionLock.lock()
        defer { transitionLock.unlock() }
        _ = endLocked(sessionId: nil)
    }

    /// Atomically persists the UI automation toggle with the session
    /// transition so begin() and disable cannot race.
    func setAutomationEnabled(_ newValue: Bool) {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        if newValue {
            stateQueue.sync {
                UserDefaults.standard.set(true, forKey: LaraDaemon.uiAutomationKey)
            }
            return
        }
        var needRestore = false
        stateQueue.sync {
            UserDefaults.standard.set(false, forKey: LaraDaemon.uiAutomationKey)
            let defaults = UserDefaults.standard
            operationEpoch &+= 1
            if let session = activeSession {
                activeSession = nil
                cancelTimerLocked()
                defaults.removeObject(forKey: Self.markerKey)
                print("[ui-session] ended id=\(session.id) reason=automation disabled")
                fflush(stdout)
                needRestore = true
            } else {
                defaults.removeObject(forKey: Self.markerKey)
                if hasSavedScreenPowerLocked() { needRestore = true }
            }
            publishLocked()
        }
        if needRestore {
            restoreAfterInvalidation()
        }
    }

    func isSessionValid(sessionId: String) -> Bool {
        stateQueue.sync {
            guard let session = activeSession else { return false }
            return session.id == sessionId && Date() < session.expiresAt
        }
    }

    /// Validates + renews the lease without an in-flight action barrier.
    func validateAndTouch(sessionId: String) -> Bool {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        var expired = false
        var valid = false
        stateQueue.sync {
            expired = invalidateExpiredLocked(reason: "expired")
            guard !expired, LaraDaemon.isUIAutomationEnabled else { return }
            guard var session = activeSession, session.id == sessionId else { return }
            let now = Date()
            session.lastActivityAt = now
            session.expiresAt = now.addingTimeInterval(session.ttlSeconds)
            activeSession = session
            scheduleTimerLocked(for: session.expiresAt)
            if screenPowerNeedsApplyLocked() {
                applyScreenPowerLocked()
            }
            publishLocked()
            valid = true
        }
        if expired {
            restoreAfterInvalidation()
        }
        return valid
    }

    /// Validates + renews the lease and marks an action in flight. Returns an
    /// operation token that must be paired with endOperation(); nil on failure.
    func beginOperation(sessionId: String) -> UInt64? {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        var expired = false
        var token: UInt64?
        stateQueue.sync {
            expired = invalidateExpiredLocked(reason: "expired")
            guard !expired, LaraDaemon.isUIAutomationEnabled else { return }
            guard var session = activeSession, session.id == sessionId else { return }
            let now = Date()
            session.lastActivityAt = now
            session.expiresAt = now.addingTimeInterval(session.ttlSeconds)
            activeSession = session
            scheduleTimerLocked(for: session.expiresAt)
            if screenPowerNeedsApplyLocked() {
                applyScreenPowerLocked()
            }
            opCondition.lock()
            inFlightOperations += 1
            opCondition.unlock()
            publishLocked()
            token = operationEpoch
        }
        if expired {
            restoreAfterInvalidation()
        }
        return token
    }

    func isOperationValid(_ token: UInt64) -> Bool {
        stateQueue.sync {
            return activeSession != nil && operationEpoch == token && LaraDaemon.isUIAutomationEnabled
        }
    }

    func endOperation() {
        opCondition.lock()
        if inFlightOperations > 0 { inFlightOperations -= 1 }
        opCondition.broadcast()
        opCondition.unlock()
    }

    private func waitForOperations() {
        opCondition.lock()
        while inFlightOperations > 0 {
            opCondition.wait()
        }
        opCondition.unlock()
    }

    /// Wait for in-flight actions and restore screen power once, without
    /// deadlocking the main thread (an action may need to dispatch_sync to main).
    /// Main-thread callers schedule the barrier on a background queue after the
    /// session has already been invalidated and the pref/state updated.
    private func restoreAfterInvalidation() {
        let work = { [weak self] in
            guard let self else { return }
            self.transitionLock.lock()
            defer { self.transitionLock.unlock() }
            self.waitForOperations()
            let stillInactive = self.stateQueue.sync { self.activeSession == nil }
            if stillInactive {
                _ = self.performScreenPowerRestore()
                self.stateQueue.sync { self.publishLocked() }
            }
        }
        if Thread.isMainThread {
            DispatchQueue.global(qos: .utility).async(execute: work)
        } else {
            work()
        }
    }

    /// Background/daemon teardown path: end the lease synchronously and
    /// restore screen power (including releasing SpringBoard's idle-timer
    /// override) before the caller destroys the SpringBoard RemoteCall session.
    /// Bounded wait so a stuck target cannot block background teardown forever.
    func endAllForBackgroundTeardown(timeout: TimeInterval = 2.0) {
        transitionLock.lock()
        var ended = false
        stateQueue.sync {
            if let session = activeSession {
                activeSession = nil
                operationEpoch &+= 1
                cancelTimerLocked()
                UserDefaults.standard.removeObject(forKey: Self.markerKey)
                print("[ui-session] ended id=\(session.id) reason=background teardown")
                ended = true
            } else {
                UserDefaults.standard.removeObject(forKey: Self.markerKey)
            }
            publishLocked()
        }
        transitionLock.unlock()
        if !ended && !hasSavedStateForRestore() {
            DispatchQueue.global(qos: .utility).async { LaraUIAutomationOverlay.shared.endSession() }
            return
        }
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { sem.signal(); return }
            self.transitionLock.lock()
            self.waitForOperations()
            LaraUIAutomationOverlay.shared.endSession()
            let inactive = self.stateQueue.sync { self.activeSession == nil }
            if inactive { _ = self.performScreenPowerRestore() }
            self.stateQueue.sync { self.publishLocked() }
            self.transitionLock.unlock()
            sem.signal()
        }
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            print("[ui-session] background screen-power restore still pending")
        }
    }

    private func hasSavedStateForRestore() -> Bool {
        stateQueue.sync { prefsQueue.sync { hasSavedScreenPowerLocked() } }
    }

    /// Best-effort release of the SpringBoard idle-timer override before
    /// laramgr destroys the captured RemoteCall session. Leaves the persistent
    /// fallback marker in place if SpringBoard does not confirm the release.
    func releaseScreenPowerForRemoteCallTeardown(proc: RemoteCall?) {
        guard let proc, proc.isTargetAlive, !proc.isBroken else { return }
        let snapshot: (owned: Bool, pid: Int32) = stateQueue.sync { prefsQueue.sync {
            let saved = loadSavedScreenPowerLocked()
            let owned = idleTimerFallback || (saved?.idleTimerFallback ?? false)
            let pid = idleTimerFallback ? fallbackPid : (saved?.springBoardPid ?? 0)
            return (owned, pid)
        }}
        guard snapshot.owned else { return }
        if snapshot.pid > 0 && proc.pid != snapshot.pid {
            // SpringBoard restarted; old override is gone.
            stateQueue.sync { prefsQueue.sync {
                clearSavedDefaultsLocked()
                clearJournalLocked()
                idleTimerFallback = false
                fallbackPending = false
                fallbackPid = 0
                prefsApplied = false
                prefsError = nil
                publishLocked()
            }}
            return
        }
        let ok = USBDebugServer.shared.springBoardSetIdleTimerDisabled(on: proc, false)
        if ok {
            stateQueue.sync { prefsQueue.sync {
                clearSavedDefaultsLocked()
                clearJournalLocked()
                idleTimerFallback = false
                fallbackPending = false
                fallbackPid = 0
                prefsApplied = false
                prefsError = nil
                fallbackError = nil
                publishLocked()
            }}
        }
    }

    func recoverLeftoverIfNeeded() {
        var hadMarker = false
        var needRestore = false
        stateQueue.sync {
            let defaults = UserDefaults.standard
            hadMarker = defaults.bool(forKey: Self.markerKey)
            if hadMarker {
                defaults.removeObject(forKey: Self.markerKey)
                print("[ui-session] cleared leftover session marker from previous launch")
            }
            needRestore = prefsQueue.sync { hasSavedScreenPowerLocked() }
        }
        guard needRestore || hadMarker else { return }
        // Run off-main: releasing a leftover SpringBoard idle-timer override may
        // auto-initialize SpringBoard RemoteCall (never block main on that).
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            self.transitionLock.lock()
            defer { self.transitionLock.unlock() }
            if needRestore {
                self.waitForOperations()
                let inactive = self.stateQueue.sync { self.activeSession == nil }
                if inactive { _ = self.performScreenPowerRestore() }
                self.stateQueue.sync { self.publishLocked() }
            } else if hadMarker {
                self.setIdleTimerDisabled(false)
            }
        }
    }

    func retryPendingIfNeeded() {
        // Combine/notifications fire on main; do the preference work off-main.
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.retryPendingSync()
        }
    }

    private func retryPendingSync() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        var expired = false
        var needRestore = false
        var appliedChanged = false
        stateQueue.sync {
            expired = invalidateExpiredLocked(reason: "expired")
            if activeSession != nil, !expired {
                if screenPowerNeedsApplyLocked() {
                    applyScreenPowerLocked()
                    appliedChanged = true
                }
            } else if expired || hasSavedScreenPowerLocked() {
                needRestore = true
            }
            if expired || appliedChanged { publishLocked() }
        }
        if needRestore {
            restoreAfterInvalidation()
        }
    }

    func handleAutomationDisabled() {
        endAll(reason: "UI automation disabled")
    }

    func handleWillTerminate() {
        // Never block termination on RemoteCall/VFS here. Persisted screen-power
        // state stays on disk and recoverLeftoverIfNeeded on next launch releases
        // any SpringBoard idle-timer override (or restores plist values).
        // Hide the overlay window so it does not outlive lara in SpringBoard.
        LaraUIAutomationOverlay.shared.endSession()
        transitionLock.lock()
        defer { transitionLock.unlock() }
        stateQueue.sync {
            if activeSession != nil {
                activeSession = nil
                operationEpoch &+= 1
                cancelTimerLocked()
                UserDefaults.standard.removeObject(forKey: Self.markerKey)
            }
            setIdleTimerDisabled(false)
            publishLocked()
        }
    }

    func statusObject() -> [String: Any] {
        var expired = false
        var expiredId: String?
        let out: [String: Any] = stateQueue.sync {
            if let session = activeSession, Date() >= session.expiresAt {
                expired = true
                expiredId = session.id
                activeSession = nil
                operationEpoch &+= 1
                cancelTimerLocked()
                UserDefaults.standard.removeObject(forKey: Self.markerKey)
                publishLocked()
            }
            let now = Date()
            let defaults = UserDefaults.standard
            var result: [String: Any] = [
                "active": activeSession != nil,
                "defaultTtlSeconds": Self.defaultTTL,
                "minTtlSeconds": Self.minTTL,
                "maxTtlSeconds": Self.maxTTL,
                "ttlSeconds": activeSession?.ttlSeconds ?? Self.defaultTTL,
                "screenPower": [
                    "applied": prefsApplied || idleTimerFallback,
                    "prefsApplied": prefsApplied,
                    "fallback": idleTimerFallback ? "active" : (fallbackPending ? "pending" : "none"),
                    "fallbackActive": idleTimerFallback,
                    "fallbackPending": fallbackPending,
                    "fallbackSpringBoardPid": idleTimerFallback ? Int(fallbackPid) : 0,
                    "restorePending": hasSavedScreenPowerLocked(),
                    "error": prefsError.map { $0 as Any } ?? NSNull(),
                    "fallbackError": fallbackError.map { $0 as Any } ?? NSNull(),
                    "keys": Self.screenAwakeKeys,
                ] as [String: Any],
            ]
            if let session = activeSession {
                result["sessionId"] = session.id
                result["expiresAt"] = Self.isoString(session.expiresAt)
                result["lastActivityAt"] = Self.isoString(session.lastActivityAt)
                result["remainingSeconds"] = max(0, session.expiresAt.timeIntervalSince(now))
            } else {
                result["sessionId"] = NSNull()
                result["expiresAt"] = NSNull()
                result["lastActivityAt"] = NSNull()
                result["remainingSeconds"] = 0
            }
            // Keep UserDefaults referenced so restorePending stays in sync.
            _ = defaults
            return result
        }
        if expired {
            if let expiredId {
                print("[ui-session] expired id=\(expiredId) reason=status")
                fflush(stdout)
            }
            // Never perform VFS preference writes synchronously from a status
            // query (especially when called on main through daemon.status).
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self else { return }
                self.transitionLock.lock()
                defer { self.transitionLock.unlock() }
                self.waitForOperations()
                let inactive = self.stateQueue.sync { self.activeSession == nil }
                if inactive { _ = self.performScreenPowerRestore() }
                self.stateQueue.sync { self.publishLocked() }
            }
        }
        return out
    }

    // MARK: - Lease timer / state (stateQueue)

    private func scheduleTimerLocked(for date: Date) {
        cancelTimerLocked()
        let delay = max(0, date.timeIntervalSinceNow)
        let source = DispatchSource.makeTimerSource(queue: timerQueue)
        source.schedule(deadline: .now() + delay, repeating: .never, leeway: .milliseconds(50))
        source.setEventHandler { [weak self] in
            self?.timerFired()
        }
        timer = source
        source.resume()
    }

    private func cancelTimerLocked() {
        timer?.cancel()
        timer = nil
    }

    private func timerFired() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        var expired = false
        stateQueue.sync {
            guard let session = activeSession else { return }
            if Date() < session.expiresAt {
                scheduleTimerLocked(for: session.expiresAt)
                return
            }
            activeSession = nil
            operationEpoch &+= 1
            cancelTimerLocked()
            UserDefaults.standard.removeObject(forKey: Self.markerKey)
            print("[ui-session] expired id=\(session.id) reason=expired")
            fflush(stdout)
            expired = true
            publishLocked()
        }
        if expired {
            restoreAfterInvalidation()
        }
    }

    @discardableResult
    private func invalidateExpiredLocked(reason: String) -> Bool {
        guard let session = activeSession, Date() >= session.expiresAt else { return false }
        activeSession = nil
        operationEpoch &+= 1
        cancelTimerLocked()
        UserDefaults.standard.removeObject(forKey: Self.markerKey)
        print("[ui-session] expired id=\(session.id) reason=\(reason)")
        fflush(stdout)
        return true
    }

    private func publishLocked() {
        let active = activeSession != nil
        let sessionId = activeSession?.id
        let expiresAt = activeSession?.expiresAt
        let lastActivity = activeSession?.lastActivityAt
        let ttl = activeSession?.ttlSeconds ?? Self.defaultTTL
        let applied = prefsApplied || idleTimerFallback
        let error = prefsError
        let restorePending = hasSavedScreenPowerLocked()
        let shouldEndOverlay = !active && overlaySessionActive
        if active { overlaySessionActive = true }
        else if shouldEndOverlay { overlaySessionActive = false }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if self.hasActiveSession != active { self.hasActiveSession = active }
            if self.activeSessionId != sessionId { self.activeSessionId = sessionId }
            if self.sessionExpiresAt != expiresAt { self.sessionExpiresAt = expiresAt }
            if self.sessionLastActivityAt != lastActivity { self.sessionLastActivityAt = lastActivity }
            if self.sessionTTLSeconds != ttl { self.sessionTTLSeconds = ttl }
            if self.screenPowerApplied != applied { self.screenPowerApplied = applied }
            if self.screenPowerError != error { self.screenPowerError = error }
            if self.screenPowerRestorePending != restorePending { self.screenPowerRestorePending = restorePending }
            if shouldEndOverlay {
                DispatchQueue.global(qos: .utility).async {
                    LaraUIAutomationOverlay.shared.endSession()
                }
            }
        }
    }

    private static func randomHex(_ byteCount: Int) -> String? {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func isoString(_ date: Date) -> String {
        ISO8601DateFormatter().string(from: date)
    }

    // MARK: - SpringBoard screen power preferences

    private func readSpringBoardPrefs(mgr: laramgr) -> [String: Any]? {
        PreferenceStore.shared.flushPreferencesDaemon(for: .springboard)
        let path = PrefDomain.springboard.path
        var data = FileManager.default.contents(atPath: path)
        if data == nil, mgr.stateSnapshot().vfsready {
            data = mgr.vfsread(path: path, maxSize: USBDebugLimits.maxFileReadBytes)
        }
        guard let data,
              let parsed = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = parsed as? [String: Any] else {
            return nil
        }
        return dict
    }

    private func plistBool(_ value: Any?) -> Bool? {
        guard let value else { return nil }
        if let n = value as? NSNumber {
            return CFGetTypeID(n) == CFBooleanGetTypeID() ? n.boolValue : nil
        }
        if let b = value as? Bool { return b }
        return nil
    }

    private func encodeOriginal(_ value: Any?) -> Data? {
        guard let value else { return nil }
        return try? PropertyListSerialization.data(fromPropertyList: ["v": value],
                                                   format: .binary, options: 0)
    }

    private func decodeOriginal(_ data: Data?) -> Any? {
        guard let data,
              let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return dict["v"]
    }

    private func persistSavedDefaultsLocked(_ saved: SavedScreenPower) {
        let defaults = UserDefaults.standard
        defaults.set(true, forKey: Self.savedKey)
        defaults.set(saved.hadIdle, forKey: Self.hadIdleKey)
        if saved.hadIdle, let data = encodeOriginal(saved.originalIdle) {
            defaults.set(data, forKey: Self.originalIdleKey)
        } else {
            defaults.removeObject(forKey: Self.originalIdleKey)
        }
        defaults.set(saved.hadAutoDim, forKey: Self.hadAutoDimKey)
        if saved.hadAutoDim, let data = encodeOriginal(saved.originalAutoDim) {
            defaults.set(data, forKey: Self.originalAutoDimKey)
        } else {
            defaults.removeObject(forKey: Self.originalAutoDimKey)
        }
        defaults.set(saved.hadPadding, forKey: Self.hadPaddingKey)
        defaults.set(saved.idleTimerFallback, forKey: Self.fallbackKey)
        defaults.set(Int(saved.springBoardPid), forKey: Self.fallbackPidKey)
    }

    private func clearSavedDefaultsLocked() {
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: Self.savedKey)
        defaults.removeObject(forKey: Self.hadIdleKey)
        defaults.removeObject(forKey: Self.originalIdleKey)
        defaults.removeObject(forKey: Self.hadAutoDimKey)
        defaults.removeObject(forKey: Self.originalAutoDimKey)
        defaults.removeObject(forKey: Self.hadPaddingKey)
        defaults.removeObject(forKey: Self.fallbackKey)
        defaults.removeObject(forKey: Self.fallbackPidKey)
    }

    private func writeJournalLocked(_ saved: SavedScreenPower) -> Bool {
        var dict: [String: Any] = [
            "hadIdle": saved.hadIdle,
            "hadAutoDim": saved.hadAutoDim,
            "hadPadding": saved.hadPadding,
            "idleTimerFallback": saved.idleTimerFallback,
            "springBoardPid": Int(saved.springBoardPid),
        ]
        if saved.hadIdle, let value = saved.originalIdle { dict["originalIdle"] = value }
        if saved.hadAutoDim, let value = saved.originalAutoDim { dict["originalAutoDim"] = value }
        guard let data = try? PropertyListSerialization.data(fromPropertyList: dict,
                                                             format: .binary, options: 0) else {
            return false
        }
        let url = journalURL
        do {
            try data.write(to: url, options: .atomic)
            let fd = open(url.path, O_RDONLY)
            if fd >= 0 {
                fsync(fd)
                close(fd)
            }
            let dirfd = open(url.deletingLastPathComponent().path, O_RDONLY)
            if dirfd >= 0 {
                fsync(dirfd)
                close(dirfd)
            }
            return true
        } catch {
            return false
        }
    }

    private func loadJournalLocked() -> SavedScreenPower? {
        guard let data = try? Data(contentsOf: journalURL),
              let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = obj as? [String: Any] else {
            return nil
        }
        let hadIdle = (dict["hadIdle"] as? Bool) ?? false
        let hadAutoDim = (dict["hadAutoDim"] as? Bool) ?? false
        let hadPadding = (dict["hadPadding"] as? Bool) ?? false
        let fallback = (dict["idleTimerFallback"] as? Bool) ?? false
        let pid = Int32((dict["springBoardPid"] as? NSNumber)?.int32Value ?? 0)
        return SavedScreenPower(
            hadIdle: hadIdle,
            originalIdle: hadIdle ? dict["originalIdle"] : nil,
            hadAutoDim: hadAutoDim,
            originalAutoDim: hadAutoDim ? dict["originalAutoDim"] : nil,
            hadPadding: hadPadding,
            idleTimerFallback: fallback,
            springBoardPid: pid
        )
    }

    private func clearJournalLocked() {
        try? FileManager.default.removeItem(at: journalURL)
    }

    private func loadSavedScreenPowerLocked() -> SavedScreenPower? {
        if let journal = loadJournalLocked() { return journal }
        let defaults = UserDefaults.standard
        guard defaults.bool(forKey: Self.savedKey) else { return nil }
        let hadIdle = defaults.bool(forKey: Self.hadIdleKey)
        let hadAutoDim = defaults.bool(forKey: Self.hadAutoDimKey)
        func original(_ key: String, had: Bool) -> Any? {
            guard had else { return nil }
            if let data = defaults.data(forKey: key) {
                return decodeOriginal(data)
            }
            // Legacy builds stored just the boolean itself.
            return defaults.bool(forKey: key)
        }
        return SavedScreenPower(
            hadIdle: hadIdle,
            originalIdle: original(Self.originalIdleKey, had: hadIdle),
            hadAutoDim: hadAutoDim,
            originalAutoDim: original(Self.originalAutoDimKey, had: hadAutoDim),
            hadPadding: (defaults.object(forKey: Self.hadPaddingKey) as? Bool) ?? false,
            idleTimerFallback: defaults.bool(forKey: Self.fallbackKey),
            springBoardPid: Int32(defaults.integer(forKey: Self.fallbackPidKey))
        )
    }

    private func hasSavedScreenPowerLocked() -> Bool {
        UserDefaults.standard.bool(forKey: Self.savedKey) ||
            FileManager.default.fileExists(atPath: journalURL.path)
    }

    private func updateSavedFallbackLocked(_ fallback: Bool, pid: Int32) -> Bool {
        guard let saved = loadSavedScreenPowerLocked() else { return false }
        let updated = SavedScreenPower(
            hadIdle: saved.hadIdle,
            originalIdle: saved.originalIdle,
            hadAutoDim: saved.hadAutoDim,
            originalAutoDim: saved.originalAutoDim,
            hadPadding: saved.hadPadding,
            idleTimerFallback: fallback,
            springBoardPid: fallback ? pid : 0
        )
        persistSavedDefaultsLocked(updated)
        UserDefaults.standard.synchronize()
        return writeJournalLocked(updated)
    }

    private func screenPowerNeedsApplyLocked() -> Bool {
        if fallbackPending { return false }
        if prefsApplied || idleTimerFallback { return !hasSavedScreenPowerLocked() }
        return true
    }

    private func applyScreenPowerLocked() {
        prefsQueue.sync {
            let mgr = laramgr.shared

            // A persisted fallback marker survives crashes/restarts. If the
            // live SpringBoard pid is known and differs, the old override died
            // with the old SpringBoard process and can be cleared without RC.
            if let saved = loadSavedScreenPowerLocked(), saved.idleTimerFallback {
                let livePid = laramgr.shared.stateSnapshot().sbProc?.pid ?? 0
                if livePid > 0 && saved.springBoardPid > 0 && livePid != saved.springBoardPid {
                    clearSavedDefaultsLocked()
                    clearJournalLocked()
                    idleTimerFallback = false
                    fallbackPid = 0
                    prefsApplied = false
                    prefsError = nil
                    fallbackError = nil
                } else {
                    idleTimerFallback = true
                    prefsApplied = false
                    fallbackPending = false
                    fallbackPid = saved.springBoardPid
                    prefsError = nil
                    fallbackError = nil
                    setIdleTimerDisabled(true)
                    return
                }
            }

            guard let dict = readSpringBoardPrefs(mgr: mgr) else {
                prefsApplied = false
                if !idleTimerFallback {
                    prefsError = "SpringBoard preferences unavailable (run Exploit/Initialize System or check VFS/SBX)"
                }
                return
            }
            if loadSavedScreenPowerLocked() == nil {
                let idleExisting = dict[Self.idleSleepKey]
                let dimExisting = dict[Self.autoDimKey]
                let saved = SavedScreenPower(
                    hadIdle: idleExisting != nil,
                    originalIdle: idleExisting,
                    hadAutoDim: dimExisting != nil,
                    originalAutoDim: dimExisting,
                    hadPadding: dict[Self.paddingPlistKey] != nil,
                    idleTimerFallback: false,
                    springBoardPid: 0
                )
                guard writeJournalLocked(saved) else {
                    prefsApplied = false
                    prefsError = "could not persist screen-power recovery journal; refusing to edit SpringBoard preferences"
                    return
                }
                persistSavedDefaultsLocked(saved)
                UserDefaults.standard.synchronize()
            }
            let idleOn = plistBool(dict[Self.idleSleepKey]) == true
            let dimOn = plistBool(dict[Self.autoDimKey]) == true
            if idleOn && dimOn {
                prefsApplied = true
                prefsError = nil
                fallbackError = nil
                return
            }
            var changes: [String: Any?] = [:]
            changes[Self.idleSleepKey] = true
            changes[Self.autoDimKey] = true
            let result = PreferenceStore.shared.write(
                changes: changes,
                to: .springboard,
                mgr: mgr,
                saveOriginals: false
            )
            if result.ok {
                prefsApplied = true
                prefsError = nil
                fallbackError = nil
            } else {
                // The VFS overwrite cannot grow a no-padding SpringBoard plist
                // on sideloaded builds. Acquire SpringBoard's own idle-timer
                // override asynchronously: never wait for main/RemoteCall while
                // holding transitionLock/stateQueue/prefsQueue.
                prefsApplied = false
                prefsError = nil
                fallbackError = result.message
                if !idleTimerFallback && !fallbackPending {
                    fallbackPending = true
                    DispatchQueue.global(qos: .utility).async { [weak self] in
                        self?.attemptIdleTimerFallback()
                    }
                }
            }
        }
        setIdleTimerDisabled(true)
    }

    /// Runs off the session locks. Persists the idle-timer ownership marker
    /// before setting SpringBoard's override; a later restore (or next launch)
    /// clears it only after SpringBoard confirms the release.
    private func attemptIdleTimerFallback() {
        let wanted = stateQueue.sync { prefsQueue.sync { () -> Bool in
            guard activeSession != nil, fallbackPending, !idleTimerFallback,
                  loadSavedScreenPowerLocked() != nil else { return false }
            return true
        }}
        guard wanted else {
            stateQueue.sync {
                if activeSession == nil && fallbackPending { fallbackPending = false }
            }
            return
        }

        let ensure = USBDebugServer.shared.ensureSpringBoardAutomationSession(allowAutoInit: true,
                                                                              allowBackground: true)
        var pid: Int32 = 0
        var errorMessage: String?
        switch ensure {
        case .failure(let err):
            errorMessage = err.message
        case .success(let proc):
            pid = proc.pid
        }

        var markerPersisted = false
        if errorMessage == nil && pid > 0 {
            markerPersisted = stateQueue.sync { prefsQueue.sync { () -> Bool in
                guard activeSession != nil, fallbackPending, !idleTimerFallback else { return false }
                return updateSavedFallbackLocked(true, pid: pid)
            }}
            if !markerPersisted {
                errorMessage = "could not persist SpringBoard idle-timer fallback marker"
            }
        } else if errorMessage == nil {
            errorMessage = "SpringBoard pid unavailable"
        }

        if markerPersisted {
            let setOK = USBDebugServer.shared.springBoardSetIdleTimerDisabled(true)
            if setOK {
                let stayedActive = stateQueue.sync { prefsQueue.sync { () -> Bool in
                    guard activeSession != nil, fallbackPending else { return false }
                    idleTimerFallback = true
                    fallbackPending = false
                    prefsApplied = false
                    fallbackPid = pid
                    prefsError = nil
                    fallbackError = nil
                    publishLocked()
                    return true
                }}
                if !stayedActive {
                    // Session ended while acquiring; release immediately and clear marker.
                    let release = USBDebugServer.shared.springBoardReleaseIdleTimer(expectedPid: pid)
                    stateQueue.sync { prefsQueue.sync {
                        if release.released {
                            clearSavedDefaultsLocked()
                            clearJournalLocked()
                            idleTimerFallback = false
                            fallbackPid = 0
                        } else {
                            idleTimerFallback = true
                            fallbackPid = pid
                        }
                        fallbackPending = false
                        publishLocked()
                    }}
                }
                return
            }
            errorMessage = "SpringBoard did not confirm idleTimerDisabled=true"
            _ = stateQueue.sync { prefsQueue.sync { updateSavedFallbackLocked(false, pid: 0) } }
        }

        let message = errorMessage ?? "SpringBoard idle-timer fallback unavailable"
        stateQueue.sync { prefsQueue.sync {
            if activeSession != nil {
                fallbackPending = false
                if !idleTimerFallback {
                    fallbackPid = 0
                    prefsApplied = false
                    let prefNote = fallbackError.map { "screen-awake preference write failed: \($0)" }
                        ?? "screen-awake preference write failed"
                    prefsError = "\(prefNote); SpringBoard idle-timer fallback unavailable: \(message)"
                    fallbackError = message
                }
                publishLocked()
            }
        }}
    }

    /// Returns true when SpringBoard prefs already match the saved originals or
    /// were restored successfully. Must be called under prefsQueue.
    private func restorePrefsIfNeededLocked(_ saved: SavedScreenPower) -> (ok: Bool, message: String?) {
        let mgr = laramgr.shared
        guard let dict = readSpringBoardPrefs(mgr: mgr) else {
            return (false, "SpringBoard preferences unavailable")
        }
        func matches(_ current: Any?, _ had: Bool, _ original: Any?) -> Bool {
            let expected: Any? = had ? original : nil
            if current == nil && expected == nil { return true }
            guard let current, let expected else { return false }
            if let a = current as? NSNumber, let b = expected as? NSNumber {
                return a == b
            }
            return (current as AnyObject).isEqual(expected)
        }
        var changes: [String: Any?] = [:]
        if !matches(dict[Self.idleSleepKey], saved.hadIdle, saved.originalIdle) {
            if saved.hadIdle, let value = saved.originalIdle {
                changes[Self.idleSleepKey] = value
            } else {
                changes.updateValue(nil, forKey: Self.idleSleepKey)
            }
        }
        if !matches(dict[Self.autoDimKey], saved.hadAutoDim, saved.originalAutoDim) {
            if saved.hadAutoDim, let value = saved.originalAutoDim {
                changes[Self.autoDimKey] = value
            } else {
                changes.updateValue(nil, forKey: Self.autoDimKey)
            }
        }
        if changes.isEmpty { return (true, nil) }
        let result = PreferenceStore.shared.write(
            changes: changes,
            to: .springboard,
            mgr: mgr,
            saveOriginals: false,
            stripPadding: !saved.hadPadding
        )
        return result.ok ? (true, nil) : (false, result.message)
    }

    /// Performs screen-power restoration without holding state/prefs locks
    /// across the SpringBoard RemoteCall release. Caller must serialize
    /// session transitions.
    private func performScreenPowerRestore() -> Bool {
        var saved: SavedScreenPower?
        stateQueue.sync { prefsQueue.sync { saved = loadSavedScreenPowerLocked() } }
        guard let saved else {
            stateQueue.sync { prefsQueue.sync {
                idleTimerFallback = false
                fallbackPending = false
                fallbackPid = 0
                prefsApplied = false
                prefsError = nil
                fallbackError = nil
                publishLocked()
            }}
            setIdleTimerDisabled(false)
            return true
        }

        if saved.idleTimerFallback {
            let prefsResult: (ok: Bool, message: String?) = stateQueue.sync {
                prefsQueue.sync { restorePrefsIfNeededLocked(saved) }
            }
            if !prefsResult.ok {
                stateQueue.sync { prefsQueue.sync {
                    prefsError = "screen-awake preference restore failed: \(prefsResult.message ?? "unknown")"
                    publishLocked()
                }}
                setIdleTimerDisabled(true)
                return false
            }
            let release = USBDebugServer.shared.springBoardReleaseIdleTimer(expectedPid: saved.springBoardPid)
            if !release.released {
                stateQueue.sync { prefsQueue.sync {
                    idleTimerFallback = true
                    fallbackPending = false
                    fallbackPid = saved.springBoardPid
                    prefsApplied = false
                    prefsError = "SpringBoard idle-timer fallback restore pending: \(release.message ?? "failed")"
                    publishLocked()
                }}
                setIdleTimerDisabled(true)
                return false
            }
            stateQueue.sync { prefsQueue.sync {
                clearSavedDefaultsLocked()
                clearJournalLocked()
                idleTimerFallback = false
                fallbackPending = false
                fallbackPid = 0
                prefsApplied = false
                prefsError = nil
                fallbackError = nil
                publishLocked()
            }}
            setIdleTimerDisabled(false)
            return true
        }

        var restored = false
        stateQueue.sync { prefsQueue.sync {
            idleTimerFallback = false
            fallbackPending = false
            fallbackPid = 0
            var changes: [String: Any?] = [:]
            if saved.hadIdle, let value = saved.originalIdle {
                changes[Self.idleSleepKey] = value
            } else {
                changes.updateValue(nil, forKey: Self.idleSleepKey)
            }
            if saved.hadAutoDim, let value = saved.originalAutoDim {
                changes[Self.autoDimKey] = value
            } else {
                changes.updateValue(nil, forKey: Self.autoDimKey)
            }
            let result = PreferenceStore.shared.write(
                changes: changes,
                to: .springboard,
                mgr: laramgr.shared,
                saveOriginals: false,
                stripPadding: !saved.hadPadding
            )
            if result.ok {
                prefsApplied = false
                prefsError = nil
                fallbackError = nil
                clearSavedDefaultsLocked()
                clearJournalLocked()
                restored = true
            } else {
                prefsError = "screen-awake preference restore failed: \(result.message)"
            }
            publishLocked()
        }}
        setIdleTimerDisabled(!restored)
        return restored
    }

    private func setIdleTimerDisabled(_ disabled: Bool) {
        idleTimerLock.lock()
        idleTimerGeneration &+= 1
        let generation = idleTimerGeneration
        idleTimerDesired = disabled
        idleTimerLock.unlock()
        let apply = { [weak self] in
            guard let self else { return }
            self.idleTimerLock.lock()
            let current = self.idleTimerGeneration == generation
            self.idleTimerLock.unlock()
            guard current else { return }
            UIApplication.shared.isIdleTimerDisabled = disabled
        }
        if Thread.isMainThread {
            apply()
        } else {
            DispatchQueue.main.async(execute: apply)
        }
    }
}
