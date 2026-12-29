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

    private struct Session {
        let id: String
        let ttlSeconds: TimeInterval
        let createdAt: Date
        var lastActivityAt: Date
        var expiresAt: Date
    }

    struct BeginResult {
        let sessionId: String
        let expiresAt: Date
        let lastActivityAt: Date
        let ttlSeconds: TimeInterval
        let screenPowerApplied: Bool
        let screenPowerError: String?
    }

    enum SessionError: Error {
        case randomFailure
        case invalidSession
        case invalidTTL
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
    private var activeSession: Session?
    private var timer: DispatchSourceTimer?
    private var prefsApplied = false
    private var prefsError: String?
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
        NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            if !LaraDaemon.shared.isKeepingProcessAlive {
                self.endAll(reason: "app backgrounded without keep-alive")
            }
        }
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
        let now = Date()
        return stateQueue.sync {
            guard LaraDaemon.isUIAutomationEnabled else {
                return .failure(.invalidSession)
            }
            let session = Session(
                id: sessionId,
                ttlSeconds: ttlSeconds,
                createdAt: now,
                lastActivityAt: now,
                expiresAt: now.addingTimeInterval(ttlSeconds)
            )
            activeSession = session
            UserDefaults.standard.set(true, forKey: Self.markerKey)
            scheduleTimerLocked(for: session.expiresAt)
            applyScreenPowerLocked()
            publishLocked()
            print("[ui-session] began id=\(sessionId) ttl=\(Int(ttlSeconds))s screenPowerApplied=\(prefsApplied)")
            fflush(stdout)
            return .success(BeginResult(
                sessionId: sessionId,
                expiresAt: session.expiresAt,
                lastActivityAt: session.lastActivityAt,
                ttlSeconds: session.ttlSeconds,
                screenPowerApplied: prefsApplied,
                screenPowerError: prefsError
            ))
        }
    }

    /// Ends the active session. If sessionId is nil, any active session is ended.
    /// Returns true if an active session was ended; false is an idempotent no-op.
    func end(sessionId: String? = nil) -> Result<Bool, SessionError> {
        stateQueue.sync {
            let defaults = UserDefaults.standard
            expireIfNeededLocked(reason: "expired")
            if let session = activeSession {
                if let sessionId, session.id != sessionId {
                    return .failure(.invalidSession)
                }
                activeSession = nil
                cancelTimerLocked()
                defaults.removeObject(forKey: Self.markerKey)
                restoreScreenPowerLocked()
                publishLocked()
                print("[ui-session] ended id=\(session.id)")
                fflush(stdout)
                return .success(true)
            }
            defaults.removeObject(forKey: Self.markerKey)
            if defaults.bool(forKey: Self.savedKey) {
                restoreScreenPowerLocked()
                publishLocked()
            }
            return .success(false)
        }
    }

    func endAll(reason: String) {
        _ = reason
        // If no session was active but a restore was pending, end() already retried it.
        _ = end(sessionId: nil)
    }

    func isSessionValid(sessionId: String) -> Bool {
        stateQueue.sync {
            expireIfNeededLocked(reason: "expired")
            guard let session = activeSession else { return false }
            return session.id == sessionId && Date() < session.expiresAt
        }
    }

    func validateAndTouch(sessionId: String) -> Bool {
        stateQueue.sync {
            if activeSession == nil {
                return false
            }
            expireIfNeededLocked(reason: "expired")
            guard var session = activeSession else { return false }
            guard session.id == sessionId else { return false }
            let now = Date()
            session.lastActivityAt = now
            session.expiresAt = now.addingTimeInterval(session.ttlSeconds)
            activeSession = session
            scheduleTimerLocked(for: session.expiresAt)
            if !prefsApplied || prefsError != nil || !UserDefaults.standard.bool(forKey: Self.savedKey) {
                applyScreenPowerLocked()
            }
            publishLocked()
            return true
        }
    }

    func recoverLeftoverIfNeeded() {
        stateQueue.sync {
            let defaults = UserDefaults.standard
            let hadMarker = defaults.bool(forKey: Self.markerKey)
            if hadMarker {
                defaults.removeObject(forKey: Self.markerKey)
                print("[ui-session] cleared leftover session marker from previous launch")
            }
            if defaults.bool(forKey: Self.savedKey) {
                restoreScreenPowerLocked()
                publishLocked()
            } else if hadMarker {
                setIdleTimerDisabled(false)
            }
        }
    }

    func retryPendingIfNeeded() {
        stateQueue.sync {
            expireIfNeededLocked(reason: "expired")
            let saved = UserDefaults.standard.bool(forKey: Self.savedKey)
            if activeSession != nil {
                if !prefsApplied || prefsError != nil || !saved {
                    applyScreenPowerLocked()
                    publishLocked()
                }
            } else if saved {
                restoreScreenPowerLocked()
                publishLocked()
            }
        }
    }

    func handleAutomationDisabled() {
        // end() also retries a pending restore when no session is active.
        _ = end(sessionId: nil)
    }

    func handleWillTerminate() {
        stateQueue.sync {
            if activeSession != nil {
                activeSession = nil
                cancelTimerLocked()
                UserDefaults.standard.removeObject(forKey: Self.markerKey)
                restoreScreenPowerLocked()
                publishLocked()
            } else if UserDefaults.standard.bool(forKey: Self.savedKey) {
                restoreScreenPowerLocked()
                publishLocked()
            }
        }
    }

    func statusObject() -> [String: Any] {
        stateQueue.sync {
            expireIfNeededLocked(reason: "expired")
            let now = Date()
            let defaults = UserDefaults.standard
            var out: [String: Any] = [
                "active": activeSession != nil,
                "defaultTtlSeconds": Self.defaultTTL,
                "minTtlSeconds": Self.minTTL,
                "maxTtlSeconds": Self.maxTTL,
                "ttlSeconds": activeSession?.ttlSeconds ?? Self.defaultTTL,
                "screenPower": [
                    "applied": prefsApplied,
                    "restorePending": defaults.bool(forKey: Self.savedKey),
                    "error": prefsError.map { $0 as Any } ?? NSNull(),
                    "keys": Self.screenAwakeKeys,
                ] as [String: Any],
            ]
            if let session = activeSession {
                out["sessionId"] = session.id
                out["expiresAt"] = Self.isoString(session.expiresAt)
                out["lastActivityAt"] = Self.isoString(session.lastActivityAt)
                out["remainingSeconds"] = max(0, session.expiresAt.timeIntervalSince(now))
            } else {
                out["sessionId"] = NSNull()
                out["expiresAt"] = NSNull()
                out["lastActivityAt"] = NSNull()
                out["remainingSeconds"] = 0
            }
            return out
        }
    }

    // MARK: - Lease timer / state (stateQueue)

    private func scheduleTimerLocked(for date: Date) {
        cancelTimerLocked()
        let delay = max(0, date.timeIntervalSinceNow)
        let source = DispatchSource.makeTimerSource(queue: stateQueue)
        source.schedule(deadline: .now() + delay, repeating: .never, leeway: .milliseconds(50))
        source.setEventHandler { [weak self] in
            self?.expireIfNeededLocked(reason: "expired")
        }
        timer = source
        source.resume()
    }

    private func cancelTimerLocked() {
        timer?.cancel()
        timer = nil
    }

    private func expireIfNeededLocked(reason: String) {
        guard let session = activeSession else { return }
        if Date() < session.expiresAt {
            scheduleTimerLocked(for: session.expiresAt)
            return
        }
        activeSession = nil
        cancelTimerLocked()
        UserDefaults.standard.removeObject(forKey: Self.markerKey)
        restoreScreenPowerLocked()
        publishLocked()
        print("[ui-session] expired id=\(session.id) reason=\(reason)")
        fflush(stdout)
    }

    private func publishLocked() {
        let active = activeSession != nil
        let sessionId = activeSession?.id
        let expiresAt = activeSession?.expiresAt
        let lastActivity = activeSession?.lastActivityAt
        let ttl = activeSession?.ttlSeconds ?? Self.defaultTTL
        let applied = prefsApplied
        let error = prefsError
        let restorePending = UserDefaults.standard.bool(forKey: Self.savedKey)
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
        if data == nil, mgr.vfsready {
            data = mgr.vfsread(path: path)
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
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue
            }
            return n.boolValue != 0
        }
        if let b = value as? Bool { return b }
        return nil
    }

    private func applyScreenPowerLocked() {
        let defaults = UserDefaults.standard
        prefsQueue.sync {
            let mgr = laramgr.shared
            guard let dict = readSpringBoardPrefs(mgr: mgr) else {
                prefsApplied = false
                prefsError = "SpringBoard preferences unavailable (run Exploit/Initialize System or check VFS/SBX)"
                return
            }
            if !defaults.bool(forKey: Self.savedKey) {
                let idleExisting = dict[Self.idleSleepKey]
                defaults.set(idleExisting != nil, forKey: Self.hadIdleKey)
                defaults.set(plistBool(idleExisting) ?? false, forKey: Self.originalIdleKey)
                let dimExisting = dict[Self.autoDimKey]
                defaults.set(dimExisting != nil, forKey: Self.hadAutoDimKey)
                defaults.set(plistBool(dimExisting) ?? false, forKey: Self.originalAutoDimKey)
                defaults.set(true, forKey: Self.savedKey)
            }
            let idleOn = plistBool(dict[Self.idleSleepKey]) == true
            let dimOn = plistBool(dict[Self.autoDimKey]) == true
            if idleOn && dimOn {
                prefsApplied = true
                prefsError = nil
            } else {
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
                } else {
                    prefsApplied = false
                    prefsError = "screen-awake preference write failed: \(result.message)"
                }
            }
        }
        setIdleTimerDisabled(true)
    }

    private func restoreScreenPowerLocked() {
        let defaults = UserDefaults.standard
        prefsQueue.sync {
            guard defaults.bool(forKey: Self.savedKey) else {
                prefsApplied = false
                prefsError = nil
                return
            }
            let hadIdle = defaults.bool(forKey: Self.hadIdleKey)
            let originalIdle = defaults.bool(forKey: Self.originalIdleKey)
            let hadAutoDim = defaults.bool(forKey: Self.hadAutoDimKey)
            let originalAutoDim = defaults.bool(forKey: Self.originalAutoDimKey)
            var changes: [String: Any?] = [:]
            if hadIdle {
                changes[Self.idleSleepKey] = originalIdle
            } else {
                changes.updateValue(nil, forKey: Self.idleSleepKey)
            }
            if hadAutoDim {
                changes[Self.autoDimKey] = originalAutoDim
            } else {
                changes.updateValue(nil, forKey: Self.autoDimKey)
            }
            let result = PreferenceStore.shared.write(
                changes: changes,
                to: .springboard,
                mgr: laramgr.shared,
                saveOriginals: false
            )
            if result.ok {
                prefsApplied = false
                prefsError = nil
                defaults.removeObject(forKey: Self.savedKey)
                defaults.removeObject(forKey: Self.hadIdleKey)
                defaults.removeObject(forKey: Self.originalIdleKey)
                defaults.removeObject(forKey: Self.hadAutoDimKey)
                defaults.removeObject(forKey: Self.originalAutoDimKey)
            } else {
                prefsApplied = true
                prefsError = "screen-awake preference restore failed: \(result.message)"
            }
        }
        setIdleTimerDisabled(false)
    }

    private func setIdleTimerDisabled(_ disabled: Bool) {
        let apply = {
            UIApplication.shared.isIdleTimerDisabled = disabled
        }
        if Thread.isMainThread {
            apply()
        } else {
            DispatchQueue.main.async(execute: apply)
        }
    }
}
