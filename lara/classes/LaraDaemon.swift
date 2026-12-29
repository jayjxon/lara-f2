//
//  LaraDaemon.swift
//  lara-f2
//
//  In-process daemon mode: keeps lara's exploit/RemoteCall state and the HTTP
//  bridge alive while the app is backgrounded.  This is intentionally opt-in:
//  a background kill with an active kernel carrier can wedge SpringBoard on
//  some builds, so it mirrors the existing Keep Alive audio-loop approach.
//

import Foundation
import SwiftUI
import Combine
import UIKit
import AVFoundation

final class LaraDaemon: ObservableObject {
    static let shared = LaraDaemon()

    static let enabledKey = "lara.daemon.enabled"
    static let uiAutomationKey = "lara.daemon.uiAutomation"
    static let uiOverlayKey = "lara.daemon.uiOverlay"

    // KeepAliveManager ownership token; never stored in cyanideKeepAlive.
    private static let keepAliveOwner = "lara.daemon"
    // USBDebugServer listener ownership token.
    private static let serverOwner = USBDebugDefaults.daemonOwner

    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: enabledKey)
    }

    static var isUIAutomationEnabled: Bool {
        UserDefaults.standard.bool(forKey: uiAutomationKey)
    }

    static var isUIAutomationOverlayEnabled: Bool {
        if UserDefaults.standard.object(forKey: uiOverlayKey) == nil { return true }
        return UserDefaults.standard.bool(forKey: uiOverlayKey)
    }

    @Published private(set) var enabled = false
    @Published private(set) var uiAutomationEnabled = false
    @Published private(set) var running = false
    @Published private(set) var startedAt: Date?
    @Published private(set) var lastError: String?

    private var cancellables = Set<AnyCancellable>()
    private var observers: [NSObjectProtocol] = []
    private var failClosedTeardownInFlight = false
    private var failedClosed = false
    // One decision per background transition so observers and handlebg cannot
    // disagree (and tear down sessions before handlebg re-arms keepalive).
    private var backgroundDecisionSuppressed: Bool?
    private var backgroundCleanupDone = false

    /// Reference-type UIBackgroundTask token: exactly one expiration handler and
    /// one idempotent end(), shared between stop() and runBackgroundTeardown().
    private final class BackgroundTaskToken {
        private let lock = NSLock()
        private var task: UIBackgroundTaskIdentifier = .invalid
        private var ended = false

        init(name: String) {
            task = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
                self?.end()
            }
        }

        func end() {
            lock.lock()
            if ended {
                lock.unlock()
                return
            }
            ended = true
            let t = task
            task = .invalid
            lock.unlock()
            guard t != .invalid else { return }
            if Thread.isMainThread {
                UIApplication.shared.endBackgroundTask(t)
            } else {
                DispatchQueue.main.async { UIApplication.shared.endBackgroundTask(t) }
            }
        }

        deinit { end() }
    }

    private init() {
        enabled = UserDefaults.standard.bool(forKey: Self.enabledKey)
        uiAutomationEnabled = UserDefaults.standard.bool(forKey: Self.uiAutomationKey)

        KeepAliveManager.shared.$running
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.recomputeStatusOnMain() }
            .store(in: &cancellables)
        KeepAliveManager.shared.$lastMessage
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.recomputeStatusOnMain() }
            .store(in: &cancellables)
        USBDebugServer.shared.$isRunning
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.recomputeStatusOnMain() }
            .store(in: &cancellables)
        USBDebugServer.shared.$lastError
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.recomputeStatusOnMain() }
            .store(in: &cancellables)
        USBDebugServer.shared.$isDaemonOwned
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.recomputeStatusOnMain() }
            .store(in: &cancellables)

        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleForeground()
        })
        observers.append(center.addObserver(
            forName: UIApplication.willResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.recomputeStatusOnMain()
        })
        observers.append(center.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleBackgroundNotification()
        })
    }

    private func syncMain<T>(_ body: () -> T) -> T {
        if Thread.isMainThread { return body() }
        return DispatchQueue.main.sync(execute: body)
    }

    /// Called from App.init(); starts the daemon if it was left enabled.
    func startIfConfigured() {
        if UserDefaults.standard.bool(forKey: Self.enabledKey) {
            start(persist: true)
        }
    }

    func setEnabled(_ newValue: Bool) {
        if newValue { start() } else { stop() }
    }

    /// Starts the daemon. `persist` is false for the one-shot `-daemon` launch
    /// argument so it does not permanently flip the Settings toggle.
    func start(persist: Bool = true) {
        syncMain {
            if persist {
                UserDefaults.standard.set(true, forKey: Self.enabledKey)
            }
            enabled = true
            failedClosed = false
            failClosedTeardownInFlight = false
            backgroundDecisionSuppressed = nil
            backgroundCleanupDone = false
            if startedAt == nil { startedAt = Date() }

            // Always acquire/retry our KeepAlive hold: on relaunch the user
            // preference may already be true while the audio player is stopped.
            let keepAliveOK = KeepAliveManager.shared.acquire(owner: Self.keepAliveOwner)
            USBDebugServer.shared.start(owner: Self.serverOwner)
            recomputeStatusOnMain()
            if !keepAliveOK {
                print("[daemon] started but KeepAlive audio is not running: \(KeepAliveManager.shared.snapshot().lastMessage ?? "unknown error")")
            } else {
                print("[daemon] started running=\(running) persist=\(persist)")
            }
            fflush(stdout)
        }
    }

    func stop() {
        var needBackgroundTeardown = false
        var token: BackgroundTaskToken?
        syncMain {
            let wasEnabled = enabled || KeepAliveManager.shared.isHeld(by: Self.keepAliveOwner)
            UserDefaults.standard.set(false, forKey: Self.enabledKey)
            enabled = false
            let background = UIApplication.shared.applicationState != .active
            if wasEnabled && background {
                token = BackgroundTaskToken(name: "lara-daemon-stop-teardown")
            }
            KeepAliveManager.shared.release(owner: Self.keepAliveOwner)
            USBDebugServer.shared.stop(owner: Self.serverOwner)
            if wasEnabled {
                USBDebugServer.shared.destroyDaemonSessionsNow(closeForBackground: false)
                UIAutomationSessionManager.shared.endAll(reason: "daemon stopped")
            }
            running = false
            startedAt = nil
            lastError = nil
            failedClosed = false
            failClosedTeardownInFlight = false
            backgroundDecisionSuppressed = nil
            backgroundCleanupDone = false
            needBackgroundTeardown = wasEnabled && background
            print("[daemon] stopped backgroundTeardown=\(needBackgroundTeardown)")
            fflush(stdout)
        }
        if needBackgroundTeardown {
            runBackgroundTeardown(existingToken: token)
        }
    }

    /// True only when daemon mode is enabled AND the background audio keepalive
    /// is actually running. Used to decide whether background teardown can be
    /// safely suppressed without leaving live RemoteCall/carrier state behind.
    var isKeepingProcessAlive: Bool {
        syncMain {
            guard enabled, !failedClosed else { return false }
            return KeepAliveManager.shared.snapshot().running
        }
    }

    private func evaluateBackgroundSuppressionOnMain() -> Bool {
        if let cached = backgroundDecisionSuppressed { return cached }
        guard enabled, !failedClosed else {
            backgroundDecisionSuppressed = false
            return false
        }
        let snap = KeepAliveManager.shared.snapshot()
        if snap.running {
            backgroundDecisionSuppressed = true
            return true
        }
        print("[daemon] keepalive not running on background; retrying arm before teardown")
        fflush(stdout)
        _ = KeepAliveManager.shared.acquire(owner: Self.keepAliveOwner)
        recomputeStatusOnMain()
        let ok = !failedClosed && KeepAliveManager.shared.snapshot().running
        backgroundDecisionSuppressed = ok
        return ok
    }

    /// Called from background lifecycle handling. If enabled but KeepAlive died,
    /// attempt to re-arm once; only suppress teardown if it is actually running.
    func shouldSuppressBackgroundTeardown() -> Bool {
        syncMain {
            evaluateBackgroundSuppressionOnMain()
        }
    }

    /// Centralized background notification handling for observers (server/UI
    /// session). Uses the same one-shot decision as handlebg so a re-armable
    /// keepalive is never torn down first.
    func handleBackgroundNotification() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { [weak self] in self?.handleBackgroundNotification() }
            return
        }
        if !evaluateBackgroundSuppressionOnMain() {
            performBackgroundCleanupIfNeeded()
        }
    }

    /// Non-daemon background cleanup: ends UI leases and daemon RemoteCall
    /// sessions once per background transition. Safe to call multiple times.
    func performBackgroundCleanupIfNeeded() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { [weak self] in self?.performBackgroundCleanupIfNeeded() }
            return
        }
        guard !backgroundCleanupDone else { return }
        backgroundCleanupDone = true
        USBDebugServer.shared.cancelActiveUIGestures()
        UIAutomationSessionManager.shared.endAllForBackgroundTeardown()
        USBDebugServer.shared.destroyDaemonSessionsNow()
    }

    private func runBackgroundTeardown(existingToken: BackgroundTaskToken? = nil,
                                       completion: (() -> Void)? = nil) {
        let work = {
            let token = existingToken ?? BackgroundTaskToken(name: "lara-daemon-stop-teardown")
            // Wait for daemon RemoteCall destruction before ending the task so
            // the app cannot be suspended with synthetic target threads alive.
            USBDebugServer.shared.destroyDaemonSessionsNow {
                DispatchQueue.main.async {
                    USBDebugServer.shared.cancelActiveUIGestures()
                    UIAutomationSessionManager.shared.endAllForBackgroundTeardown()
                    globallogger.stopcapture()
                    laramgr.shared.suspendForBackground {
                        token.end()
                        completion?()
                    }
                }
            }
        }
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    private func keepAliveFailedInBackground() {
        guard !failClosedTeardownInFlight, !failedClosed else { return }
        failClosedTeardownInFlight = true
        failedClosed = true
        backgroundDecisionSuppressed = false
        print("[daemon] keepalive stopped while backgrounded; failing closed and tearing down RemoteCall/carrier")
        fflush(stdout)
        KeepAliveManager.shared.release(owner: Self.keepAliveOwner)
        UIAutomationSessionManager.shared.endAll(reason: "keepalive failed")
        USBDebugServer.shared.stop(owner: Self.serverOwner)
        running = false
        lastError = "KeepAlive failed in background; daemon stopped until foreground"
        runBackgroundTeardown { [weak self] in
            self?.failClosedTeardownInFlight = false
        }
    }

    private func handleForeground() {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.handleForeground() }
            return
        }
        backgroundDecisionSuppressed = nil
        backgroundCleanupDone = false
        USBDebugServer.shared.noteForeground()
        guard enabled else { return }
        if failedClosed {
            failedClosed = false
            failClosedTeardownInFlight = false
        }
        if !KeepAliveManager.shared.snapshot().running {
            _ = KeepAliveManager.shared.acquire(owner: Self.keepAliveOwner)
        }
        let server = USBDebugServer.shared.stateSnapshot()
        if !server.running || !server.daemonOwned {
            USBDebugServer.shared.start(owner: Self.serverOwner)
        }
        recomputeStatusOnMain()
    }

    private func recomputeStatusOnMain() {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.recomputeStatusOnMain() }
            return
        }
        let keepAlive = KeepAliveManager.shared.snapshot()
        let server = USBDebugServer.shared.stateSnapshot()
        guard enabled else {
            if running { running = false }
            if lastError != nil { lastError = nil }
            return
        }
        let liveRunning = keepAlive.running && !failedClosed
        if running != liveRunning { running = liveRunning }

        var error: String?
        if failedClosed {
            error = "KeepAlive failed in background; daemon stopped until foreground"
        } else if !keepAlive.running {
            error = keepAlive.lastMessage ?? "KeepAlive audio did not start"
        } else if !server.running, let serverError = server.lastError {
            error = "Debug server: \(serverError)"
        }
        if lastError != error { lastError = error }

        if !failedClosed, !keepAlive.running, UIApplication.shared.applicationState != .active {
            keepAliveFailedInBackground()
        }
    }

    func setUIAutomationEnabled(_ newValue: Bool) {
        syncMain {
            UIAutomationSessionManager.shared.setAutomationEnabled(newValue)
            if uiAutomationEnabled != newValue {
                uiAutomationEnabled = newValue
            }
        }
    }

    func status() -> [String: Any] {
        syncMain {
            let keepAlive = KeepAliveManager.shared.snapshot()
            let server = USBDebugServer.shared.stateSnapshot()
            let state: String
            if !enabled {
                state = "stopped"
            } else if failedClosed {
                state = "failedClosed"
            } else if keepAlive.running {
                state = "running"
            } else {
                state = "starting"
            }
            var out: [String: Any] = [
                "enabled": enabled,
                "running": enabled && !failedClosed && keepAlive.running,
                "state": state,
                "failedClosed": failedClosed,
                "keepAliveHeldByDaemon": KeepAliveManager.shared.isHeld(by: Self.keepAliveOwner),
                "keepAliveRunning": keepAlive.running,
                "backgroundAudio": keepAlive.running,
                "debugServer": server.running,
                "debugServerStarting": server.starting,
                "debugServerOwnedByDaemon": server.daemonOwned,
                "debugServerError": server.lastError.map { $0 as Any } ?? NSNull(),
                "uiAutomation": uiAutomationEnabled,
                "uiAutomationEnabled": uiAutomationEnabled,
                "uiSession": UIAutomationSessionManager.shared.statusObject(),
            ]
            if let startedAt {
                out["startedAt"] = ISO8601DateFormatter().string(from: startedAt)
            }
            if let lastError {
                out["lastError"] = lastError
            }
            return out
        }
    }
}
