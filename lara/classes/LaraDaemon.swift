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

    @Published private(set) var enabled = false
    @Published private(set) var uiAutomationEnabled = false
    @Published private(set) var running = false
    @Published private(set) var startedAt: Date?
    @Published private(set) var lastError: String?

    private var cancellables = Set<AnyCancellable>()
    private var observers: [NSObjectProtocol] = []
    private var failClosedTeardownInFlight = false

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

        let token = NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleForeground()
        }
        observers.append(token)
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
        var teardownTask = UIBackgroundTaskIdentifier.invalid
        syncMain {
            let wasEnabled = enabled || KeepAliveManager.shared.isHeld(by: Self.keepAliveOwner)
            UserDefaults.standard.set(false, forKey: Self.enabledKey)
            enabled = false
            let background = UIApplication.shared.applicationState != .active
            if wasEnabled && background {
                teardownTask = UIApplication.shared.beginBackgroundTask(
                    withName: "lara-daemon-stop-teardown",
                    expirationHandler: {
                        if teardownTask != .invalid {
                            UIApplication.shared.endBackgroundTask(teardownTask)
                            teardownTask = .invalid
                        }
                    })
            }
            KeepAliveManager.shared.release(owner: Self.keepAliveOwner)
            USBDebugServer.shared.stop(owner: Self.serverOwner)
            if wasEnabled {
                UIAutomationSessionManager.shared.endAll(reason: "daemon stopped")
            }
            running = false
            startedAt = nil
            lastError = nil
            failClosedTeardownInFlight = false
            needBackgroundTeardown = wasEnabled && background
            print("[daemon] stopped backgroundTeardown=\(needBackgroundTeardown)")
            fflush(stdout)
        }
        if needBackgroundTeardown {
            runBackgroundTeardown(existingTask: teardownTask)
        }
    }

    /// True only when daemon mode is enabled AND the background audio keepalive
    /// is actually running. Used to decide whether background teardown can be
    /// safely suppressed without leaving live RemoteCall/carrier state behind.
    var isKeepingProcessAlive: Bool {
        syncMain {
            guard enabled else { return false }
            return KeepAliveManager.shared.snapshot().running
        }
    }

    /// Called from background lifecycle handling. If enabled but KeepAlive died,
    /// attempt to re-arm once; only suppress teardown if it is actually running.
    func shouldSuppressBackgroundTeardown() -> Bool {
        syncMain {
            guard enabled else { return false }
            let snap = KeepAliveManager.shared.snapshot()
            if snap.running { return true }
            print("[daemon] keepalive not running on background; retrying arm before teardown")
            fflush(stdout)
            _ = KeepAliveManager.shared.acquire(owner: Self.keepAliveOwner)
            recomputeStatusOnMain()
            return KeepAliveManager.shared.snapshot().running
        }
    }

    private func runBackgroundTeardown(existingTask: UIBackgroundTaskIdentifier = .invalid,
                                       completion: (() -> Void)? = nil) {
        let work = {
            var bgTask = existingTask
            if bgTask == .invalid {
                bgTask = UIApplication.shared.beginBackgroundTask(
                    withName: "lara-daemon-stop-teardown",
                    expirationHandler: {
                        if bgTask != .invalid {
                            UIApplication.shared.endBackgroundTask(bgTask)
                            bgTask = .invalid
                        }
                    })
            }
            USBDebugServer.shared.destroyDaemonSessionsNow()
            globallogger.stopcapture()
            laramgr.shared.suspendForBackground {
                if bgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(bgTask)
                    bgTask = .invalid
                }
                completion?()
            }
        }
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    private func keepAliveFailedInBackground() {
        guard !failClosedTeardownInFlight else { return }
        failClosedTeardownInFlight = true
        print("[daemon] keepalive stopped while backgrounded; failing closed and tearing down RemoteCall/carrier")
        fflush(stdout)
        UIAutomationSessionManager.shared.endAll(reason: "keepalive failed")
        USBDebugServer.shared.stop(owner: Self.serverOwner)
        runBackgroundTeardown { [weak self] in
            self?.failClosedTeardownInFlight = false
        }
    }

    private func handleForeground() {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.handleForeground() }
            return
        }
        guard enabled else { return }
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
        let liveRunning = keepAlive.running
        if running != liveRunning { running = liveRunning }

        var error: String?
        if !keepAlive.running {
            error = keepAlive.lastMessage ?? "KeepAlive audio did not start"
        } else if !server.running, let serverError = server.lastError {
            error = "Debug server: \(serverError)"
        }
        if lastError != error { lastError = error }

        if !keepAlive.running, UIApplication.shared.applicationState == .background {
            keepAliveFailedInBackground()
        }
    }

    func setUIAutomationEnabled(_ newValue: Bool) {
        syncMain {
            UserDefaults.standard.set(newValue, forKey: Self.uiAutomationKey)
            if uiAutomationEnabled != newValue {
                uiAutomationEnabled = newValue
            }
            if !newValue {
                UIAutomationSessionManager.shared.endAll(reason: "UI automation disabled")
            }
        }
    }

    func status() -> [String: Any] {
        syncMain {
            let keepAlive = KeepAliveManager.shared.snapshot()
            let server = USBDebugServer.shared.stateSnapshot()
            var out: [String: Any] = [
                "enabled": enabled,
                "running": enabled && keepAlive.running,
                "keepAliveHeldByDaemon": KeepAliveManager.shared.isHeld(by: Self.keepAliveOwner),
                "keepAliveRunning": keepAlive.running,
                "backgroundAudio": keepAlive.running,
                "debugServer": server.running,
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
