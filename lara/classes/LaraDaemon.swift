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
    static let autoStartKey = "lara.daemon.autoStart"

    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: enabledKey)
    }

    static var isUIAutomationEnabled: Bool {
        UserDefaults.standard.bool(forKey: uiAutomationKey)
    }

    @Published private(set) var enabled = false
    @Published private(set) var running = false
    @Published private(set) var startedAt: Date?
    @Published private(set) var lastError: String?

    private var audioWasAlreadyEnabled = false
    private init() {
        enabled = UserDefaults.standard.bool(forKey: Self.enabledKey)
    }

    /// Called from App.init(); starts the daemon if it was left enabled.
    func startIfConfigured() {
        if UserDefaults.standard.bool(forKey: Self.enabledKey) {
            start()
        }
    }

    func setEnabled(_ newValue: Bool) {
        if newValue { start() } else { stop() }
    }

    func start() {
        enabled = true
        UserDefaults.standard.set(true, forKey: Self.enabledKey)
        lastError = nil
        if startedAt == nil { startedAt = Date() }

        let doStart = { [weak self] in
            guard let self else { return }
            // Keep the process alive in the background using the existing
            // silent-audio keepalive that also survives audio interruptions.
            self.audioWasAlreadyEnabled = KeepAliveManager.shared.enabled
            if !KeepAliveManager.shared.enabled {
                KeepAliveManager.shared.apply(enabled: true)
            }
            if !KeepAliveManager.shared.running {
                self.lastError = KeepAliveManager.shared.lastMessage ?? "KeepAlive audio did not start"
            }
            if !USBDebugServer.shared.isRunning {
                USBDebugServer.shared.start()
            }
            self.running = KeepAliveManager.shared.running || USBDebugServer.shared.isRunning
            print("[daemon] started running=\(self.running) keepalive=\(KeepAliveManager.shared.running) server=\(USBDebugServer.shared.isRunning)")
            fflush(stdout)
        }
        if Thread.isMainThread {
            doStart()
        } else {
            DispatchQueue.main.async(execute: doStart)
        }
    }

    func stop() {
        enabled = false
        UserDefaults.standard.set(false, forKey: Self.enabledKey)
        let doStop = { [weak self] in
            guard let self else { return }
            if !self.audioWasAlreadyEnabled && KeepAliveManager.shared.enabled {
                KeepAliveManager.shared.apply(enabled: false)
            }
            self.running = false
            self.startedAt = nil
            self.lastError = nil
            // Do not force-stop the debug server; it has its own setting.
            print("[daemon] stopped")
            fflush(stdout)
        }
        if Thread.isMainThread {
            doStop()
        } else {
            DispatchQueue.main.async(execute: doStop)
        }
    }

    func status() -> [String: Any] {
        var out: [String: Any] = [
            "enabled": enabled,
            "running": running,
            "backgroundAudio": KeepAliveManager.shared.running,
            "debugServer": USBDebugServer.shared.isRunning,
            "uiAutomation": Self.isUIAutomationEnabled,
            "autoStart": UserDefaults.standard.bool(forKey: Self.autoStartKey),
        ]
        if let startedAt {
            out["startedAt"] = ISO8601DateFormatter().string(from: startedAt)
        }
        if let lastError { out["lastError"] = lastError }
        return out
    }
}
