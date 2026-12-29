//
//  KeepAliveManager.swift
//  lara
//
//  Enhanced silent-audio keepalive (ported from Cyanide DSKeepAlive.m,
//  AGPL-3.0). lara also has a simple keepalive toggle in Settings; this
//  standalone controller adds interruption/route-change/mediaservices revive.
//

import Foundation
import AVFoundation
import UIKit
import Combine

final class KeepAliveManager: ObservableObject {
    static let shared = KeepAliveManager()
    static let enabledKey = "cyanideKeepAlive"

    @Published var running = false
    @Published var enabled = false
    @Published var lastMessage: String?

    private var player: AVAudioPlayer?
    private var observersInstalled = false
    private var externalOwners: Set<String> = []
    private let lock = NSRecursiveLock()
    // Lock-protected authoritative state; @Published mirrors are only written on main.
    private var runningState = false
    private var enabledState = false
    private var lastMessageState: String?

    private init() {
        enabledState = UserDefaults.standard.bool(forKey: Self.enabledKey)
        enabled = enabledState
    }

    private var shouldRunLocked: Bool {
        enabledState || !externalOwners.isEmpty
    }

    private var isPlaybackRunningLocked: Bool {
        runningState && player?.isPlaying == true
    }

    private func publishLocked() {
        let r = runningState
        let e = enabledState
        let m = lastMessageState
        let apply = { [weak self] in
            guard let self else { return }
            if self.running != r { self.running = r }
            if self.enabled != e { self.enabled = e }
            if self.lastMessage != m { self.lastMessage = m }
        }
        if Thread.isMainThread {
            apply()
        } else {
            DispatchQueue.main.async(execute: apply)
        }
    }

    private func setLastMessageLocked(_ message: String?) {
        lastMessageState = message
        publishLocked()
    }

    private func setRunningLocked(_ value: Bool) {
        runningState = value
        publishLocked()
    }

    /// Thread-safe snapshot for daemon/status code that runs off the main thread.
    /// `running` also verifies the AVAudioPlayer is actually playing, so a
    /// silently stopped/cancelled player cannot be reported as healthy.
    func snapshot() -> (enabled: Bool, running: Bool, lastMessage: String?) {
        lock.lock()
        defer { lock.unlock() }
        let live = isPlaybackRunningLocked
        if runningState != live {
            runningState = live
            publishLocked()
        }
        return (enabledState, live, lastMessageState)
    }

    /// Daemon-style ownership independent of the user's stored cyanideKeepAlive
    /// preference. Releasing a hold restores the user preference state instead
    /// of overwriting it.
    @discardableResult
    func acquire(owner: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        externalOwners.insert(owner)
        if isPlaybackRunningLocked { return true }
        if armLocked() {
            setRunningLocked(true)
            installObserversIfNeeded()
            setLastMessageLocked("Keep Alive running.")
            cyLog("[keepalive] acquired by \(owner)")
            return true
        }
        setRunningLocked(false)
        cyLog("[keepalive] acquire failed for \(owner)")
        return false
    }

    func release(owner: String) {
        lock.lock()
        defer { lock.unlock() }
        externalOwners.remove(owner)
        if !shouldRunLocked {
            stopLocked(reason: "released by \(owner)", logMessage: "Keep Alive disabled.")
            return
        }
        if isPlaybackRunningLocked { return }
        if armLocked() {
            setRunningLocked(true)
            installObserversIfNeeded()
        } else {
            setRunningLocked(false)
        }
    }

    func isHeld(by owner: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return externalOwners.contains(owner)
    }

    private func stopLocked(reason: String, logMessage: String) {
        let wasArmed = player != nil || runningState
        player?.stop()
        player = nil
        setRunningLocked(false)
        deactivateSession()
        if wasArmed {
            setLastMessageLocked(logMessage)
            cyLog("[keepalive] stopped (\(reason))")
        }
    }

    private func wavURL() -> URL {
        let fm = FileManager.default
        let dir = fm.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return dir.appendingPathComponent("lara_keepalive_silence.wav")
    }

    private func ensureWav(_ url: URL) -> Bool {
        if FileManager.default.fileExists(atPath: url.path) { return true }
        let sampleRate: UInt32 = 44100
        let channels: UInt16 = 1
        let bitsPerSample: UInt16 = 16
        let blockAlign: UInt16 = channels * (bitsPerSample / 8)
        let durationSeconds: UInt32 = 1
        let dataSize: UInt32 = sampleRate * durationSeconds * UInt32(blockAlign)
        let byteRate: UInt32 = sampleRate * UInt32(blockAlign)

        var wav = Data()
        func appendU16(_ v: UInt16) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { wav.append(contentsOf: $0) }
        }
        func appendU32(_ v: UInt32) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { wav.append(contentsOf: $0) }
        }
        wav.append("RIFF".data(using: .ascii)!)
        appendU32(36 + dataSize)
        wav.append("WAVE".data(using: .ascii)!)
        wav.append("fmt ".data(using: .ascii)!)
        appendU32(16)
        appendU16(1)
        appendU16(channels)
        appendU32(sampleRate)
        appendU32(byteRate)
        appendU16(blockAlign)
        appendU16(bitsPerSample)
        wav.append("data".data(using: .ascii)!)
        appendU32(dataSize)
        wav.append(Data(count: Int(dataSize)))
        do {
            try wav.write(to: url, options: .atomic)
            return true
        } catch {
            setLastMessageLocked("Could not create silent audio: \(error.localizedDescription)")
            cyLog("[keepalive] \(lastMessageState ?? "")")
            return false
        }
    }

    private func deactivateSession() {
        // Legacy Settings Keep Alive uses the same AVAudioSession; do not tear
        // it down while that independent player is still enabled.
        if UserDefaults.standard.bool(forKey: "keepAlive") { return }
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }

    private func armLocked() -> Bool {
        let session = AVAudioSession.sharedInstance()
        do {
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
        } catch {
            setLastMessageLocked("Audio session failed: \(error.localizedDescription)")
            cyLog("[keepalive] \(lastMessageState ?? "")")
            return false
        }
        if player == nil {
            let url = wavURL()
            guard ensureWav(url) else {
                deactivateSession()
                return false
            }
            do {
                let p = try AVAudioPlayer(contentsOf: url)
                p.numberOfLoops = -1
                p.volume = 0.0
                p.prepareToPlay()
                player = p
            } catch {
                setLastMessageLocked("Audio player failed: \(error.localizedDescription)")
                cyLog("[keepalive] \(lastMessageState ?? "")")
                deactivateSession()
                return false
            }
        }
        guard let player else { return false }
        if !player.isPlaying && !player.play() {
            setLastMessageLocked("Audio player refused to start.")
            cyLog("[keepalive] \(lastMessageState ?? "")")
            deactivateSession()
            return false
        }
        return true
    }

    private func revive(_ reason: String) {
        lock.lock()
        defer { lock.unlock() }
        guard shouldRunLocked else { return }
        if player?.isPlaying == true {
            if !runningState { setRunningLocked(true) }
            return
        }
        if armLocked() {
            setRunningLocked(true)
            setLastMessageLocked("Revived (\(reason)).")
            cyLog("[keepalive] revived (\(reason))")
        } else {
            setRunningLocked(false)
            cyLog("[keepalive] revive failed (\(reason))")
        }
    }

    private func rebuild(_ reason: String) {
        lock.lock()
        defer { lock.unlock() }
        guard shouldRunLocked else { return }
        player?.stop()
        player = nil
        if armLocked() {
            setRunningLocked(true)
            setLastMessageLocked("Rebuilt after \(reason).")
            cyLog("[keepalive] rebuilt after \(reason)")
        } else {
            setRunningLocked(false)
        }
    }

    private func installObserversIfNeeded() {
        guard !observersInstalled else { return }
        observersInstalled = true
        let nc = NotificationCenter.default
        nc.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: nil) { [weak self] note in
            guard let self else { return }
            guard let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  let type = AVAudioSession.InterruptionType(rawValue: raw) else { return }
            if type == .ended {
                self.revive("interruption ended")
            }
        }
        nc.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: nil) { [weak self] _ in
            self?.rebuild("mediaservices reset")
        }
        nc.addObserver(forName: AVAudioSession.routeChangeNotification, object: nil, queue: nil) { [weak self] note in
            guard let self else { return }
            guard let raw = note.userInfo?[AVAudioSessionRouteChangeReasonKey] as? UInt,
                  let reason = AVAudioSession.RouteChangeReason(rawValue: raw) else { return }
            if reason == .oldDeviceUnavailable || reason == .newDeviceAvailable || reason == .override {
                self.revive("route change")
            }
        }
        nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.revive("app became active")
        }
    }

    func apply(enabled newValue: Bool) {
        lock.lock()
        defer { lock.unlock() }
        enabledState = newValue
        UserDefaults.standard.set(newValue, forKey: Self.enabledKey)
        if !newValue {
            guard externalOwners.isEmpty else { publishLocked(); return }
            stopLocked(reason: "user disabled", logMessage: "Keep Alive disabled.")
            publishLocked()
            return
        }
        if isPlaybackRunningLocked {
            publishLocked()
            return
        }
        if armLocked() {
            setRunningLocked(true)
            installObserversIfNeeded()
            setLastMessageLocked("Keep Alive running.")
            cyLog("[keepalive] enabled")
        } else {
            setRunningLocked(false)
            enabledState = false
            UserDefaults.standard.set(false, forKey: Self.enabledKey)
        }
        publishLocked()
    }
}
