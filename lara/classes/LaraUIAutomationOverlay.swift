//
//  LaraUIAutomationOverlay.swift
//  lara-f2
//
//  SpringBoard-resident visual feedback for UI automation:
//  - a persistent top bar while a UI session is active, and
//  - transient action markers + a compact HUD for taps, swipes, buttons, etc.
//
//  All drawing is done in lara into transparent PNGs; SpringBoard only hosts
//  two non-interactive UIImageViews in a high-level overlay UIWindow. That
//  keeps the target-side RemoteCall work to a handful of main-thread messages
//  and avoids executing touch-frame drawing code in SpringBoard.
//

import Foundation
import UIKit

struct AutomationOverlayGeometry {
    let width: CGFloat
    let height: CGFloat
    let orientation: String

    init?(status: [String: Any]) {
        guard let geo = status["geometry"] as? [String: Any],
              (geo["valid"] as? Bool) == true,
              let w = (geo["screenWidth"] as? NSNumber)?.doubleValue,
              let h = (geo["screenHeight"] as? NSNumber)?.doubleValue,
              w > 0, h > 0 else { return nil }
        self.width = CGFloat(w)
        self.height = CGFloat(h)
        self.orientation = (geo["orientation"] as? String) ?? "portrait"
    }

    init(width: CGFloat, height: CGFloat, orientation: String = "portrait") {
        self.width = width
        self.height = height
        self.orientation = orientation
    }

    var isPortrait: Bool { height >= width }
    var topBarSize: CGSize {
        CGSize(width: min(max(width - 24, 140), 216), height: 30)
    }
    var topBarOrigin: CGPoint {
        let size = topBarSize
        let y: CGFloat
        if isPortrait {
            if height >= 800 { y = 58 } else if height >= 667 { y = 44 } else { y = 24 }
        } else {
            y = 8
        }
        return CGPoint(x: floor((width - size.width) / 2), y: y)
    }
    var hudBottomY: CGFloat {
        if isPortrait {
            return height - (height >= 750 ? 74 : 42)
        }
        return height - 36
    }
}

final class LaraUIAutomationOverlay {
    static let shared = LaraUIAutomationOverlay()

    private let lock = NSRecursiveLock()
    private var masterEnabled = true
    private var sessionActive = false
    private var sessionEnabled = false
    private var lastGeometry: AutomationOverlayGeometry?
    private var remotePid: Int32 = 0
    private var windowPtr: UInt64 = 0
    private var topViewPtr: UInt64 = 0
    private var actionViewPtr: UInt64 = 0
    private var topVisible = false
    private var actionVisible = false
    private var windowShown = false
    private var captureHideDepth = 0
    private var actionGeneration: UInt64 = 0
    private var lastError: String?

    private let renderScale: CGFloat = 2.0

    private init() {
        masterEnabled = LaraDaemon.isUIAutomationOverlayEnabled
    }

    // MARK: Public state changes

    private func preensureIfNeeded(requireActive: Bool) -> Bool {
        lock.lock()
        let want = masterEnabled && (!requireActive || (sessionActive && sessionEnabled))
        lock.unlock()
        guard want else { return false }
        return USBDebugServer.shared.ensureOverlaySpringBoardSession()
    }

    func setMasterEnabled(_ enabled: Bool) {
        if Thread.isMainThread {
            // Never block lara's main thread on RemoteCall polling; apply the
            // remote overlay update on a worker queue.
            DispatchQueue.global(qos: .utility).async { [weak self] in
                self?.setMasterEnabled(enabled)
            }
            return
        }
        if enabled {
            lock.lock()
            let shouldEnsure = sessionActive && sessionEnabled
            lock.unlock()
            if shouldEnsure { _ = USBDebugServer.shared.ensureOverlaySpringBoardSession() }
        }
        guard ch_remote_begin_operation() else {
            if !enabled {
                lock.lock()
                masterEnabled = false
                publish()
                lock.unlock()
            }
            return
        }
        defer { ch_remote_end_operation() }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            masterEnabled = enabled
            if !enabled {
                hideWindowLocked()
            } else if sessionActive && sessionEnabled, let geo = lastGeometry {
                _ = showTopBarLocked(geometry: geo)
            }
            publish()
        }
    }

    @discardableResult
    func beginSession(enabled: Bool, geometry: AutomationOverlayGeometry?, ttlSeconds: Double) -> [String: Any] {
        var preensureOK = true
        if enabled && masterEnabled {
            preensureOK = USBDebugServer.shared.ensureOverlaySpringBoardSession()
        }
        guard ch_remote_begin_operation() else {
            lock.lock()
            sessionActive = true
            sessionEnabled = false
            actionGeneration &+= 1
            lastError = "RemoteCall session is draining/unavailable"
            lock.unlock()
            return statusObject()
        }
        defer { ch_remote_end_operation() }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            sessionActive = true
            sessionEnabled = enabled && masterEnabled
            actionGeneration &+= 1
            lastError = nil
            if let geometry { lastGeometry = geometry }
            if sessionEnabled, let geo = geometry, preensureOK {
                _ = showTopBarLocked(geometry: geo)
                _ = showActionLocked(kind: "session",
                                     label: "UI AUTOMATION SESSION STARTED (\(Int(ttlSeconds))s)",
                                     provider: "",
                                     geometry: geo,
                                     x1: 0, y1: 0, x2: 0, y2: 0, duration: nil)
            } else {
                if sessionEnabled && !preensureOK {
                    lastError = "SpringBoard RemoteCall session unavailable for overlay"
                }
                hideWindowLocked()
            }
            publish()
        }
        return statusObject()
    }

    func endSession() {
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            if !sessionActive && !windowShown && !topVisible && !actionVisible && captureHideDepth == 0 {
                lastGeometry = nil
                return
            }
            sessionActive = false
            sessionEnabled = false
            actionGeneration &+= 1
            captureHideDepth = 0
            topVisible = false
            actionVisible = false
            hideWindowLocked()
            lastGeometry = nil
            publish()
        }
    }

    func setSessionEnabled(_ enabled: Bool, geometry: AutomationOverlayGeometry?) {
        if enabled { _ = preensureIfNeeded(requireActive: true) }
        guard ch_remote_begin_operation() else { return }
        defer { ch_remote_end_operation() }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            sessionEnabled = enabled && masterEnabled
            if let geometry { lastGeometry = geometry }
            if sessionEnabled, sessionActive, let geo = lastGeometry {
                _ = showTopBarLocked(geometry: geo)
            } else {
                hideWindowLocked()
            }
            publish()
        }
    }

    /// Show a transient action overlay. `label` is a safe description (never
    /// clipboard contents); provider is appended to the HUD when non-empty.
    @discardableResult
    func showAction(kind: String, label: String, provider: String,
                    geometry: AutomationOverlayGeometry,
                    x1: Double = 0, y1: Double = 0,
                    x2: Double = 0, y2: Double = 0,
                    duration: Double? = nil) -> Bool {
        lock.lock()
        let wants = sessionActive && sessionEnabled && masterEnabled && captureHideDepth == 0
        lock.unlock()
        guard wants else { return false }
        // Ensure the SpringBoard session outside the overlay lock so a slow
        // init cannot block teardown/status paths that need the overlay lock.
        guard preensureIfNeeded(requireActive: true) else { return false }
        guard ch_remote_begin_operation() else { return false }
        defer { ch_remote_end_operation() }
        return USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            guard sessionActive, sessionEnabled, masterEnabled, captureHideDepth == 0 else { return false }
            return showActionLocked(kind: kind, label: label, provider: provider,
                                    geometry: geometry, x1: x1, y1: y1, x2: x2, y2: y2,
                                    duration: duration)
        }
    }

    func clearAction() {
        guard ch_remote_begin_operation() else {
            USBDebugServer.shared.withRCOperationLock {
                lock.lock()
                actionGeneration &+= 1
                actionVisible = false
                lock.unlock()
            }
            return
        }
        defer { ch_remote_end_operation() }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            actionGeneration &+= 1
            hideActionViewLocked()
        }
    }

    /// Hide the whole overlay window during a clean screenshot. Returns true
    /// when this call hid it and the caller must call endScreenshotHide(true).
    func beginScreenshotHide(includeOverlay: Bool) -> Bool {
        return USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            if includeOverlay { return false }
            captureHideDepth += 1
            if windowShown { hideWindowLocked() }
            return true
        }
    }

    func endScreenshotHide(_ hid: Bool) {
        guard hid else { return }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            captureHideDepth = max(0, captureHideDepth - 1)
            guard !ch_remote_is_quiesced(),
                  captureHideDepth == 0, sessionActive, sessionEnabled, masterEnabled,
                  let geo = lastGeometry, isWindowReadyLocked(pid: remotePid) else { return }
            _ = showWindowLocked(geometry: geo)
            if topVisible { _ = ch_r_msg2_main(topViewPtr, "setHidden:", 0, 0, 0, 0) }
            if actionVisible { _ = ch_r_msg2_main(actionViewPtr, "setHidden:", 0, 0, 0, 0) }
        }
    }

    func statusObject() -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        return [
            "masterEnabled": masterEnabled,
            "sessionActive": sessionActive,
            "sessionEnabled": sessionEnabled,
            "effectiveEnabled": masterEnabled && sessionActive && sessionEnabled,
            "windowVisible": windowShown && captureHideDepth == 0,
            "topBarVisible": topVisible && windowPtr != 0,
            "actionVisible": actionVisible && actionViewPtr != 0,
            "capturedHidden": captureHideDepth > 0,
            "provider": "springboard_rc",
            "windowLevel": 1000001,
            "lastError": lastError.map { $0 as Any } ?? NSNull(),
            "note": "Overlay is rendered in lara and hosted by a non-interactive SpringBoard UIWindow while a UI automation session is active. Screenshots exclude it unless includeOverlay:true.",
        ]
    }

    // MARK: Internal overlay lifecycle

    private func publish() {
        // Kept separate so state mutations can call it without holding extra locks.
        // No Combine publisher is needed; status is read from RPCs on demand.
    }

    private func currentRemotePid() -> Int32 {
        guard let proc = ch_remote_get_session(),
              proc.isTargetAlive, !proc.isBroken, !ch_remote_session_is_broken() else { return 0 }
        return Int32(proc.pid)
    }

    private func remoteMatchesLocked(_ pid: Int32) -> Bool {
        return pid > 0 && currentRemotePid() == pid
    }

    private func dropWindowPointersLocked() {
        windowPtr = 0
        topViewPtr = 0
        actionViewPtr = 0
        topVisible = false
        actionVisible = false
        windowShown = false
        remotePid = 0
    }

    private func hideWindowLocked() {
        guard windowPtr != 0 else {
            windowShown = false
            return
        }
        guard !ch_remote_is_quiesced(), remoteMatchesLocked(remotePid) else {
            // Never message a stale/quiesced SpringBoard object.
            dropWindowPointersLocked()
            return
        }
        _ = ch_r_msg2_main(windowPtr, "setHidden:", 1, 0, 0, 0)
        windowShown = false
    }

    private func hideActionViewLocked() {
        guard actionViewPtr != 0 else {
            actionVisible = false
            return
        }
        guard !ch_remote_is_quiesced(), remoteMatchesLocked(remotePid) else {
            actionViewPtr = 0
            actionVisible = false
            return
        }
        _ = ch_r_msg2_main(actionViewPtr, "setHidden:", 1, 0, 0, 0)
        actionVisible = false
    }

    private func isWindowReadyLocked(pid: Int32) -> Bool {
        guard pid > 0, pid == remotePid, remoteMatchesLocked(pid),
              windowPtr != 0, topViewPtr != 0, actionViewPtr != 0 else { return false }
        return ch_r_responds(windowPtr, "setHidden:")
    }

    private func ensureWindowLocked(geometry: AutomationOverlayGeometry) -> Bool {
        // Callers pre-ensure the SpringBoard session outside the overlay lock.
        let pid = currentRemotePid()
        guard pid > 0 else {
            lastError = "SpringBoard RemoteCall session unavailable for overlay"
            return false
        }
        if pid != remotePid {
            // Old SpringBoard is gone; drop stale pointers without touching it.
            dropWindowPointersLocked()
            remotePid = pid
        }
        if isWindowReadyLocked(pid: pid) {
            lastGeometry = geometry
            updateFramesLocked(geometry: geometry)
            return true
        }
        windowPtr = 0
        topViewPtr = 0
        actionViewPtr = 0

        let appCls = ch_r_class("UIApplication")
        let app = appCls != 0 ? ch_r_msg2_main(appCls, "sharedApplication", 0, 0, 0, 0) : 0
        var scene: UInt64 = 0
        if app != 0 {
            let keyWin = ch_r_msg2_main(app, "keyWindow", 0, 0, 0, 0)
            if keyWin != 0 { scene = ch_r_msg2_main(keyWin, "windowScene", 0, 0, 0, 0) }
            if scene == 0 {
                let windows = ch_r_msg2_main(app, "windows", 0, 0, 0, 0)
                if windows != 0 {
                    let count = ch_r_msg2_main(windows, "count", 0, 0, 0, 0)
                    if count > 0 {
                        let anyWin = ch_r_msg2_main(windows, "objectAtIndex:", 0, 0, 0, 0)
                        if anyWin != 0 { scene = ch_r_msg2_main(anyWin, "windowScene", 0, 0, 0, 0) }
                    }
                }
            }
            if scene == 0 {
                let connected = ch_r_msg2_main(app, "connectedScenes", 0, 0, 0, 0)
                if connected != 0 {
                    let anyScene = ch_r_msg2_main(connected, "anyObject", 0, 0, 0, 0)
                    if anyScene != 0 { scene = anyScene }
                }
            }
        }
        if scene == 0 {
            let wsCls = ch_r_class("SBMainWorkspace")
            if wsCls != 0 {
                let ws = ch_r_msg2_main(wsCls, "sharedInstance", 0, 0, 0, 0)
                if ws != 0 {
                    for sel in ["mainWindowScene", "_mainWindowScene", "activeWindowScene"] {
                        let candidate = ch_r_msg2_main(ws, sel, 0, 0, 0, 0)
                        if candidate != 0 { scene = candidate; break }
                    }
                }
            }
        }
        if scene == 0 {
            let mgrCls = ch_r_class("SBWindowSceneManager")
            if mgrCls != 0 {
                let mgr = ch_r_msg2_main(mgrCls, "sharedInstance", 0, 0, 0, 0)
                if mgr != 0 {
                    for sel in ["mainWindowScene", "activeWindowScene", "_mainWindowScene"] {
                        let candidate = ch_r_msg2_main(mgr, sel, 0, 0, 0, 0)
                        if candidate != 0 { scene = candidate; break }
                    }
                }
            }
        }
        guard scene != 0 else {
            // While the lock screen owns the display there may be no scene
            // attached to SpringBoard's UIApplication yet. Defer creation and
            // retry on the next action instead of failing the automation call.
            lastError = "SpringBoard window scene unavailable (deferred)"
            return false
        }
        let winCls = ch_r_class("UIWindow")
        guard winCls != 0 else { lastError = "UIWindow class unavailable"; return false }
        let alloc = ch_r_msg2_main(winCls, "alloc", 0, 0, 0, 0)
        guard alloc != 0 else { lastError = "UIWindow alloc failed"; return false }
        let win = ch_r_msg2_main(alloc, "initWithWindowScene:", scene, 0, 0, 0)
        guard win != 0 else {
            _ = ch_r_msg2_main(alloc, "release", 0, 0, 0, 0)
            lastError = "UIWindow init failed"
            return false
        }

        var frame = CGRect(x: 0, y: 0, width: geometry.width, height: geometry.height)
        withUnsafePointer(to: &frame) { ptr in
            _ = ch_r_msg2_main_raw(win, "setFrame:", ptr, MemoryLayout<CGRect>.size, nil, 0, nil, 0, nil, 0)
        }
        var level: Double = 1_000_001.0
        withUnsafePointer(to: &level) { ptr in
            _ = ch_r_msg2_main_raw(win, "setWindowLevel:", ptr, MemoryLayout<Double>.size, nil, 0, nil, 0, nil, 0)
        }
        let uiColor = ch_r_class("UIColor")
        let clear = uiColor != 0 ? ch_r_msg2_main(uiColor, "clearColor", 0, 0, 0, 0) : 0
        if clear != 0 { _ = ch_r_msg2_main(win, "setBackgroundColor:", clear, 0, 0, 0) }
        _ = ch_r_msg2_main(win, "setOpaque:", 0, 0, 0, 0)
        _ = ch_r_msg2_main(win, "setUserInteractionEnabled:", 0, 0, 0, 0)
        _ = ch_r_msg2_main(win, "setHidden:", 1, 0, 0, 0)
        // +1 from initWithWindowScene: keeps the window alive for the lifetime
        // of this SpringBoard process (released only with the process).

        let imageViewCls = ch_r_class("UIImageView")
        guard imageViewCls != 0 else { lastError = "UIImageView class unavailable"; return false }
        func makeImageView() -> UInt64 {
            let a = ch_r_msg2_main(imageViewCls, "alloc", 0, 0, 0, 0)
            guard a != 0 else { return 0 }
            let v = ch_r_msg2_main(a, "init", 0, 0, 0, 0)
            guard v != 0 else { return 0 }
            _ = ch_r_msg2_main(v, "setContentMode:", 0, 0, 0, 0)
            _ = ch_r_msg2_main(v, "setUserInteractionEnabled:", 0, 0, 0, 0)
            if clear != 0 { _ = ch_r_msg2_main(v, "setBackgroundColor:", clear, 0, 0, 0) }
            _ = ch_r_msg2_main(v, "setHidden:", 1, 0, 0, 0)
            _ = ch_r_msg2_main(win, "addSubview:", v, 0, 0, 0)
            // addSubview: retained it; drop our +1 on the main thread.
            _ = ch_r_msg2_main(v, "release", 0, 0, 0, 0)
            return v
        }
        let top = makeImageView()
        let action = makeImageView()
        guard top != 0, action != 0 else {
            _ = ch_r_msg2_main(win, "setHidden:", 1, 0, 0, 0)
            _ = ch_r_msg2_main(win, "release", 0, 0, 0, 0)
            lastError = "overlay UIImageView creation failed"
            return false
        }
        windowPtr = win
        topViewPtr = top
        actionViewPtr = action
        remotePid = pid
        updateFramesLocked(geometry: geometry)
        return true
    }

    private func updateFramesLocked(geometry: AutomationOverlayGeometry) {
        guard windowPtr != 0, topViewPtr != 0, actionViewPtr != 0 else { return }
        var winFrame = CGRect(x: 0, y: 0, width: geometry.width, height: geometry.height)
        withUnsafePointer(to: &winFrame) { ptr in
            _ = ch_r_msg2_main_raw(windowPtr, "setFrame:", ptr, MemoryLayout<CGRect>.size, nil, 0, nil, 0, nil, 0)
        }
        let topSize = geometry.topBarSize
        let topOrigin = geometry.topBarOrigin
        var topFrame = CGRect(origin: topOrigin, size: topSize)
        withUnsafePointer(to: &topFrame) { ptr in
            _ = ch_r_msg2_main_raw(topViewPtr, "setFrame:", ptr, MemoryLayout<CGRect>.size, nil, 0, nil, 0, nil, 0)
        }
        var actionFrame = CGRect(x: 0, y: 0, width: geometry.width, height: geometry.height)
        withUnsafePointer(to: &actionFrame) { ptr in
            _ = ch_r_msg2_main_raw(actionViewPtr, "setFrame:", ptr, MemoryLayout<CGRect>.size, nil, 0, nil, 0, nil, 0)
        }
    }

    private func showWindowLocked(geometry: AutomationOverlayGeometry) -> Bool {
        guard windowPtr != 0 else { return false }
        lastGeometry = geometry
        updateFramesLocked(geometry: geometry)
        _ = ch_r_msg2_main(windowPtr, "setHidden:", 0, 0, 0, 0)
        windowShown = true
        return true
    }

    private func showTopBarLocked(geometry: AutomationOverlayGeometry) -> Bool {
        guard ensureWindowLocked(geometry: geometry), let data = renderTopBar(geometry: geometry) else { return false }
        let image = USBDebugServer.shared.automationOverlayCreateImage(data)
        guard image != 0 else {
            lastError = "SpringBoard could not create top bar image"
            return false
        }
        _ = ch_r_msg2_main(topViewPtr, "setImage:", image, 0, 0, 0)
        _ = ch_r_msg2_main(image, "release", 0, 0, 0, 0)
        _ = ch_r_msg2_main(topViewPtr, "setHidden:", 0, 0, 0, 0)
        topVisible = true
        _ = showWindowLocked(geometry: geometry)
        lastError = nil
        return true
    }

    private func showActionLocked(kind: String, label: String, provider: String,
                                  geometry: AutomationOverlayGeometry,
                                  x1: Double, y1: Double, x2: Double, y2: Double,
                                  duration: Double?) -> Bool {
        guard ensureWindowLocked(geometry: geometry),
              let data = renderAction(kind: kind, label: label, provider: provider,
                                      geometry: geometry, x1: x1, y1: y1, x2: x2, y2: y2,
                                      duration: duration) else { return false }
        let image = USBDebugServer.shared.automationOverlayCreateImage(data)
        guard image != 0 else {
            lastError = "SpringBoard could not create action overlay image"
            return false
        }
        actionGeneration &+= 1
        let generation = actionGeneration
        _ = ch_r_msg2_main(actionViewPtr, "setImage:", image, 0, 0, 0)
        _ = ch_r_msg2_main(image, "release", 0, 0, 0, 0)
        _ = ch_r_msg2_main(actionViewPtr, "setHidden:", 0, 0, 0, 0)
        actionVisible = true
        _ = showWindowLocked(geometry: geometry)
        lastError = nil
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.9) { [weak self] in
            self?.clearActionIfGeneration(generation)
        }
        return true
    }

    private func clearActionIfGeneration(_ generation: UInt64) {
        guard ch_remote_begin_operation() else { return }
        defer { ch_remote_end_operation() }
        USBDebugServer.shared.withRCOperationLock {
            lock.lock()
            defer { lock.unlock() }
            guard generation == actionGeneration, sessionActive else { return }
            if captureHideDepth == 0 {
                hideActionViewLocked()
            } else {
                actionVisible = true
            }
        }
    }

    // MARK: Rendering (in lara)

    private struct ActionStyle {
        let accent: UIColor
        let secondary: UIColor
    }

    private func style(for kind: String) -> ActionStyle {
        switch kind {
        case "tap", "doubleTap", "swipe":
            return ActionStyle(accent: UIColor(red: 0.15, green: 0.78, blue: 1.0, alpha: 1.0),
                               secondary: UIColor(red: 0.85, green: 0.97, blue: 1.0, alpha: 1.0))
        case "longPress":
            return ActionStyle(accent: UIColor(red: 1.0, green: 0.62, blue: 0.18, alpha: 1.0),
                               secondary: UIColor(red: 1.0, green: 0.90, blue: 0.75, alpha: 1.0))
        case "button":
            return ActionStyle(accent: UIColor(red: 1.0, green: 0.78, blue: 0.22, alpha: 1.0),
                               secondary: UIColor(red: 1.0, green: 0.95, blue: 0.82, alpha: 1.0))
        case "session":
            return ActionStyle(accent: UIColor(red: 0.98, green: 0.42, blue: 0.25, alpha: 1.0),
                               secondary: UIColor(red: 1.0, green: 0.88, blue: 0.82, alpha: 1.0))
        default:
            return ActionStyle(accent: UIColor(red: 0.62, green: 0.85, blue: 0.98, alpha: 1.0),
                               secondary: UIColor(red: 0.92, green: 0.96, blue: 1.0, alpha: 1.0))
        }
    }

    private func renderer(for size: CGSize) -> UIGraphicsImageRenderer {
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = renderScale
        fmt.opaque = false
        if #available(iOS 12.0, *) {
            fmt.preferredRange = .standard
        }
        return UIGraphicsImageRenderer(size: size, format: fmt)
    }

    private func renderTopBar(geometry: AutomationOverlayGeometry) -> Data? {
        let size = geometry.topBarSize
        let image = renderer(for: size).image { ctx in
            let cg = ctx.cgContext
            let bounds = CGRect(origin: .zero, size: size)
            let pill = UIBezierPath(roundedRect: bounds.insetBy(dx: 1, dy: 1), cornerRadius: (size.height - 2) / 2)
            UIColor(red: 0.06, green: 0.06, blue: 0.08, alpha: 0.88).setFill()
            pill.fill()
            UIColor(red: 1.0, green: 0.45, blue: 0.20, alpha: 0.95).setStroke()
            pill.lineWidth = 1.2
            pill.stroke()
            // Indicator dot
            let dotSize: CGFloat = 9
            let dotRect = CGRect(x: 13, y: (size.height - dotSize) / 2, width: dotSize, height: dotSize)
            UIColor(red: 1.0, green: 0.42, blue: 0.18, alpha: 1.0).setFill()
            UIBezierPath(ovalIn: dotRect).fill()
            // Pulse ring
            UIColor(red: 1.0, green: 0.55, blue: 0.30, alpha: 0.55).setStroke()
            let ring = UIBezierPath(ovalIn: dotRect.insetBy(dx: -2.5, dy: -2.5))
            ring.lineWidth = 1.0
            ring.stroke()
            // Text
            let text = "UI AUTOMATION ACTIVE" as NSString
            let attrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 11.0, weight: .semibold),
                .foregroundColor: UIColor.white,
            ]
            let tsize = text.size(withAttributes: attrs)
            text.draw(at: CGPoint(x: dotRect.maxX + 8,
                                  y: floor((size.height - tsize.height) / 2)),
                      withAttributes: attrs)
            _ = cg
        }
        return image.pngData()
    }

    private func drawHud(_ text: String, accent: UIColor, geometry: AutomationOverlayGeometry) {
        guard !text.isEmpty else { return }
        let widthLimit = geometry.width - 24
        let font = UIFont.systemFont(ofSize: 13.0, weight: .semibold)
        let attrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: UIColor.white,
        ]
        let ns = text as NSString
        let measured = ns.size(withAttributes: attrs)
        let w = min(widthLimit, max(80, measured.width + 28))
        let h: CGFloat = 28
        let x = floor((geometry.width - w) / 2)
        let y = geometry.hudBottomY
        let rect = CGRect(x: x, y: y, width: w, height: h)
        let bg = UIBezierPath(roundedRect: rect, cornerRadius: 12)
        UIColor(red: 0.04, green: 0.04, blue: 0.06, alpha: 0.80).setFill()
        bg.fill()
        accent.withAlphaComponent(0.75).setStroke()
        bg.lineWidth = 1.2
        bg.stroke()
        let style = NSMutableParagraphStyle()
        style.alignment = .center
        style.lineBreakMode = .byTruncatingTail
        let drawAttrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: UIColor.white,
            .paragraphStyle: style,
        ]
        let drawRect = CGRect(x: rect.minX + 12, y: rect.minY + floor((h - measured.height) / 2),
                              width: w - 24, height: measured.height)
        ns.draw(in: drawRect, withAttributes: drawAttrs)
    }

    private func drawButtonBadge(_ label: String, accent: UIColor, geometry: AutomationOverlayGeometry) {
        let text = label.uppercased() as NSString
        let font = UIFont.systemFont(ofSize: 15.0, weight: .heavy)
        let attrs: [NSAttributedString.Key: Any] = [.font: font]
        let measured = text.size(withAttributes: attrs)
        let w = max(88, measured.width + 34)
        let h: CGFloat = 32
        let x = floor((geometry.width - w) / 2)
        let y = geometry.topBarOrigin.y + geometry.topBarSize.height + 10
        let rect = CGRect(x: x, y: y, width: w, height: h)
        let pill = UIBezierPath(roundedRect: rect, cornerRadius: 12)
        UIColor(red: 0.07, green: 0.06, blue: 0.04, alpha: 0.90).setFill()
        pill.fill()
        accent.setStroke()
        pill.lineWidth = 2.0
        pill.stroke()
        let style = NSMutableParagraphStyle()
        style.alignment = .center
        let drawAttrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: accent,
            .paragraphStyle: style,
        ]
        text.draw(in: CGRect(x: rect.minX + 14, y: rect.minY + floor((h - measured.height) / 2),
                             width: w - 28, height: measured.height),
                  withAttributes: drawAttrs)
    }

    private func renderAction(kind: String, label: String, provider: String,
                              geometry: AutomationOverlayGeometry,
                              x1: Double, y1: Double, x2: Double, y2: Double,
                              duration: Double?) -> Data? {
        let size = CGSize(width: geometry.width, height: geometry.height)
        let st = style(for: kind)
        let accent = st.accent
        let displayLabel: String
        if provider.isEmpty { displayLabel = label }
        else { displayLabel = "\(label) · \(provider)" }
        let image = renderer(for: size).image { ctx in
            let cg = ctx.cgContext
            cg.setLineCap(.round)
            switch kind {
            case "tap":
                let p = CGPoint(x: CGFloat(x1), y: CGFloat(y1))
                let outer = CGRect(x: p.x - 24, y: p.y - 24, width: 48, height: 48)
                accent.withAlphaComponent(0.16).setFill()
                UIBezierPath(ovalIn: outer).fill()
                accent.setStroke()
                let ring = UIBezierPath(ovalIn: outer)
                ring.lineWidth = 2.5
                ring.stroke()
                accent.setFill()
                UIBezierPath(ovalIn: CGRect(x: p.x - 5.5, y: p.y - 5.5, width: 11, height: 11)).fill()
            case "doubleTap":
                let p = CGPoint(x: CGFloat(x1), y: CGFloat(y1))
                for (idx, radius) in [18.0, 30.0].enumerated() {
                    let rect = CGRect(x: p.x - radius, y: p.y - radius, width: radius * 2, height: radius * 2)
                    accent.withAlphaComponent(idx == 0 ? 0.18 : 0.10).setFill()
                    UIBezierPath(ovalIn: rect).fill()
                    accent.withAlphaComponent(idx == 0 ? 0.95 : 0.65).setStroke()
                    let ring = UIBezierPath(ovalIn: rect)
                    ring.lineWidth = idx == 0 ? 2.5 : 1.8
                    ring.stroke()
                }
                accent.setFill()
                UIBezierPath(ovalIn: CGRect(x: p.x - 5, y: p.y - 5, width: 10, height: 10)).fill()
            case "longPress":
                let p = CGPoint(x: CGFloat(x1), y: CGFloat(y1))
                let outerRect = CGRect(x: p.x - 30, y: p.y - 30, width: 60, height: 60)
                accent.withAlphaComponent(0.18).setFill()
                UIBezierPath(ovalIn: outerRect).fill()
                accent.setStroke()
                let ring = UIBezierPath(ovalIn: outerRect)
                ring.lineWidth = 3.0
                ring.stroke()
                accent.withAlphaComponent(0.7).setStroke()
                let inner = UIBezierPath(ovalIn: outerRect.insetBy(dx: 9, dy: 9))
                inner.lineWidth = 1.5
                inner.stroke()
                accent.setFill()
                UIBezierPath(ovalIn: CGRect(x: p.x - 6, y: p.y - 6, width: 12, height: 12)).fill()
            case "swipe":
                let p1 = CGPoint(x: CGFloat(x1), y: CGFloat(y1))
                let p2 = CGPoint(x: CGFloat(x2), y: CGFloat(y2))
                let line = UIBezierPath()
                line.move(to: p1)
                line.addLine(to: p2)
                accent.withAlphaComponent(0.28).setStroke()
                let under = line.copy() as! UIBezierPath
                under.lineWidth = 10
                under.stroke()
                accent.setStroke()
                line.lineWidth = 4.0
                line.stroke()
                // Arrowhead
                let dx = p2.x - p1.x
                let dy = p2.y - p1.y
                let len = max(1.0, sqrt(dx * dx + dy * dy))
                let ux = dx / len
                let uy = dy / len
                let headLen: CGFloat = min(18, len * 0.45)
                let wing: CGFloat = 8
                let tip = p2
                let base = CGPoint(x: p2.x - ux * headLen, y: p2.y - uy * headLen)
                let left = CGPoint(x: base.x - uy * wing, y: base.y + ux * wing)
                let right = CGPoint(x: base.x + uy * wing, y: base.y - ux * wing)
                accent.setFill()
                let head = UIBezierPath()
                head.move(to: tip)
                head.addLine(to: left)
                head.addLine(to: right)
                head.close()
                head.fill()
                accent.setFill()
                UIBezierPath(ovalIn: CGRect(x: p1.x - 5, y: p1.y - 5, width: 10, height: 10)).fill()
                UIColor.white.withAlphaComponent(0.9).setFill()
                UIBezierPath(ovalIn: CGRect(x: p2.x - 3.5, y: p2.y - 3.5, width: 7, height: 7)).fill()
            case "button":
                drawButtonBadge(label, accent: accent, geometry: geometry)
            default:
                break
            }
            drawHud(displayLabel, accent: accent, geometry: geometry)
        }
        return image.pngData()
    }
}
