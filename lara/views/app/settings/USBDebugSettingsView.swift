//
//  USBDebugSettingsView.swift
//  lara-f2
//
//  UI for the authenticated localhost HTTP debug bridge.
//

import SwiftUI

struct USBDebugSettingsView: View {
    @StateObject private var server = USBDebugServer.shared
    @ObservedObject private var daemon = LaraDaemon.shared
    @ObservedObject private var uiSession = UIAutomationSessionManager.shared
    @AppStorage(USBDebugDefaults.enabledKey) private var enabled: Bool = false
    @AppStorage(USBDebugDefaults.portKey) private var port: Int = Int(USBDebugDefaults.port)
    @AppStorage(USBDebugDefaults.lanKey) private var allowLAN: Bool = false
    @AppStorage(USBDebugDefaults.mutateKey) private var allowDangerousWrites: Bool = false
    @State private var token: String = USBDebugServer.currentToken()
    @State private var copied: Bool = false

    private var daemonStatusText: String {
        if daemon.lastError != nil {
            return daemon.running ? "Running (error)" : (daemon.enabled ? "Error" : "Stopped")
        }
        if daemon.running { return "Running" }
        if daemon.enabled { return "Starting" }
        return "Stopped"
    }

    private var daemonStatusColor: Color {
        if daemon.lastError != nil { return .red }
        if daemon.running { return .green }
        return .secondary
    }

    private var uiSessionStatusText: String {
        guard uiSession.hasActiveSession else { return "Idle" }
        if let expires = uiSession.sessionExpiresAt {
            let formatter = DateFormatter()
            formatter.timeStyle = .medium
            formatter.dateStyle = .none
            return "Active until \(formatter.string(from: expires))"
        }
        return "Active"
    }

    var body: some View {
        List {
            Section(
                header: HeaderLabel(text: "USB / Remote Debug", icon: "terminal"),
                footer: Text("Binds an authenticated HTTP control server to 127.0.0.1. Connect over USB with `iproxy \(USBDebugDefaults.port) \(USBDebugDefaults.port)`. Requires Run Exploit + Initialize System before reading or writing system paths.")
            ) {
                Toggle("Enable Debug Server", isOn: $enabled)
                    .onChange(of: enabled) { newValue in
                        if newValue { server.start() } else { server.stop() }
                    }

                HStack {
                    Text("Status")
                    Spacer()
                    Text(server.isRunning ? (server.isDaemonOwned ? "Running (daemon)" : "Running") : "Stopped")
                        .monospaced()
                        .foregroundColor(server.isRunning ? .green : .secondary)
                }

                HStack {
                    Text("Port")
                    Spacer()
                    TextField("\(USBDebugDefaults.port)", value: $port, formatter: NumberFormatter())
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 90)
                }

                Toggle("Allow LAN binding (0.0.0.0)", isOn: $allowLAN)
                    .foregroundColor(allowLAN ? .orange : .primary)

                Toggle("Allow Dangerous Writes", isOn: $allowDangerousWrites)
                    .foregroundColor(allowDangerousWrites ? .red : .primary)

                if let err = server.lastError {
                    Text("Error: \(err)").foregroundColor(.red).font(.caption)
                }
            }

            Section(
                header: HeaderLabel(text: "Daemon Mode", icon: "gearshape.2"),
                footer: Text("Keeps the debug server and RemoteCall state alive while lara is backgrounded using the silent-audio Keep Alive loop (the daemon owns an internal hold without changing your stored Keep Alive toggle). While enabled it also keeps/owns the debug server listener and only suppresses background teardown if KeepAlive audio is actually running. Experimental: force-quitting lara while a session is active can leave SpringBoard/kernel state wedged. Stop the daemon before closing lara. The daemon is in-process only and is not auto-started after reboot; the -daemon launch argument enables it for that launch only.")
            ) {
                Toggle("Persistent Background Daemon", isOn: Binding(
                    get: { daemon.enabled },
                    set: { daemon.setEnabled($0) }
                ))

                HStack {
                    Text("Daemon")
                    Spacer()
                    Text(daemonStatusText)
                        .monospaced()
                        .foregroundColor(daemonStatusColor)
                }

                if let err = daemon.lastError {
                    Text("Daemon error: \(err)")
                        .foregroundColor(.red)
                        .font(.caption)
                }

                Toggle("Allow UI Automation RPC", isOn: Binding(
                    get: { daemon.uiAutomationEnabled },
                    set: { daemon.setUIAutomationEnabled($0) }
                ))
                .foregroundColor(daemon.uiAutomationEnabled ? .orange : .primary)

                Text("Sensitive: allows token-authenticated RPC to inject touches/keys, read/write the clipboard, launch apps, and open URLs. Mutating ui.*/app.* calls and ui.getClipboard require an active lease session (ui.session.begin) with sessionId/session; invalid or expired sessions return -32003.")
                    .font(.caption2)
                    .foregroundColor(daemon.uiAutomationEnabled ? .orange : .secondary)

                HStack {
                    Text("UI Session")
                    Spacer()
                    Text(uiSessionStatusText)
                        .monospaced()
                        .foregroundColor(uiSession.hasActiveSession ? .green : .secondary)
                }

                Text("Sessions are leases: default 60s (10–300s), each accepted UI/app request refreshes the lease, and an idle server-side timer ends the session automatically. While active, SpringBoard SBDisableIdleSleep and SBDisableAutoDim are saved/restored so the screen stays awake and dimming is disabled; respring may be needed for immediate effect. HID injection also requires the com.apple.private.hid.client.event-dispatch entitlement; iOS may restrict background pasteboard reads/writes.")
                    .font(.caption2)
                    .foregroundColor(.secondary)

                if let err = uiSession.screenPowerError {
                    Text("Screen-awake prefs: \(err)")
                        .foregroundColor(.red)
                        .font(.caption2)
                }

                Text("POST /v1/rpc · GET /v1/capabilities · GET /v1/status")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundColor(.secondary)
            }

            Section(header: HeaderLabel(text: "Auth Token", icon: "key"),
                    footer: Text("Send this value in the X-Lara-Token header. Regenerating invalidates existing clients.")) {
                HStack {
                    Text(token)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(2)
                    Spacer()
                    Button("Copy") {
                        UIPasteboard.general.string = token
                        copied = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                    }
                }
                Button("Regenerate Token") {
                    token = USBDebugServer.regenerateToken()
                }
                .foregroundColor(.orange)
                if copied { Text("Copied").font(.caption2).foregroundColor(.green) }
            }

            Section(header: HeaderLabel(text: "DANGER — Read Before Use", icon: "exclamationmark.triangle.fill")) {
                Text("This bridge can overwrite system files through kernel VFS primitives and can inject UI input, modify the clipboard, launch apps, and change SpringBoard screen-sleep preferences. A wrong path, key, or truncated payload can boot-loop the device or destroy data. Writes are OFF by default; even when enabled, every mutating HTTP endpoint is preview-only and requires a second exact-payload confirmation within 120 seconds. RPC daemon.enable/daemon.disable require Allow Dangerous Writes; UI/app RPC methods require Allow UI Automation RPC plus an active expiring UI session. Use only on a device you own, verify previews, and keep backups.")
                    .font(.footnote)
                    .foregroundColor(.red)
            }

            Section(header: HeaderLabel(text: "Host Setup", icon: "laptopcomputer"),
                    footer: Text("On your computer: iproxy \(USBDebugDefaults.port) \(USBDebugDefaults.port), then python3 lara_usb.py --token <TOKEN> status")) {
                Text("iproxy \(USBDebugDefaults.port) \(USBDebugDefaults.port)").font(.system(.caption, design: .monospaced))
                Text("python3 lara_usb.py --token \(token) status")
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
            }
        }
        .navigationTitle("USB / Remote Debug")
        .onAppear {
            token = USBDebugServer.currentToken()
            if enabled { server.start() }
        }
    }
}
