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
    @AppStorage("lara.usbdebug.enabled") private var enabled: Bool = false
    @AppStorage("lara.usbdebug.port") private var port: Int = Int(USBDebugServer.defaultPort)
    @AppStorage("lara.usbdebug.lan") private var allowLAN: Bool = false
    @AppStorage("lara.usbdebug.mutateAllowed") private var allowDangerousWrites: Bool = false
    @AppStorage(LaraDaemon.uiAutomationKey) private var allowUIAutomation: Bool = false
    @State private var token: String = USBDebugServer.currentToken()
    @State private var copied: Bool = false

    var body: some View {
        List {
            Section(
                header: HeaderLabel(text: "USB / Remote Debug", icon: "terminal"),
                footer: Text("Binds an authenticated HTTP control server to 127.0.0.1. Connect over USB with `iproxy 4712 4712`. Requires Run Exploit + Initialize System before reading or writing system paths.")
            ) {
                Toggle("Enable Debug Server", isOn: $enabled)
                    .onChange(of: enabled) { newValue in
                        if newValue { server.start() } else { server.stop() }
                    }

                HStack {
                    Text("Status")
                    Spacer()
                    Text(server.isRunning ? "Running" : "Stopped")
                        .monospaced()
                        .foregroundColor(server.isRunning ? .green : .secondary)
                }

                HStack {
                    Text("Port")
                    Spacer()
                    TextField("4712", value: $port, formatter: NumberFormatter())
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
                footer: Text("Keeps the debug server and RemoteCall state alive while lara is backgrounded using the silent-audio Keep Alive loop. Experimental: force-quitting lara while a session is active can leave SpringBoard/kernel state wedged. The daemon is in-process only and is not auto-started after a reboot.")
            ) {
                Toggle("Persistent Background Daemon", isOn: Binding(
                    get: { daemon.enabled },
                    set: { daemon.setEnabled($0) }
                ))

                HStack {
                    Text("Daemon")
                    Spacer()
                    Text(daemon.running ? "Running" : (daemon.enabled ? "Starting" : "Stopped"))
                        .monospaced()
                        .foregroundColor(daemon.running ? .green : .secondary)
                }

                Toggle("Allow UI Automation RPC", isOn: $allowUIAutomation)
                    .foregroundColor(allowUIAutomation ? .orange : .primary)

                if let err = daemon.lastError {
                    Text("Daemon error: \(err)")
                        .foregroundColor(.red)
                        .font(.caption)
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
                Text("This bridge can overwrite system files through kernel VFS primitives. A wrong path, key, or truncated payload can boot-loop the device or destroy data. Writes are OFF by default; even when enabled, every mutating request is preview-only and requires a second exact-payload confirmation within 120 seconds. Use only on a device you own, verify previews, and keep backups.")
                    .font(.footnote)
                    .foregroundColor(.red)
            }

            Section(header: HeaderLabel(text: "Host Setup", icon: "laptopcomputer"),
                    footer: Text("On your computer: iproxy 4712 4712, then python3 lara_usb.py --token <TOKEN> status")) {
                Text("iproxy 4712 4712").font(.system(.caption, design: .monospaced))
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
