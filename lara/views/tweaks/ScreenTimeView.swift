import SwiftUI

struct ScreenTimeRestrictionItem: Identifiable {
    let identifier: String
    let type: String
    let payloadXML: String
    let payloadSize: Int
    let errorText: String?

    var id: String { "\(identifier)|\(type)" }
}

struct ScreenTimeEyeReliefItem: Identifiable {
    let entity: String
    let uniqueIdentifier: String
    var isEnabled: Bool

    var id: String { "\(entity)|\(uniqueIdentifier)" }
}

struct ScreenTimeView: View {
    @ObservedObject var mgr: laramgr
    @State private var items: [ScreenTimeRestrictionItem] = []
    @State private var eyeItems: [ScreenTimeEyeReliefItem] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var eyeErrorMessage: String?
    @State private var eyeBusyKey: String?
    @State private var hasLoaded = false

    private var isAvailable: Bool {
        mgr.dsready && mgr.sbProc != nil
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Label("EXPERIMENTAL", systemImage: "exclamationmark.triangle.fill")
                        .font(.headline)
                        .foregroundColor(.red)
                    Text("This editor modifies private Screen Time blueprint payloads and Eye Relief / Screen Distance settings through ScreenTimeAgent's private API. It can alter ANY restriction key, blueprint configuration, or eye-relief organization setting. Changes apply immediately and there is no validation. Incorrect edits can break Screen Time or system behavior. Old payloads are backed up in Documents/ScreenTimeBackups before saving.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            if !isAvailable {
                Section(header: HeaderLabel(text: "Unavailable", icon: "exclamationmark.triangle")) {
                    Text("Screen Time restriction editing is unavailable. Run Exploit and Initialize System, then initialize the SpringBoard RemoteCall session first.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            } else {
                Section(header: HeaderLabel(text: "Eye Relief / Screen Distance", icon: "eye")) {
                    Text("Toggles isEyeReliefEnabled on OrganizationSettings rows and applies the change through ScreenTimeAgent's Eye Relief state writer (ManagedSettings eyeRelief.forceScreenDistanceOn).")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let err = eyeErrorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if eyeItems.isEmpty && !isLoading && eyeErrorMessage == nil {
                        Text("No Eye Relief / Screen Distance settings rows returned.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    ForEach(eyeItems) { item in
                        Toggle(isOn: Binding(
                            get: {
                                self.eyeItems.first(where: { $0.id == item.id })?.isEnabled ?? false
                            },
                            set: { newValue in
                                self.setEyeRelief(item, enabled: newValue)
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.entity)
                                    .font(.system(.footnote, design: .monospaced))
                                Text(item.uniqueIdentifier.isEmpty ? "(no uniqueIdentifier)" : item.uniqueIdentifier)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                Text("isEyeReliefEnabled = \(item.isEnabled ? "true" : "false")")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .disabled(isLoading || eyeBusyKey != nil)
                    }
                    if let busy = eyeBusyKey {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Updating \(busy)…")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                }

                Section(header: HeaderLabel(text: "Blueprint Configurations", icon: "list.bullet.rectangle")) {
                    if let err = errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if isLoading {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Loading BlueprintConfiguration rows from ScreenTimeAgent…")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    Button {
                        load()
                    } label: {
                        Label("Reload Rows", systemImage: "arrow.clockwise")
                    }
                    .disabled(isLoading)

                    if items.isEmpty && !isLoading && errorMessage == nil {
                        Text("No BlueprintConfiguration rows returned.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }

                    ForEach(items) { item in
                        NavigationLink {
                            ScreenTimeRestrictionEditorView(mgr: mgr, item: item)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.identifier)
                                    .font(.system(.footnote, design: .monospaced))
                                    .foregroundColor(item.errorText == nil ? .primary : .orange)
                                Text(item.type.isEmpty ? "(unknown type)" : item.type)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                if let err = item.errorText {
                                    Text(err)
                                        .font(.caption2)
                                        .foregroundColor(.red)
                                } else if item.payloadSize > 0 {
                                    Text("\(item.payloadSize) bytes")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle(L("Screen Time (Experimental)"))
        .onAppear {
            if isAvailable && !hasLoaded {
                load()
            }
        }
        .onChange(of: isAvailable) { available in
            if available && !hasLoaded {
                load()
            }
        }
    }

    private func load() {
        guard isAvailable, let proc = mgr.sbProc else {
            errorMessage = "Screen Time editing is unavailable. Run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        isLoading = true
        errorMessage = nil
        eyeErrorMessage = nil
        hasLoaded = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let raw = screentime_restrictions_list(proc, &err)
            let rows = (raw as? [[String: Any]]) ?? []
            let mapped: [ScreenTimeRestrictionItem] = rows.compactMap { dict in
                let identifier = (dict["identifier"] as? String) ?? ""
                if identifier.isEmpty { return nil }
                let type = (dict["type"] as? String) ?? ""
                let xml = (dict["payloadXML"] as? String) ?? ""
                let size = (dict["payloadSize"] as? NSNumber)?.intValue ?? (dict["payloadSize"] as? Int) ?? 0
                let rowError = dict["error"] as? String
                return ScreenTimeRestrictionItem(identifier: identifier,
                                                 type: type,
                                                 payloadXML: xml,
                                                 payloadSize: size,
                                                 errorText: rowError)
            }.sorted {
                if $0.identifier == $1.identifier {
                    return $0.type < $1.type
                }
                return $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending
            }

            var eyeErr: NSError?
            let eyeRaw = screentime_eye_relief_list(proc, &eyeErr)
            let eyeRows = (eyeRaw as? [[String: Any]]) ?? []
            let mappedEye: [ScreenTimeEyeReliefItem] = eyeRows.compactMap { dict in
                let entity = (dict["entity"] as? String) ?? ""
                if entity.isEmpty { return nil }
                let uid = (dict["uniqueIdentifier"] as? String) ?? ""
                let enabled = (dict["isEyeReliefEnabled"] as? NSNumber)?.boolValue ?? (dict["isEyeReliefEnabled"] as? Bool) ?? false
                return ScreenTimeEyeReliefItem(entity: entity,
                                               uniqueIdentifier: uid,
                                               isEnabled: enabled)
            }.sorted {
                if $0.entity == $1.entity {
                    return $0.uniqueIdentifier < $1.uniqueIdentifier
                }
                return $0.entity < $1.entity
            }

            DispatchQueue.main.async {
                self.items = mapped
                self.eyeItems = mappedEye
                self.isLoading = false
                if let e = err {
                    self.errorMessage = e.localizedDescription
                }
                if let e = eyeErr {
                    self.eyeErrorMessage = e.localizedDescription
                }
            }
        }
    }

    private func setEyeRelief(_ item: ScreenTimeEyeReliefItem, enabled: Bool) {
        guard isAvailable, let proc = mgr.sbProc else {
            eyeErrorMessage = "Screen Time editing is unavailable. Run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        eyeErrorMessage = nil
        eyeBusyKey = item.id
        let entity = item.entity
        let uid = item.uniqueIdentifier
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let ok = screentime_eye_relief_set(proc, entity, uid, enabled, &err)
            DispatchQueue.main.async {
                self.eyeBusyKey = nil
                if ok {
                    if let idx = self.eyeItems.firstIndex(where: { $0.id == item.id }) {
                        self.eyeItems[idx].isEnabled = enabled
                    }
                } else {
                    self.eyeErrorMessage = err?.localizedDescription ?? "Failed to update eye-relief setting"
                }
            }
        }
    }
}

struct ScreenTimeRestrictionEditorView: View {
    @ObservedObject var mgr: laramgr
    let identifier: String
    let type: String
    @State private var payloadXML: String
    @State private var originalXML: String
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var successMessage: String?

    init(mgr: laramgr, item: ScreenTimeRestrictionItem) {
        self.mgr = mgr
        self.identifier = item.identifier
        self.type = item.type
        _payloadXML = State(initialValue: item.payloadXML)
        _originalXML = State(initialValue: item.payloadXML)
        _errorMessage = State(initialValue: item.errorText)
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text(identifier)
                        .font(.system(.footnote, design: .monospaced))
                    if !type.isEmpty {
                        Text(type)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Text("Editing the Payload plist directly. Any key or value type can be changed; there is no validation and the change applies immediately on Save.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            Section(header: HeaderLabel(text: "Payload (XML plist)", icon: "doc.text")) {
                if let err = errorMessage {
                    Text(err)
                        .font(.footnote)
                        .foregroundColor(.red)
                }
                if let ok = successMessage {
                    Text(ok)
                        .font(.footnote)
                        .foregroundColor(.green)
                }
                TextEditor(text: $payloadXML)
                    .font(.system(.footnote, design: .monospaced))
                    .autocorrectionDisabled(true)
                    .textInputAutocapitalization(.never)
                    .frame(minHeight: 360)
                    .disabled(isWorking)
                if payloadXML != originalXML {
                    Text("Unsaved changes")
                        .font(.caption)
                        .foregroundColor(.orange)
                }
            }

            Section {
                Button {
                    save()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Working…")
                        }
                    } else {
                        Label("Save Payload", systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isWorking)

                Button {
                    reload()
                } label: {
                    Label("Reload from ScreenTimeAgent", systemImage: "arrow.clockwise")
                }
                .disabled(isWorking)
            } footer: {
                Text("Save parses the XML plist, replaces the row's Payload, recomputes ServerHash = SHA-1 of the sorted-key XML plist, saves through ScreenTimeAgent, and verifies the refetched bytes.")
            }
        }
        .navigationTitle(L("Edit Payload"))
    }

    private func save() {
        errorMessage = nil
        successMessage = nil
        guard mgr.dsready, let proc = mgr.sbProc else {
            errorMessage = "Unavailable: run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        let xml = payloadXML
        let targetIdentifier = identifier
        isWorking = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let ok = screentime_restrictions_save(proc, targetIdentifier, xml, &err)
            DispatchQueue.main.async {
                self.isWorking = false
                if ok {
                    self.originalXML = xml
                    self.successMessage = "Saved and verified. Changes are already active."
                } else {
                    self.errorMessage = err?.localizedDescription ?? "Save failed (no error message)"
                }
            }
        }
    }

    private func reload() {
        errorMessage = nil
        successMessage = nil
        guard mgr.dsready, let proc = mgr.sbProc else {
            errorMessage = "Unavailable: run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        let targetIdentifier = identifier
        isWorking = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let raw = screentime_restrictions_list(proc, &err)
            let rows = (raw as? [[String: Any]]) ?? []
            DispatchQueue.main.async {
                self.isWorking = false
                if let e = err {
                    self.errorMessage = e.localizedDescription
                    return
                }
                guard let row = rows.first(where: { ($0["identifier"] as? String) == targetIdentifier }) else {
                    self.errorMessage = "Row not found in ScreenTimeAgent: \(targetIdentifier)"
                    return
                }
                let xml = (row["payloadXML"] as? String) ?? ""
                if xml.isEmpty, let rowError = row["error"] as? String {
                    self.errorMessage = rowError
                } else {
                    self.errorMessage = nil
                }
                self.payloadXML = xml
                self.originalXML = xml
                self.successMessage = "Reloaded payload from ScreenTimeAgent."
            }
        }
    }
}
