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

struct ScreenTimeAlwaysAllowedItem: Identifiable {
    let identifier: String
    let type: String
    let dsid: String
    var apps: [String]
    let exemptApps: [String]
    let mode: String
    let errorText: String?

    var id: String { identifier }
}

struct ScreenTimeDowntimeDay: Identifiable {
    let day: Int
    let active: Bool
    let startHour: Int
    let startMinute: Int
    let endHour: Int
    let endMinute: Int

    var id: Int { day }
}

struct ScreenTimeDowntimeInfo {
    var identifier: String
    var type: String
    var dsid: String
    var enabled: Bool
    var schedulePresent: Bool
    var calendarIdentifier: String
    var days: [ScreenTimeDowntimeDay]
    var activeDays: [Int]
    var hasScheduleTimes: Bool
    var mixedSchedule: Bool
    var startHour: Int
    var startMinute: Int
    var endHour: Int
    var endMinute: Int
    var policyIdentifier: String
    var policyMode: String
    var policyAvailable: Bool
}

private let screenTimeWeekdayNames = [
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
]

private func screenTimeString(_ value: Any?) -> String {
    (value as? String) ?? ""
}

private func screenTimeBool(_ value: Any?) -> Bool {
    if let number = value as? NSNumber { return number.boolValue }
    if let bool = value as? Bool { return bool }
    return false
}

private func screenTimeInt(_ value: Any?) -> Int {
    if let number = value as? NSNumber { return number.intValue }
    if let int = value as? Int { return int }
    return 0
}

private func screenTimeStringArray(_ value: Any?) -> [String] {
    if let strings = value as? [String] { return strings }
    if let raw = value as? [Any] { return raw.compactMap { $0 as? String } }
    return []
}

private func screenTimeTimeString(hour: Int, minute: Int) -> String {
    String(format: "%02d:%02d", hour, minute)
}

private func screenTimeWeekdayLabel(_ day: Int) -> String {
    if day >= 0 && day < screenTimeWeekdayNames.count {
        return screenTimeWeekdayNames[day]
    }
    return "Day \(day)"
}

private func screenTimeWeekdaySummary(_ days: [Int]) -> String {
    let sorted = Array(Set(days)).sorted()
    if sorted.isEmpty { return "none" }
    if sorted.count == 7 { return "every day" }
    return sorted.map { screenTimeWeekdayLabel($0) }.joined(separator: ", ")
}

private func parseAlwaysAllowedItem(_ dict: [String: Any]) -> ScreenTimeAlwaysAllowedItem? {
    let identifier = screenTimeString(dict["identifier"])
    if identifier.isEmpty { return nil }
    return ScreenTimeAlwaysAllowedItem(
        identifier: identifier,
        type: screenTimeString(dict["type"]),
        dsid: screenTimeString(dict["dsid"]),
        apps: screenTimeStringArray(dict["apps"]),
        exemptApps: screenTimeStringArray(dict["exemptApps"]),
        mode: screenTimeString(dict["mode"]),
        errorText: dict["error"] as? String
    )
}

private func parseDowntimeInfo(_ dict: [String: Any]) -> ScreenTimeDowntimeInfo? {
    let identifier = screenTimeString(dict["identifier"])
    if identifier.isEmpty { return nil }
    var days: [ScreenTimeDowntimeDay] = []
    if let rawDays = dict["days"] as? [[String: Any]] {
        days = rawDays.map { entry in
            ScreenTimeDowntimeDay(
                day: screenTimeInt(entry["day"]),
                active: screenTimeBool(entry["active"]),
                startHour: screenTimeInt(entry["startHour"]),
                startMinute: screenTimeInt(entry["startMinute"]),
                endHour: screenTimeInt(entry["endHour"]),
                endMinute: screenTimeInt(entry["endMinute"])
            )
        }.sorted { $0.day < $1.day }
    }
    let activeDays: [Int]
    if let numbers = dict["activeDays"] as? [NSNumber] {
        activeDays = numbers.map { $0.intValue }
    } else if let raw = dict["activeDays"] as? [Any] {
        activeDays = raw.compactMap { ($0 as? NSNumber)?.intValue }
    } else {
        activeDays = []
    }
    return ScreenTimeDowntimeInfo(
        identifier: identifier,
        type: screenTimeString(dict["type"]),
        dsid: screenTimeString(dict["dsid"]),
        enabled: screenTimeBool(dict["enabled"]),
        schedulePresent: screenTimeBool(dict["schedulePresent"]),
        calendarIdentifier: screenTimeString(dict["calendarIdentifier"]),
        days: days,
        activeDays: activeDays,
        hasScheduleTimes: screenTimeBool(dict["hasScheduleTimes"]),
        mixedSchedule: screenTimeBool(dict["mixedSchedule"]),
        startHour: screenTimeInt(dict["startHour"]),
        startMinute: screenTimeInt(dict["startMinute"]),
        endHour: screenTimeInt(dict["endHour"]),
        endMinute: screenTimeInt(dict["endMinute"]),
        policyIdentifier: screenTimeString(dict["policyIdentifier"]),
        policyMode: screenTimeString(dict["policyMode"]),
        policyAvailable: screenTimeBool(dict["policyAvailable"])
    )
}

struct ScreenTimeView: View {
    @ObservedObject var mgr: laramgr
    @State private var items: [ScreenTimeRestrictionItem] = []
    @State private var eyeItems: [ScreenTimeEyeReliefItem] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var eyeErrorMessage: String?
    @State private var eyeBusyKey: String?
    @State private var alwaysAllowedItems: [ScreenTimeAlwaysAllowedItem] = []
    @State private var alwaysAllowedErrorMessage: String?
    @State private var downtimeInfo: ScreenTimeDowntimeInfo?
    @State private var downtimeErrorMessage: String?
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
                    Text("This editor modifies private Screen Time blueprint payloads, Always Allowed apps, Downtime schedules, and Eye Relief / Screen Distance settings through ScreenTimeAgent's private API. It can alter ANY restriction key, blueprint configuration, or eye-relief organization setting. Changes apply immediately; old payloads/states are backed up in Documents/ScreenTimeBackups before saving. Incorrect edits can break Screen Time or system behavior.")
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

                Section(header: HeaderLabel(text: "Always Allowed Apps", icon: "checkmark.circle")) {
                    Text("Edits Payload.Apps on the always_allow_app_configuration_* BlueprintConfiguration row (com.apple.configuration.policy.application). ExemptApps and Mode are preserved, ServerHash is recomputed, and other rows are verified unchanged before the edit is accepted.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let err = alwaysAllowedErrorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if isLoading && alwaysAllowedItems.isEmpty {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Loading Always Allowed rows from ScreenTimeAgent…")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    if alwaysAllowedItems.isEmpty && !isLoading && alwaysAllowedErrorMessage == nil {
                        Text("No Always Allowed application configuration row returned.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    Text("Common defaults: com.apple.mobilephone, com.apple.MobileSMS, com.apple.facetime, com.apple.Maps, com.roooot.lara")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    ForEach(alwaysAllowedItems) { item in
                        ScreenTimeAlwaysAllowedEditorView(mgr: mgr,
                                                          item: item,
                                                          isGloballyLoading: isLoading) { updated in
                            if let idx = self.alwaysAllowedItems.firstIndex(where: { $0.id == updated.id }) {
                                self.alwaysAllowedItems[idx] = updated
                            }
                        }
                    }
                }

                Section(header: HeaderLabel(text: "Downtime", icon: "moon")) {
                    Text("Reads the bedtime_activation_* Blueprint (type downtime), its BlueprintSchedule day fields, and the bedtime_configuration_* policy mode. Saving can toggle Downtime and rewrite active days plus start/end times; old values are backed up before saving.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let err = downtimeErrorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if isLoading && downtimeInfo == nil {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Loading Downtime settings from ScreenTimeAgent…")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    if let info = downtimeInfo {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(info.identifier)
                                .font(.system(.footnote, design: .monospaced))
                            Text(info.type.isEmpty ? "(unknown type)" : "type: \(info.type)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text("enabled = \(info.enabled ? "true" : "false")")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                            if info.schedulePresent {
                                if info.hasScheduleTimes {
                                    Text("\(screenTimeTimeString(hour: info.startHour, minute: info.startMinute))–\(screenTimeTimeString(hour: info.endHour, minute: info.endMinute)) · \(screenTimeWeekdaySummary(info.activeDays))")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                } else {
                                    Text("BlueprintSchedule present with no active days")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            } else {
                                Text("No BlueprintSchedule attached")
                                    .font(.caption2)
                                    .foregroundColor(.orange)
                            }
                            if info.policyAvailable {
                                Text("Policy mode: \(info.policyMode) (\(info.policyIdentifier))")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            } else {
                                Text("Downtime policy mode unavailable")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                        }
                        NavigationLink {
                            ScreenTimeDowntimeEditorView(mgr: mgr, info: info) { updated in
                                self.downtimeInfo = updated
                            }
                        } label: {
                            Label("Edit Downtime Settings", systemImage: "slider.horizontal.3")
                        }
                    } else if !isLoading && downtimeErrorMessage == nil {
                        Text("No downtime blueprint returned.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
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
        alwaysAllowedErrorMessage = nil
        downtimeErrorMessage = nil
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

            var alwaysErr: NSError?
            let alwaysRaw = screentime_always_allowed_list(proc, &alwaysErr)
            let alwaysRows = (alwaysRaw as? [[String: Any]]) ?? []
            let mappedAlways = alwaysRows.compactMap(parseAlwaysAllowedItem).sorted {
                $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending
            }

            var downtimeErr: NSError?
            let downtimeRaw = screentime_downtime_get(proc, &downtimeErr)
            let mappedDowntime: ScreenTimeDowntimeInfo? = (downtimeRaw as? [String: Any]).flatMap { dict in
                parseDowntimeInfo(dict)
            }

            DispatchQueue.main.async {
                self.items = mapped
                self.eyeItems = mappedEye
                self.alwaysAllowedItems = mappedAlways
                self.downtimeInfo = mappedDowntime
                self.isLoading = false
                if let e = err {
                    self.errorMessage = e.localizedDescription
                }
                if let e = eyeErr {
                    self.eyeErrorMessage = e.localizedDescription
                }
                if let e = alwaysErr {
                    self.alwaysAllowedErrorMessage = e.localizedDescription
                }
                if let e = downtimeErr {
                    self.downtimeErrorMessage = e.localizedDescription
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

struct ScreenTimeAlwaysAllowedEditorView: View {
    @ObservedObject var mgr: laramgr
    let item: ScreenTimeAlwaysAllowedItem
    let isGloballyLoading: Bool
    let onSaved: (ScreenTimeAlwaysAllowedItem) -> Void
    @State private var apps: [String]
    @State private var originalApps: [String]
    @State private var newBundleID: String = ""
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var successMessage: String?

    init(mgr: laramgr,
         item: ScreenTimeAlwaysAllowedItem,
         isGloballyLoading: Bool = false,
         onSaved: @escaping (ScreenTimeAlwaysAllowedItem) -> Void) {
        self.mgr = mgr
        self.item = item
        self.isGloballyLoading = isGloballyLoading
        self.onSaved = onSaved
        _apps = State(initialValue: item.apps)
        _originalApps = State(initialValue: item.apps)
        _errorMessage = State(initialValue: item.errorText)
    }

    private var isLocked: Bool {
        isSaving || isGloballyLoading || item.errorText != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(item.identifier)
                .font(.system(.footnote, design: .monospaced))
            if !item.type.isEmpty {
                Text(item.type)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            if !item.mode.isEmpty {
                Text("Mode preserved: \(item.mode)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            if item.exemptApps.isEmpty {
                Text("ExemptApps preserved (empty)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            } else {
                Text("ExemptApps preserved: \(item.exemptApps.joined(separator: ", "))")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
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
            if item.errorText == nil {
                if apps.isEmpty {
                    Text("No Always Allowed apps configured.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                ForEach(apps, id: \.self) { app in
                    HStack(spacing: 8) {
                        Text(app)
                            .font(.system(.footnote, design: .monospaced))
                        Spacer()
                        Button {
                            remove(app)
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundColor(.red)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isLocked)
                    }
                }
                HStack(spacing: 8) {
                    TextField("com.example.app", text: $newBundleID)
                        .font(.system(.footnote, design: .monospaced))
                        .autocorrectionDisabled(true)
                        .textInputAutocapitalization(.never)
                        .disabled(isLocked)
                    Button("Add") {
                        addBundleID()
                    }
                    .disabled(isLocked || newBundleID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if apps != originalApps {
                    Text("Unsaved changes")
                        .font(.caption)
                        .foregroundColor(.orange)
                }
                Button {
                    save()
                } label: {
                    if isSaving {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Saving…")
                        }
                    } else {
                        Label("Save Always Allowed Apps", systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isLocked || apps == originalApps)
            }
        }
        .padding(.vertical, 4)
        .onChange(of: item.apps) { newApps in
            self.apps = newApps
            self.originalApps = newApps
            self.errorMessage = self.item.errorText
            self.successMessage = nil
        }
    }

    private func isValidBundleID(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed == value, !trimmed.isEmpty, trimmed.count <= 255 else { return false }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return false }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
        for part in parts {
            if part.isEmpty || part.count > 63 { return false }
            if part.unicodeScalars.contains(where: { !allowed.contains($0) }) { return false }
            if part.hasPrefix("-") || part.hasSuffix("-") { return false }
        }
        return true
    }

    private func addBundleID() {
        let candidate = newBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !candidate.isEmpty else { return }
        guard isValidBundleID(candidate) else {
            errorMessage = "Invalid bundle ID syntax: \(candidate)"
            successMessage = nil
            return
        }
        if apps.contains(where: { $0.caseInsensitiveCompare(candidate) == .orderedSame }) {
            errorMessage = "Bundle ID is already in the list: \(candidate)"
            successMessage = nil
            return
        }
        apps.append(candidate)
        newBundleID = ""
        errorMessage = nil
        successMessage = nil
    }

    private func remove(_ bundleID: String) {
        apps.removeAll { $0 == bundleID }
        errorMessage = nil
        successMessage = nil
    }

    private func save() {
        errorMessage = nil
        successMessage = nil
        guard mgr.dsready, let proc = mgr.sbProc else {
            errorMessage = "Unavailable: run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        let targetIdentifier = item.identifier
        let targetApps = apps
        isSaving = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let ok = screentime_always_allowed_save(proc, targetIdentifier, targetApps, &err)
            DispatchQueue.main.async {
                self.isSaving = false
                if ok {
                    self.originalApps = targetApps
                    self.successMessage = "Saved and verified. Changes are already active."
                    let updated = ScreenTimeAlwaysAllowedItem(identifier: self.item.identifier,
                                                              type: self.item.type,
                                                              dsid: self.item.dsid,
                                                              apps: targetApps,
                                                              exemptApps: self.item.exemptApps,
                                                              mode: self.item.mode,
                                                              errorText: nil)
                    self.onSaved(updated)
                } else {
                    self.errorMessage = err?.localizedDescription ?? "Failed to save Always Allowed apps"
                }
            }
        }
    }
}

struct ScreenTimeDowntimeEditorView: View {
    @ObservedObject var mgr: laramgr
    let baseInfo: ScreenTimeDowntimeInfo
    let onSaved: (ScreenTimeDowntimeInfo) -> Void
    @State private var enabled: Bool
    @State private var startTime: Date
    @State private var endTime: Date
    @State private var activeDays: Set<Int>
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var successMessage: String?
    @State private var baselineEnabled: Bool
    @State private var baselineStartMinutes: Int
    @State private var baselineEndMinutes: Int
    @State private var baselineActiveDays: Set<Int>

    init(mgr: laramgr,
         info: ScreenTimeDowntimeInfo,
         onSaved: @escaping (ScreenTimeDowntimeInfo) -> Void) {
        self.mgr = mgr
        self.baseInfo = info
        self.onSaved = onSaved
        let sh = info.hasScheduleTimes ? info.startHour : 22
        let sm = info.hasScheduleTimes ? info.startMinute : 0
        let eh = info.hasScheduleTimes ? info.endHour : 7
        let em = info.hasScheduleTimes ? info.endMinute : 0
        _enabled = State(initialValue: info.enabled)
        _startTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: sh, minute: sm))
        _endTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: eh, minute: em))
        _activeDays = State(initialValue: Set(info.activeDays))
        _baselineEnabled = State(initialValue: info.enabled)
        _baselineStartMinutes = State(initialValue: sh * 60 + sm)
        _baselineEndMinutes = State(initialValue: eh * 60 + em)
        _baselineActiveDays = State(initialValue: Set(info.activeDays))
    }

    private static func dateForTime(hour: Int, minute: Int) -> Date {
        var comps = Calendar.current.dateComponents([.year, .month, .day], from: Date())
        comps.hour = hour
        comps.minute = minute
        comps.second = 0
        return Calendar.current.date(from: comps) ?? Date()
    }

    private var startMinutes: Int {
        Calendar.current.component(.hour, from: startTime) * 60 + Calendar.current.component(.minute, from: startTime)
    }

    private var endMinutes: Int {
        Calendar.current.component(.hour, from: endTime) * 60 + Calendar.current.component(.minute, from: endTime)
    }

    private var scheduleChanged: Bool {
        startMinutes != baselineStartMinutes ||
        endMinutes != baselineEndMinutes ||
        activeDays != baselineActiveDays
    }

    private var hasChanges: Bool {
        enabled != baselineEnabled || (baseInfo.schedulePresent && scheduleChanged)
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text(baseInfo.identifier)
                        .font(.system(.footnote, design: .monospaced))
                    if !baseInfo.type.isEmpty {
                        Text("type: \(baseInfo.type)")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    if !baseInfo.dsid.isEmpty {
                        Text("DSID: \(baseInfo.dsid)")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    if baseInfo.policyAvailable {
                        Text("Downtime category policy mode: \(baseInfo.policyMode) (\(baseInfo.policyIdentifier))")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    } else {
                        Text("Downtime category policy mode unavailable")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Text("Changes apply immediately on Save. Old Downtime values are backed up as a plist in Documents/ScreenTimeBackups before saving, and the saved state is read back and verified.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            Section(header: HeaderLabel(text: "Downtime Enabled", icon: "moon.fill")) {
                Toggle("Enable Downtime", isOn: $enabled)
                    .disabled(isWorking)
            }

            if baseInfo.schedulePresent {
                Section(header: HeaderLabel(text: "Schedule", icon: "clock")) {
                    DatePicker("Start Time", selection: $startTime, displayedComponents: .hourAndMinute)
                        .disabled(isWorking)
                    DatePicker("End Time", selection: $endTime, displayedComponents: .hourAndMinute)
                        .disabled(isWorking)
                    if baseInfo.mixedSchedule {
                        Text("Active days currently use different start/end times; saving applies the times above to every selected day.")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    Text("Active Days")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    ForEach(0..<7, id: \.self) { day in
                        Toggle(screenTimeWeekdayLabel(day), isOn: Binding(
                            get: { self.activeDays.contains(day) },
                            set: { isOn in
                                if isOn {
                                    self.activeDays.insert(day)
                                } else {
                                    self.activeDays.remove(day)
                                }
                            }
                        ))
                        .disabled(isWorking)
                    }
                    if activeDays.isEmpty {
                        Text("No active days selected; saving will clear all schedule day fields.")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                }
            } else {
                Section(header: HeaderLabel(text: "Schedule", icon: "clock")) {
                    Text("This Downtime blueprint has no BlueprintSchedule attached. Only the enabled toggle can be saved until a schedule exists.")
                        .font(.footnote)
                        .foregroundColor(.orange)
                }
            }

            Section {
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
                if hasChanges {
                    Text("Unsaved changes")
                        .font(.caption)
                        .foregroundColor(.orange)
                }
                Button {
                    save()
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Working…")
                        }
                    } else {
                        Label("Save Downtime Settings", systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isWorking || !hasChanges)
            } footer: {
                Text("Save updates Blueprint.enabled and uses STBlueprintSchedule setStartTime:endTime:forDay: for selected days (clearing unselected days). The category policy payload/mode is not modified here.")
            }
        }
        .navigationTitle(L("Edit Downtime"))
    }

    private func save() {
        errorMessage = nil
        successMessage = nil
        guard mgr.dsready, let proc = mgr.sbProc else {
            errorMessage = "Unavailable: run Exploit, Initialize System, and initialize SpringBoard RemoteCall first."
            return
        }
        let targetIdentifier = baseInfo.identifier
        let targetEnabled = enabled
        let updateSchedule = baseInfo.schedulePresent
        let targetStartMinutes = startMinutes
        let targetEndMinutes = endMinutes
        let targetActiveDays = activeDays
        let sh = targetStartMinutes / 60
        let sm = targetStartMinutes % 60
        let eh = targetEndMinutes / 60
        let em = targetEndMinutes % 60
        let dayNumbers = targetActiveDays.sorted().map { NSNumber(value: $0) }
        isWorking = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let ok = screentime_downtime_save(proc,
                                              targetIdentifier,
                                              targetEnabled,
                                              updateSchedule,
                                              dayNumbers,
                                              sh, sm, eh, em,
                                              &err)
            DispatchQueue.main.async {
                self.isWorking = false
                if ok {
                    self.baselineEnabled = targetEnabled
                    if updateSchedule {
                        self.baselineStartMinutes = targetStartMinutes
                        self.baselineEndMinutes = targetEndMinutes
                        self.baselineActiveDays = targetActiveDays
                    }
                    self.successMessage = "Saved and verified. Changes are already active."
                    var updated = self.baseInfo
                    updated.enabled = targetEnabled
                    if updateSchedule {
                        updated.days = (0..<7).map { day in
                            let active = targetActiveDays.contains(day)
                            return ScreenTimeDowntimeDay(day: day,
                                                         active: active,
                                                         startHour: active ? sh : 0,
                                                         startMinute: active ? sm : 0,
                                                         endHour: active ? eh : 0,
                                                         endMinute: active ? em : 0)
                        }
                        updated.activeDays = targetActiveDays.sorted()
                        updated.hasScheduleTimes = !targetActiveDays.isEmpty
                        updated.mixedSchedule = false
                        updated.startHour = sh
                        updated.startMinute = sm
                        updated.endHour = eh
                        updated.endMinute = em
                    }
                    self.onSaved(updated)
                } else {
                    self.errorMessage = err?.localizedDescription ?? "Failed to save downtime settings"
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
