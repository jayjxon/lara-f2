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
    var active: Bool
    var startHour: Int
    var startMinute: Int
    var endHour: Int
    var endMinute: Int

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
    var behaviorMode: String
    var askForMoreTime: Bool
    var policyAvailable: Bool
    var policyError: String
    var policyCategories: [String]
    var policyCategoriesVersion2: [String]
}

private let screenTimeWeekdayNames = [
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
]

private let screenTimeShortWeekdayNames = [
    "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
]

private let screenTimeSupportedDowntimeModes = ["Ask", "Block"]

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

private func screenTimeTimeRange(startHour: Int, startMinute: Int, endHour: Int, endMinute: Int) -> String {
    "\(screenTimeTimeString(hour: startHour, minute: startMinute))–\(screenTimeTimeString(hour: endHour, minute: endMinute))"
}

private func screenTimeWeekdayLabel(_ day: Int) -> String {
    if day >= 0 && day < screenTimeWeekdayNames.count {
        return screenTimeWeekdayNames[day]
    }
    return "Day \(day)"
}

private func screenTimeShortWeekdayLabel(_ day: Int) -> String {
    if day >= 0 && day < screenTimeShortWeekdayNames.count {
        return screenTimeShortWeekdayNames[day]
    }
    return "D\(day)"
}

private func screenTimeWeekdaySummary(_ days: [Int]) -> String {
    let sorted = Array(Set(days)).sorted()
    if sorted.isEmpty { return "none" }
    if sorted.count == 7 { return "every day" }
    return sorted.map { screenTimeWeekdayLabel($0) }.joined(separator: ", ")
}

private func screenTimeDowntimeBehaviorLabel(_ mode: String) -> String {
    switch mode.lowercased() {
    case "ask": return "Ask for More Time"
    case "block": return "Block at Downtime"
    default: return mode.isEmpty ? "Unknown" : mode
    }
}

private func screenTimeDowntimeScheduleSummary(_ info: ScreenTimeDowntimeInfo) -> String {
    let days: [ScreenTimeDowntimeDay]
    if info.days.count == 7 {
        days = info.days.sorted { $0.day < $1.day }
    } else {
        days = info.activeDays.sorted().map { day in
            ScreenTimeDowntimeDay(day: day, active: true,
                                  startHour: info.startHour, startMinute: info.startMinute,
                                  endHour: info.endHour, endMinute: info.endMinute)
        }
    }
    let active = days.filter { $0.active }
    if active.isEmpty { return "No active days" }
    let first = active[0]
    let allSame = active.allSatisfy {
        $0.startHour == first.startHour && $0.startMinute == first.startMinute &&
        $0.endHour == first.endHour && $0.endMinute == first.endMinute
    }
    let timeRange = screenTimeTimeRange(startHour: first.startHour, startMinute: first.startMinute,
                                        endHour: first.endHour, endMinute: first.endMinute)
    if allSame {
        return "\(timeRange) · \(screenTimeWeekdaySummary(active.map { $0.day }))"
    }
    return active.map { day in
        "\(screenTimeShortWeekdayLabel(day.day)) \(screenTimeTimeRange(startHour: day.startHour,
                                                                       startMinute: day.startMinute,
                                                                       endHour: day.endHour,
                                                                       endMinute: day.endMinute))"
    }.joined(separator: ", ")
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
    let policyMode = screenTimeString(dict["policyMode"])
    let rawBehaviorMode = screenTimeString(dict["behaviorMode"])
    let behaviorMode = rawBehaviorMode.isEmpty ? policyMode : rawBehaviorMode
    let askForMoreTime: Bool
    if let rawAsk = dict["askForMoreTime"] {
        askForMoreTime = screenTimeBool(rawAsk)
    } else {
        askForMoreTime = behaviorMode.caseInsensitiveCompare("Ask") == .orderedSame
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
        policyMode: policyMode,
        behaviorMode: behaviorMode,
        askForMoreTime: askForMoreTime,
        policyAvailable: screenTimeBool(dict["policyAvailable"]),
        policyError: screenTimeString(dict["policyError"]),
        policyCategories: screenTimeStringArray(dict["policyCategories"]),
        policyCategoriesVersion2: screenTimeStringArray(dict["policyCategoriesVersion2"])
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
                    Text("Reads the bedtime_activation_* Blueprint (type downtime), its per-day BlueprintSchedule fields, and the bedtime_configuration_* behavior mode. Saving can toggle Downtime, edit each day's start/end independently, and change Ask/Block behavior; old schedule and policy payload values are backed up before saving.")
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
                                    Text(screenTimeDowntimeScheduleSummary(info))
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                    if info.mixedSchedule {
                                        Text("Per-day times differ")
                                            .font(.caption2)
                                            .foregroundColor(.orange)
                                    }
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
                                let mode = info.behaviorMode.isEmpty ? info.policyMode : info.behaviorMode
                                Text("Behavior: \(screenTimeDowntimeBehaviorLabel(mode)) (\(mode)) · \(info.policyIdentifier)")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            } else if !info.policyError.isEmpty {
                                Text("Behavior mode unavailable: \(info.policyError)")
                                    .font(.caption2)
                                    .foregroundColor(.orange)
                            } else {
                                Text("Downtime behavior mode unavailable")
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
    @State private var policyModeSelection: String
    @State private var daySchedules: [ScreenTimeDowntimeDay]
    @State private var commonStartTime: Date
    @State private var commonEndTime: Date
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var successMessage: String?
    @State private var baselineEnabled: Bool
    @State private var baselinePolicyMode: String
    @State private var baselineDaySchedules: [ScreenTimeDowntimeDay]

    init(mgr: laramgr,
         info: ScreenTimeDowntimeInfo,
         onSaved: @escaping (ScreenTimeDowntimeInfo) -> Void) {
        self.mgr = mgr
        self.baseInfo = info
        self.onSaved = onSaved
        let defaultSH = info.hasScheduleTimes ? info.startHour : 22
        let defaultSM = info.hasScheduleTimes ? info.startMinute : 0
        let defaultEH = info.hasScheduleTimes ? info.endHour : 7
        let defaultEM = info.hasScheduleTimes ? info.endMinute : 0
        var normalizedDays: [ScreenTimeDowntimeDay] = []
        for day in 0..<7 {
            if let existing = info.days.first(where: { $0.day == day }) {
                var copy = existing
                if !copy.active && copy.startHour == 0 && copy.startMinute == 0 &&
                    copy.endHour == 0 && copy.endMinute == 0 {
                    // Keep useful defaults for days that are currently off, so toggling one on is convenient.
                    copy.startHour = defaultSH
                    copy.startMinute = defaultSM
                    copy.endHour = defaultEH
                    copy.endMinute = defaultEM
                }
                normalizedDays.append(copy)
            } else {
                normalizedDays.append(ScreenTimeDowntimeDay(day: day,
                                                             active: info.activeDays.contains(day),
                                                             startHour: defaultSH,
                                                             startMinute: defaultSM,
                                                             endHour: defaultEH,
                                                             endMinute: defaultEM))
            }
        }
        let initialMode = !info.behaviorMode.isEmpty ? info.behaviorMode : info.policyMode
        let policySelection = initialMode.isEmpty ? "Ask" : initialMode
        _enabled = State(initialValue: info.enabled)
        _policyModeSelection = State(initialValue: policySelection)
        _daySchedules = State(initialValue: normalizedDays)
        _commonStartTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: defaultSH, minute: defaultSM))
        _commonEndTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: defaultEH, minute: defaultEM))
        _baselineEnabled = State(initialValue: info.enabled)
        _baselinePolicyMode = State(initialValue: initialMode)
        _baselineDaySchedules = State(initialValue: normalizedDays)
    }

    private static func dateForTime(hour: Int, minute: Int) -> Date {
        var comps = Calendar.current.dateComponents([.year, .month, .day], from: Date())
        comps.hour = hour
        comps.minute = minute
        comps.second = 0
        return Calendar.current.date(from: comps) ?? Date()
    }

    private func indexForDay(_ day: Int) -> Int {
        if let idx = daySchedules.firstIndex(where: { $0.day == day }) {
            return idx
        }
        if daySchedules.isEmpty { return 0 }
        return min(max(day, 0), daySchedules.count - 1)
    }

    private func activeBinding(day: Int) -> Binding<Bool> {
        let idx = indexForDay(day)
        return Binding(
            get: {
                idx < self.daySchedules.count ? self.daySchedules[idx].active : false
            },
            set: { isOn in
                if idx < self.daySchedules.count {
                    self.daySchedules[idx].active = isOn
                }
            }
        )
    }

    private func dateBinding(day: Int, isStart: Bool) -> Binding<Date> {
        let idx = indexForDay(day)
        return Binding(
            get: {
                if idx < self.daySchedules.count {
                    let schedule = self.daySchedules[idx]
                    return ScreenTimeDowntimeEditorView.dateForTime(
                        hour: isStart ? schedule.startHour : schedule.endHour,
                        minute: isStart ? schedule.startMinute : schedule.endMinute
                    )
                }
                return ScreenTimeDowntimeEditorView.dateForTime(hour: 0, minute: 0)
            },
            set: { newDate in
                guard idx < self.daySchedules.count else { return }
                let comps = Calendar.current.dateComponents([.hour, .minute], from: newDate)
                if isStart {
                    self.daySchedules[idx].startHour = comps.hour ?? 0
                    self.daySchedules[idx].startMinute = comps.minute ?? 0
                } else {
                    self.daySchedules[idx].endHour = comps.hour ?? 0
                    self.daySchedules[idx].endMinute = comps.minute ?? 0
                }
            }
        )
    }

    private func schedulesEquivalent(_ a: [ScreenTimeDowntimeDay], _ b: [ScreenTimeDowntimeDay]) -> Bool {
        for day in 0..<7 {
            let da = a.first(where: { $0.day == day })
            let db = b.first(where: { $0.day == day })
            let activeA = da?.active ?? false
            let activeB = db?.active ?? false
            if activeA != activeB { return false }
            if activeA, let da = da, let db = db {
                if da.startHour != db.startHour || da.startMinute != db.startMinute ||
                    da.endHour != db.endHour || da.endMinute != db.endMinute {
                    return false
                }
            }
        }
        return true
    }

    private func schedulesAreMixed(_ days: [ScreenTimeDowntimeDay]) -> Bool {
        let active = days.filter { $0.active }.sorted { $0.day < $1.day }
        guard let first = active.first else { return false }
        return active.contains {
            $0.startHour != first.startHour || $0.startMinute != first.startMinute ||
            $0.endHour != first.endHour || $0.endMinute != first.endMinute
        }
    }

    private var activeDayCount: Int {
        daySchedules.filter { $0.active }.count
    }

    private var currentPolicyMode: String {
        baseInfo.behaviorMode.isEmpty ? baseInfo.policyMode : baseInfo.behaviorMode
    }

    private var policySelectionValid: Bool {
        screenTimeSupportedDowntimeModes.contains(policyModeSelection)
    }

    private var policyModeForSave: String? {
        guard baseInfo.policyAvailable, policySelectionValid else { return nil }
        return policyModeSelection
    }

    private var policyDirty: Bool {
        guard baseInfo.policyAvailable, policySelectionValid else { return false }
        return policyModeSelection.caseInsensitiveCompare(baselinePolicyMode) != .orderedSame
    }

    private var scheduleChanged: Bool {
        baseInfo.schedulePresent && !schedulesEquivalent(daySchedules, baselineDaySchedules)
    }

    private var hasChanges: Bool {
        enabled != baselineEnabled || scheduleChanged || policyDirty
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
                    Text("Changes apply immediately on Save. Old schedule and behavior payload are backed up as a plist in Documents/ScreenTimeBackups before saving, and the saved state is read back and verified.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            Section(header: HeaderLabel(text: "Downtime Enabled", icon: "moon.fill")) {
                Toggle("Enable Downtime", isOn: $enabled)
                    .disabled(isWorking)
            }

            Section(header: HeaderLabel(text: "Behavior Mode", icon: "hand.raised")) {
                if baseInfo.policyAvailable {
                    Picker("Behavior Mode", selection: $policyModeSelection) {
                        Text("Ask for More Time (Ask)").tag("Ask")
                        Text("Block at Downtime (Block)").tag("Block")
                    }
                    .disabled(isWorking)
                    Text("Current saved mode: \(screenTimeDowntimeBehaviorLabel(currentPolicyMode)) (\(currentPolicyMode)) · \(baseInfo.policyIdentifier)")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if !policySelectionValid {
                        Text("Current mode \"\(policyModeSelection)\" is not Ask or Block; choose a supported mode to change it.")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    if !baseInfo.policyCategories.isEmpty || !baseInfo.policyCategoriesVersion2.isEmpty {
                        Text("Policy categories preserved (\(baseInfo.policyCategories.count) / v2: \(baseInfo.policyCategoriesVersion2.count))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Text("Saving changes only Payload.Mode; Categories, CategoriesVersion2, ExemptApps, and all other keys are preserved and ServerHash is recomputed.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                    Text(baseInfo.policyError.isEmpty
                         ? "Downtime policy configuration row unavailable; behavior mode editing is disabled. Enabled/schedule edits can still be saved."
                         : "Downtime policy mode unavailable: \(baseInfo.policyError). Enabled/schedule edits can still be saved.")
                        .font(.footnote)
                        .foregroundColor(.orange)
                }
            }

            if baseInfo.schedulePresent {
                Section(header: HeaderLabel(text: "Schedule (Per Day)", icon: "clock")) {
                    Text("Screen Time stores these as floating GMT year-1 timestamps. Times below are shown and saved as floating wall-clock values with no local timezone conversion.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if schedulesAreMixed(daySchedules) {
                        Text("Active days currently use different start/end times.")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    ForEach(0..<7, id: \.self) { day in
                        VStack(alignment: .leading, spacing: 4) {
                            Toggle(screenTimeWeekdayLabel(day), isOn: activeBinding(day: day))
                                .disabled(isWorking)
                            if self.daySchedules[self.indexForDay(day)].active {
                                DatePicker("Start Time", selection: dateBinding(day: day, isStart: true), displayedComponents: .hourAndMinute)
                                    .disabled(isWorking)
                                DatePicker("End Time", selection: dateBinding(day: day, isStart: false), displayedComponents: .hourAndMinute)
                                    .disabled(isWorking)
                            }
                        }
                    }
                    if activeDayCount == 0 {
                        Text("No active days selected; saving clears all schedule day fields.")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                }

                Section(header: HeaderLabel(text: "Apply Common Time", icon: "arrow.triangle.branch")) {
                    DatePicker("Common Start", selection: $commonStartTime, displayedComponents: .hourAndMinute)
                        .disabled(isWorking)
                    DatePicker("Common End", selection: $commonEndTime, displayedComponents: .hourAndMinute)
                        .disabled(isWorking)
                    Button {
                        applyCommonTimeToActiveDays()
                    } label: {
                        Label("Apply Times to All Active Days", systemImage: "arrow.down.circle")
                    }
                    .disabled(isWorking || activeDayCount == 0)
                }
            } else {
                Section(header: HeaderLabel(text: "Schedule", icon: "clock")) {
                    Text("This Downtime blueprint has no BlueprintSchedule attached. Only enabled and behavior mode can be saved until a schedule exists.")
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
                Text("Save updates Blueprint.enabled, per-day BlueprintSchedule start/end NSDates via the dayNStart/dayNEnd setters, and optionally bedtime_configuration_* Payload.Mode. Old values are backed up first and read-back is verified.")
            }
        }
        .navigationTitle(L("Edit Downtime"))
    }

    private func applyCommonTimeToActiveDays() {
        let startComps = Calendar.current.dateComponents([.hour, .minute], from: commonStartTime)
        let endComps = Calendar.current.dateComponents([.hour, .minute], from: commonEndTime)
        let sh = startComps.hour ?? 0
        let sm = startComps.minute ?? 0
        let eh = endComps.hour ?? 0
        let em = endComps.minute ?? 0
        for idx in daySchedules.indices where daySchedules[idx].active {
            daySchedules[idx].startHour = sh
            daySchedules[idx].startMinute = sm
            daySchedules[idx].endHour = eh
            daySchedules[idx].endMinute = em
        }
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
        let targetDays = daySchedules.sorted { $0.day < $1.day }
        let dayPayload: [[String: NSNumber]] = targetDays.map { day in
            let active = day.active
            return [
                "day": NSNumber(value: day.day),
                "active": NSNumber(value: active),
                "startHour": NSNumber(value: active ? day.startHour : 0),
                "startMinute": NSNumber(value: active ? day.startMinute : 0),
                "endHour": NSNumber(value: active ? day.endHour : 0),
                "endMinute": NSNumber(value: active ? day.endMinute : 0)
            ]
        }
        let targetPolicyMode = policyModeForSave
        isWorking = true
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            let ok = screentime_downtime_save(proc,
                                              targetIdentifier,
                                              targetEnabled,
                                              updateSchedule,
                                              dayPayload,
                                              targetPolicyMode,
                                              &err)
            DispatchQueue.main.async {
                self.isWorking = false
                if ok {
                    self.baselineEnabled = targetEnabled
                    if updateSchedule {
                        self.baselineDaySchedules = targetDays
                    }
                    if let mode = targetPolicyMode {
                        self.baselinePolicyMode = mode
                    }
                    self.successMessage = "Saved and verified. Changes are already active."
                    var updated = self.baseInfo
                    updated.enabled = targetEnabled
                    if updateSchedule {
                        let normalized = targetDays.map { day -> ScreenTimeDowntimeDay in
                            var copy = day
                            if !copy.active {
                                copy.startHour = 0
                                copy.startMinute = 0
                                copy.endHour = 0
                                copy.endMinute = 0
                            }
                            return copy
                        }
                        updated.days = normalized
                        updated.activeDays = normalized.filter { $0.active }.map { $0.day }
                        updated.hasScheduleTimes = !updated.activeDays.isEmpty
                        if let firstActive = normalized.first(where: { $0.active }) {
                            updated.startHour = firstActive.startHour
                            updated.startMinute = firstActive.startMinute
                            updated.endHour = firstActive.endHour
                            updated.endMinute = firstActive.endMinute
                        } else {
                            updated.startHour = 0
                            updated.startMinute = 0
                            updated.endHour = 0
                            updated.endMinute = 0
                        }
                        updated.mixedSchedule = self.schedulesAreMixed(normalized)
                    }
                    if let mode = targetPolicyMode {
                        updated.policyMode = mode
                        updated.behaviorMode = mode
                        updated.askForMoreTime = (mode.caseInsensitiveCompare("Ask") == .orderedSame)
                        updated.policyAvailable = true
                        updated.policyError = ""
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
