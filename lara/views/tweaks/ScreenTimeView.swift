import SwiftUI
import UIKit
import Combine

struct ScreenTimeRestrictionItem: Identifiable {
    let identifier: String
    let type: String
    let payloadXML: String
    let payloadSize: Int
    let errorText: String?
    let rowToken: String
    let id: String
}

struct ScreenTimeEyeReliefItem: Identifiable {
    let entity: String
    let uniqueIdentifier: String
    let rowToken: String
    var isEnabled: Bool
    let id: String
}

struct ScreenTimeAlwaysAllowedItem: Identifiable {
    let identifier: String
    let type: String
    let dsid: String
    var apps: [String]
    let exemptApps: [String]
    let mode: String
    let errorText: String?
    let rowToken: String
    let id: String
}

struct ScreenTimeDowntimeDay: Identifiable, Equatable {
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
    var policyWarning: String
    var policyCategories: [String]
    var policyCategoriesVersion2: [String]
    var overridePresent: Bool
    var overrideType: Int
    var overrideState: Int
    var tempOverrideActive: Bool
    var tempOverrideEndDateEpoch: Double
    var tempOverrideRemainingSeconds: Double
}

struct ScreenTimeAppOverrideItem: Identifiable {
    let identifier: String
    let rowToken: String
    let apps: [String]
    let hasExpiration: Bool
    let expirationEpoch: TimeInterval

    var id: String { rowToken.isEmpty ? identifier : rowToken }
}

struct ScreenTimeInstalledApp: Identifiable, Hashable {
    let id: String
    let name: String
    let bundleID: String
    let isSystem: Bool
    let icon: UIImage?

    static func == (lhs: ScreenTimeInstalledApp, rhs: ScreenTimeInstalledApp) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

final class ScreenTimeAppCatalog: ObservableObject {
    static let shared = ScreenTimeAppCatalog()

    @Published private(set) var apps: [ScreenTimeInstalledApp] = []
    @Published private(set) var isLoading = false
    @Published private(set) var hasScanned = false

    private var lookup: [String: ScreenTimeInstalledApp] = [:]
    private let queue = DispatchQueue(label: "com.roooot.lara.screentime.appcatalog", qos: .userInitiated)

    private init() {}

    func app(bundleID: String) -> ScreenTimeInstalledApp? {
        if let exact = lookup[bundleID] { return exact }
        return lookup[bundleID.lowercased()]
    }

    func loadIfNeeded() {
        if hasScanned || isLoading { return }
        isLoading = true
        queue.async {
            let scanned = ScreenTimeAppCatalog.scanInstalledApps()
            DispatchQueue.main.async {
                var map: [String: ScreenTimeInstalledApp] = [:]
                for app in scanned {
                    map[app.bundleID] = app
                    map[app.bundleID.lowercased()] = app
                }
                self.apps = scanned
                self.lookup = map
                self.isLoading = false
                self.hasScanned = true
            }
        }
    }

    private static func icon(in appPath: String, info: [String: Any]) -> UIImage? {
        var names: [String] = []
        if let icons = info["CFBundleIcons"] as? [String: Any],
           let primary = icons["CFBundlePrimaryIcon"] as? [String: Any] {
            if let files = primary["CFBundleIconFiles"] as? [String] {
                names.append(contentsOf: files)
            }
            if let name = primary["CFBundleIconName"] as? String {
                names.append(name)
            }
        }
        if let files = info["CFBundleIconFiles"] as? [String] {
            names.append(contentsOf: files)
        }
        if let file = info["CFBundleIconFile"] as? String {
            names.append(file)
        }
        for name in names.reversed() {
            let base = appPath + "/" + name
            for candidate in [base, base + "@2x.png", base + ".png", base + "@3x.png"] {
                if let image = UIImage(contentsOfFile: candidate) { return image }
            }
        }
        return nil
    }

    private static func scanInstalledApps() -> [ScreenTimeInstalledApp] {
        let fm = FileManager.default
        var found: [String: ScreenTimeInstalledApp] = [:]

        func inspect(path: String, fallbackName: String, isSystemPath: Bool) {
            let infoPath = path + "/Info.plist"
            guard let info = NSDictionary(contentsOfFile: infoPath) as? [String: Any],
                  let bundleID = info["CFBundleIdentifier"] as? String,
                  !bundleID.isEmpty else { return }
            if found[bundleID] != nil { return }
            let displayName = (info["CFBundleDisplayName"] as? String)
                ?? (info["CFBundleName"] as? String)
                ?? fallbackName
            let name = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
            let finalName = name.isEmpty ? bundleID : name
            let isSystem = isSystemPath || bundleID.hasPrefix("com.apple.")
            let image = ScreenTimeAppCatalog.icon(in: path, info: info)
            found[bundleID] = ScreenTimeInstalledApp(id: bundleID, name: finalName,
                                                     bundleID: bundleID, isSystem: isSystem,
                                                     icon: image)
        }

        // System applications live directly in /Applications.
        if let apps = try? fm.contentsOfDirectory(atPath: "/Applications") {
            for item in apps where item.hasSuffix(".app") {
                inspect(path: "/Applications/" + item,
                        fallbackName: (item as NSString).deletingPathExtension,
                        isSystemPath: true)
            }
        }

        // User-installed applications live in UUID folders under Bundle/Application.
        let roots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application"
        ]
        for root in roots {
            guard let containers = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for container in containers {
                let containerPath = root + "/" + container
                guard let items = try? fm.contentsOfDirectory(atPath: containerPath) else { continue }
                for item in items where item.hasSuffix(".app") {
                    inspect(path: containerPath + "/" + item,
                            fallbackName: (item as NSString).deletingPathExtension,
                            isSystemPath: false)
                }
            }
        }

        return found.values.sorted {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }
}

struct ScreenTimeAppIconView: View {
    let app: ScreenTimeInstalledApp?
    var size: CGFloat = 34

    var body: some View {
        Group {
            if let icon = app?.icon {
                Image(uiImage: icon)
                    .resizable()
                    .scaledToFill()
            } else {
                Image(systemName: "app.dashed")
                    .resizable()
                    .scaledToFit()
                    .padding(size * 0.16)
                    .foregroundColor(.secondary)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.23, style: .continuous))
    }
}

private let screenTimeWeekdayNames = [
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
]

private let screenTimeShortWeekdayNames = [
    "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
]

private func screenTimeCanonicalDowntimeMode(_ mode: String) -> String? {
    if mode.caseInsensitiveCompare("Ask") == .orderedSame { return "Ask" }
    if mode.caseInsensitiveCompare("Block") == .orderedSame { return "Block" }
    return nil
}

private enum ScreenTimeBridge {
    // Every ScreenTime RemoteCall/controller operation goes through this single
    // serial queue so parent reloads, child saves, and Eye Relief toggles cannot
    // overlap on RemoteCall/SpringBoard or ScreenTimeAgent's CoreData context.
    static let queue = DispatchQueue(label: "com.roooot.lara.screentime.bridge", qos: .userInitiated)

    static func usableProc(_ mgr: laramgr) -> RemoteCall? {
        guard mgr.dsready, mgr.rcready, !mgr.appInBackground,
              !mgr.lifecycleTeardownInFlight, !mgr.backgroundSuspendInFlight,
              let proc = mgr.sbProc else { return nil }
        if proc.isBroken || !proc.isTargetAlive { return nil }
        return proc
    }

    static func isStale(_ mgr: laramgr, generation: UInt64, proc: RemoteCall) -> Bool {
        mgr.lifecycleGeneration != generation || proc.isBroken || !proc.isTargetAlive
    }

    static func abortedError() -> NSError {
        NSError(domain: "LaraScreenTime", code: 2,
                userInfo: [NSLocalizedDescriptionKey:
                    L("Screen Time operation aborted: RemoteCall session or app lifecycle changed")])
    }

    static func isSessionFailure(_ err: NSError?) -> Bool {
        guard let err = err else { return false }
        return err.domain == "LaraScreenTime"
    }
}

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
        return L(screenTimeWeekdayNames[day])
    }
    return LF("Day %d", day)
}

private func screenTimeShortWeekdayLabel(_ day: Int) -> String {
    if day >= 0 && day < screenTimeShortWeekdayNames.count {
        return L(screenTimeShortWeekdayNames[day])
    }
    return LF("D%d", day)
}

private func screenTimeWeekdaySummary(_ days: [Int]) -> String {
    let sorted = Array(Set(days)).sorted()
    if sorted.isEmpty { return L("none") }
    if sorted.count == 7 { return L("every day") }
    return sorted.map { screenTimeWeekdayLabel($0) }.joined(separator: ", ")
}

private func screenTimeDowntimeBehaviorLabel(_ mode: String) -> String {
    switch mode.lowercased() {
    case "ask": return L("Ask for More Time")
    case "block": return L("Block at Downtime")
    default: return mode.isEmpty ? L("Unknown") : mode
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
    if active.isEmpty { return L("No active days") }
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
        let range = screenTimeTimeRange(startHour: day.startHour,
                                        startMinute: day.startMinute,
                                        endHour: day.endHour,
                                        endMinute: day.endMinute)
        return "\(screenTimeShortWeekdayLabel(day.day)) \(range)"
    }.joined(separator: ", ")
}

private func parseAlwaysAllowedItem(_ dict: [String: Any], index: Int) -> ScreenTimeAlwaysAllowedItem? {
    let identifier = screenTimeString(dict["identifier"])
    if identifier.isEmpty { return nil }
    let type = screenTimeString(dict["type"])
    let rowToken = screenTimeString(dict["rowToken"])
    let composite = rowToken.isEmpty ? "\(identifier)|\(type)|#\(index)" : rowToken
    return ScreenTimeAlwaysAllowedItem(
        identifier: identifier,
        type: type,
        dsid: screenTimeString(dict["dsid"]),
        apps: screenTimeStringArray(dict["apps"]),
        exemptApps: screenTimeStringArray(dict["exemptApps"]),
        mode: screenTimeString(dict["mode"]),
        errorText: dict["error"] as? String,
        rowToken: rowToken,
        id: composite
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
        policyWarning: screenTimeString(dict["policyWarning"]),
        policyCategories: screenTimeStringArray(dict["policyCategories"]),
        policyCategoriesVersion2: screenTimeStringArray(dict["policyCategoriesVersion2"]),
        overridePresent: screenTimeBool(dict["overridePresent"]),
        overrideType: screenTimeInt(dict["overrideType"]),
        overrideState: screenTimeInt(dict["overrideState"]),
        tempOverrideActive: screenTimeBool(dict["tempOverrideActive"]),
        tempOverrideEndDateEpoch: (dict["overrideEndDateEpoch"] as? NSNumber)?.doubleValue ?? 0,
        tempOverrideRemainingSeconds: (dict["tempOverrideRemainingSeconds"] as? NSNumber)?.doubleValue ?? 0
    )
}

private func parseOverrideItem(_ dict: [String: Any]) -> ScreenTimeAppOverrideItem? {
    let identifier = screenTimeString(dict["identifier"])
    if identifier.isEmpty { return nil }
    let expiration: TimeInterval
    if let number = dict["expirationEpoch"] as? NSNumber {
        expiration = number.doubleValue
    } else if let value = dict["expirationEpoch"] as? Double {
        expiration = value
    } else {
        expiration = 0
    }
    return ScreenTimeAppOverrideItem(identifier: identifier,
                                     rowToken: screenTimeString(dict["rowToken"]),
                                     apps: screenTimeStringArray(dict["apps"]),
                                     hasExpiration: screenTimeBool(dict["hasExpiration"]),
                                     expirationEpoch: expiration)
}

private func screenTimeClockText(_ epoch: Double) -> String {
    guard epoch > 0 else { return L("unknown time") }
    let formatter = DateFormatter()
    formatter.dateStyle = .none
    formatter.timeStyle = .short
    return formatter.string(from: Date(timeIntervalSince1970: epoch))
}

private func screenTimeRemainingText(_ seconds: Double) -> String {
    let remaining = max(0, seconds)
    if remaining >= 3600 {
        let hours = Int(remaining) / 3600
        let minutes = (Int(remaining) % 3600) / 60
        return LF("%dh %dm left", hours, minutes)
    }
    if remaining >= 60 {
        return LF("%d min left", Int((remaining / 60).rounded(.up)))
    }
    return LF("%d sec left", Int(remaining.rounded(.up)))
}

private func screenTimeOverrideExpiryText(_ item: ScreenTimeAppOverrideItem) -> String {
    guard item.hasExpiration else { return L("No expiration") }
    let remaining = item.expirationEpoch - Date().timeIntervalSince1970
    if remaining <= 0 { return L("Expired") }
    if remaining >= 3600 {
        let hours = Int(remaining) / 3600
        let minutes = (Int(remaining) % 3600) / 60
        return LF("%dh %dm left", hours, minutes)
    }
    if remaining >= 60 {
        return LF("%d min left", Int((remaining / 60).rounded(.up)))
    }
    return LF("%d sec left", Int(remaining.rounded(.up)))
}

struct ScreenTimeView: View {
    @ObservedObject var mgr: laramgr
    @ObservedObject private var appCatalog = ScreenTimeAppCatalog.shared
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
    @State private var downtimeTempMinutes = 15
    @State private var downtimeTempBusy = false
    @State private var downtimeTempMessage: String?
    @State private var downtimeTempError: String?
    @State private var downtimeTempToken = 0
    @State private var showDowntimeTempConfirm = false
    @State private var overrideItems: [ScreenTimeAppOverrideItem] = []
    @State private var overrideErrorMessage: String?
    @State private var loadToken = 0
    @State private var eyeOperationToken = 0
    @State private var showEyeConfirm = false
    @State private var pendingEyeItem: ScreenTimeEyeReliefItem?
    @State private var pendingEyeValue = false

    private var isAvailable: Bool {
        ScreenTimeBridge.usableProc(mgr) != nil
    }

    private var isGloballyBusy: Bool {
        isLoading || eyeBusyKey != nil || downtimeTempBusy
    }

    private var alwaysAllowedBundleIDSet: Set<String> {
        Set(alwaysAllowedItems.flatMap { $0.apps.map { $0.lowercased() } })
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Label(L("EXPERIMENTAL"), systemImage: "exclamationmark.triangle.fill")
                        .font(.headline)
                        .foregroundColor(.red)
                    Text(L("This editor modifies private Screen Time blueprint payloads, Always Allowed apps, temporary 15-minute app overrides, Downtime schedules, and Eye Relief / Screen Distance settings through ScreenTimeAgent's private API. It can alter ANY restriction key, blueprint configuration, or eye-relief organization setting. Changes may apply asynchronously after CoreData is saved and read back; the old payloads/states are backed up to Documents/ScreenTimeBackups before writing (last 30 kept, save aborts if the backup fails). Incorrect edits can break Screen Time or system behavior."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            if !isAvailable {
                Section(header: HeaderLabel(text: L("Unavailable"), icon: "exclamationmark.triangle")) {
                    Text(L("Screen Time restriction editing is unavailable. Run Exploit and Initialize System, then initialize a live SpringBoard RemoteCall session first."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            } else {
                Section(header: HeaderLabel(text: L("Eye Relief / Screen Distance"), icon: "eye")) {
                    Text(L("Toggles isEyeReliefEnabled on OrganizationSettings rows, verifies the CoreData save, then applies the change through ScreenTimeAgent's Eye Relief state writer (ManagedSettings eyeRelief.forceScreenDistanceOn). If the writer fails, the database value is rolled back to its previous value."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let err = eyeErrorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if eyeItems.isEmpty && !isLoading && eyeErrorMessage == nil {
                        Text(L("No Eye Relief / Screen Distance settings rows returned."))
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    ForEach(eyeItems) { item in
                        Toggle(isOn: Binding(
                            get: {
                                self.eyeItems.first(where: { $0.id == item.id })?.isEnabled ?? item.isEnabled
                            },
                            set: { newValue in
                                guard newValue != item.isEnabled else { return }
                                self.pendingEyeItem = item
                                self.pendingEyeValue = newValue
                                self.showEyeConfirm = true
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.entity)
                                    .font(.system(.footnote, design: .monospaced))
                                Text(item.uniqueIdentifier.isEmpty ? L("(no uniqueIdentifier)") : item.uniqueIdentifier)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                Text(LF("isEyeReliefEnabled = %@", item.isEnabled ? "true" : "false"))
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .disabled(isGloballyBusy)
                    }
                    if let busy = eyeBusyKey {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(LF("Updating %@…", busy))
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                }
                .confirmationDialog(L("Change Eye Relief / Screen Distance?"),
                                    isPresented: $showEyeConfirm,
                                    titleVisibility: .visible) {
                    Button(pendingEyeValue ? L("Enable Eye Relief") : L("Disable Eye Relief"), role: .destructive) {
                        if let item = self.pendingEyeItem {
                            self.applyEyeRelief(item, enabled: self.pendingEyeValue)
                        }
                        self.pendingEyeItem = nil
                    }
                    Button(L("Cancel"), role: .cancel) {
                        self.pendingEyeItem = nil
                    }
                } message: {
                    Text(L("This immediately changes the Screen Distance setting on this device."))
                }

                Section(header: HeaderLabel(text: L("Always Allowed Apps"), icon: "checkmark.circle")) {
                    Text(L("Edits Payload.Apps on the always_allow_app_configuration_* BlueprintConfiguration row (com.apple.configuration.policy.application). ExemptApps and Mode are preserved, ServerHash is recomputed, older payloads are backed up, and other rows are verified unchanged before the edit is accepted."))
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
                            Text(L("Loading Always Allowed rows from ScreenTimeAgent…"))
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    if alwaysAllowedItems.isEmpty && !isLoading && alwaysAllowedErrorMessage == nil {
                        Text(L("No Always Allowed application configuration row returned."))
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    Text(L("Use Choose Installed Apps to browse and search installed app bundles; custom bundle IDs remain available as a fallback."))
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    ForEach(alwaysAllowedItems) { item in
                        ScreenTimeAlwaysAllowedEditorView(mgr: mgr,
                                                          item: item,
                                                          isGloballyLoading: isGloballyBusy) { updated in
                            if let idx = self.alwaysAllowedItems.firstIndex(where: { $0.id == updated.id }) {
                                self.alwaysAllowedItems[idx] = updated
                            }
                        }
                    }
                }

                Section(header: HeaderLabel(text: L("Downtime"), icon: "moon")) {
                    Text(L("Reads the bedtime_activation_* Blueprint (type downtime), its per-day BlueprintSchedule fields, and the bedtime_configuration_* behavior mode. Saving can toggle Downtime, edit each day's start/end independently, and change Ask/Block behavior; old schedule and policy payload values are backed up before saving."))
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
                            Text(L("Loading Downtime settings from ScreenTimeAgent…"))
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    if let info = downtimeInfo {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(info.identifier)
                                .font(.system(.footnote, design: .monospaced))
                            Text(info.type.isEmpty ? L("(unknown type)") : LF("type: %@", info.type))
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text(LF("enabled = %@", info.enabled ? "true" : "false"))
                                .font(.caption2)
                                .foregroundColor(.secondary)
                            if info.schedulePresent {
                                if info.hasScheduleTimes {
                                    Text(screenTimeDowntimeScheduleSummary(info))
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                    if info.mixedSchedule {
                                        Text(L("Per-day times differ"))
                                            .font(.caption2)
                                            .foregroundColor(.orange)
                                    }
                                } else {
                                    Text(L("BlueprintSchedule present with no active days"))
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            } else {
                                Text(L("No BlueprintSchedule attached"))
                                    .font(.caption2)
                                    .foregroundColor(.orange)
                            }
                            if info.policyAvailable {
                                let mode = info.behaviorMode.isEmpty ? info.policyMode : info.behaviorMode
                                Text(LF("Behavior: %@ (%@) · %@", screenTimeDowntimeBehaviorLabel(mode), mode, info.policyIdentifier))
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                                if !info.policyWarning.isEmpty {
                                    Text(LF("Policy warning: %@", info.policyWarning))
                                        .font(.caption2)
                                        .foregroundColor(.orange)
                                }
                            } else if !info.policyError.isEmpty {
                                Text(LF("Behavior mode unavailable: %@", info.policyError))
                                    .font(.caption2)
                                    .foregroundColor(.orange)
                            } else {
                                Text(L("Downtime behavior mode unavailable"))
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                        }
                        NavigationLink {
                            ScreenTimeDowntimeEditorView(mgr: mgr, info: info,
                                                         isGloballyLoading: isGloballyBusy) { updated in
                                self.downtimeInfo = updated
                            }
                        } label: {
                            Label(L("Edit Downtime Settings"), systemImage: "slider.horizontal.3")
                        }
                        .disabled(isGloballyBusy)

                        Divider()
                        if let msg = downtimeTempMessage {
                            Text(msg)
                                .font(.footnote)
                                .foregroundColor(.green)
                        }
                        if let err = downtimeTempError {
                            Text(err)
                                .font(.footnote)
                                .foregroundColor(.red)
                        }
                        if info.tempOverrideActive {
                            Text(LF("Temporary override active: Downtime is disabled until %@ (%@). The schedule resumes automatically.",
                                    screenTimeClockText(info.tempOverrideEndDateEpoch),
                                    screenTimeRemainingText(info.tempOverrideRemainingSeconds)))
                                .font(.footnote)
                                .foregroundColor(.orange)
                            Button {
                                restoreDowntimeScheduleNow()
                            } label: {
                                if downtimeTempBusy {
                                    HStack(spacing: 8) {
                                        ProgressView()
                                        Text(L("Restoring Downtime Schedule…"))
                                    }
                                } else {
                                    Label(L("Restore Downtime Schedule Now"), systemImage: "arrow.uturn.backward")
                                }
                            }
                            .disabled(downtimeTempBusy || isLoading)
                        } else {
                            Stepper(value: $downtimeTempMinutes, in: 15...240, step: 15) {
                                Text(LF("Temporary disable duration: %d minutes", downtimeTempMinutes))
                                    .font(.subheadline)
                            }
                            .disabled(downtimeTempBusy || isLoading)
                            Button {
                                showDowntimeTempConfirm = true
                            } label: {
                                if downtimeTempBusy {
                                    HStack(spacing: 8) {
                                        ProgressView()
                                        Text(L("Temporarily Disabling Downtime…"))
                                    }
                                } else {
                                    Label(LF("Temporarily Disable Downtime for %d Minutes", downtimeTempMinutes),
                                          systemImage: "moon.zzz")
                                }
                            }
                            .disabled(downtimeTempBusy || isLoading)
                            Text(L("Uses ScreenTimeAgent's fixed-duration DowntimeOverride so blocking stops temporarily without editing the schedule. Choose 15-minute increments up to 240 minutes; the schedule resumes automatically when the override expires."))
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                    } else if !isLoading && downtimeErrorMessage == nil {
                        Text(L("No downtime blueprint returned."))
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                }

                Section(header: HeaderLabel(text: L("Extra Time (+15 Minutes)"), icon: "plus.circle")) {
                    Text(L("Temporarily allows selected apps for 15 minutes even when blocked by Downtime or App Limits. Creates ScreenTimeAgent one_more_minute_* override blueprints; Always Allowed apps are already exempt."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let err = overrideErrorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if isLoading && overrideItems.isEmpty {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(L("Loading active temporary overrides from ScreenTimeAgent…"))
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    NavigationLink {
                        ScreenTimeGrantTimeView(mgr: mgr,
                                                alwaysAllowedBundleIDs: alwaysAllowedBundleIDSet,
                                                isGloballyLoading: isGloballyBusy) {
                            self.load()
                        }
                    } label: {
                        Label(L("Give +15 Minutes…"), systemImage: "plus.circle")
                    }
                    .disabled(isGloballyBusy)

                    if !overrideItems.isEmpty {
                        ForEach(Array(overrideItems.prefix(8))) { item in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(overrideAppsDescription(item))
                                    .font(.subheadline)
                                Text(LF("%@ · %@", screenTimeOverrideExpiryText(item), item.identifier))
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        if overrideItems.count > 8 {
                            Text(LF("+%d more active overrides", overrideItems.count - 8))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    } else if !isLoading && overrideErrorMessage == nil {
                        Text(L("No active temporary app overrides."))
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                }

                Section(header: HeaderLabel(text: L("Blueprint Configurations"), icon: "list.bullet.rectangle")) {
                    if let err = errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                    if isLoading {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(L("Loading BlueprintConfiguration rows from ScreenTimeAgent…"))
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    }
                    Button {
                        load()
                    } label: {
                        Label(L("Reload Rows"), systemImage: "arrow.clockwise")
                    }
                    .disabled(isGloballyBusy)

                    if items.isEmpty && !isLoading && errorMessage == nil {
                        Text(L("No BlueprintConfiguration rows returned."))
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }

                    ForEach(items) { item in
                        NavigationLink {
                            ScreenTimeRestrictionEditorView(mgr: mgr, item: item,
                                                            isGloballyLoading: isGloballyBusy)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.identifier)
                                    .font(.system(.footnote, design: .monospaced))
                                    .foregroundColor(item.errorText == nil ? .primary : .orange)
                                Text(item.type.isEmpty ? L("(unknown type)") : item.type)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                if let err = item.errorText {
                                    Text(err)
                                        .font(.caption2)
                                        .foregroundColor(.red)
                                } else if item.payloadSize > 0 {
                                    Text(LF("%d bytes", item.payloadSize))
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
            appCatalog.loadIfNeeded()
            if isAvailable && !isGloballyBusy {
                load()
            }
        }
        .onChange(of: isAvailable) { available in
            if available && !isGloballyBusy {
                load()
            }
        }
        .confirmationDialog(L("Temporarily disable Downtime?"),
                            isPresented: $showDowntimeTempConfirm,
                            titleVisibility: .visible) {
            Button(LF("Disable Downtime for %d Minutes", downtimeTempMinutes)) {
                applyDowntimeTemporaryDisable()
            }
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("This creates a temporary fixed-duration ScreenTimeAgent DowntimeOverride. The underlying Downtime schedule is not changed and blocking resumes automatically."))
        }
    }

    private func applyDowntimeTemporaryDisable() {
        guard !downtimeTempBusy else { return }
        downtimeTempError = nil
        downtimeTempMessage = nil
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            downtimeTempError = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let minutes = downtimeTempMinutes
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        downtimeTempBusy = true
        downtimeTempToken += 1
        let token = downtimeTempToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.downtimeTempToken else { return }
                    self.downtimeTempBusy = false
                    self.downtimeTempError = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let raw = screentime_downtime_temporary_disable(proc, minutes, &err)
            let mapped = (raw as? [String: Any]).flatMap(parseDowntimeInfo)
            DispatchQueue.main.async {
                guard token == self.downtimeTempToken else { return }
                self.downtimeTempBusy = false
                if let raw = raw, mapped != nil {
                    self.downtimeInfo = mapped
                    self.downtimeTempMessage = LF("Downtime temporarily disabled for %d minutes (%@).", minutes, raw["tempOverrideEndDateEpoch"] == nil ? L("until restored") : screenTimeClockText(self.downtimeInfo?.tempOverrideEndDateEpoch ?? 0))
                } else {
                    self.downtimeTempError = err?.localizedDescription ?? L("Failed to disable Downtime temporarily")
                }
            }
        }
    }

    private func restoreDowntimeScheduleNow() {
        guard !downtimeTempBusy else { return }
        downtimeTempError = nil
        downtimeTempMessage = nil
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            downtimeTempError = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        downtimeTempBusy = true
        downtimeTempToken += 1
        let token = downtimeTempToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.downtimeTempToken else { return }
                    self.downtimeTempBusy = false
                    self.downtimeTempError = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_downtime_temporary_restore(proc, &err)
            var getErr: NSError?
            let raw = ok ? screentime_downtime_get(proc, &getErr) : nil
            let mapped = (raw as? [String: Any]).flatMap(parseDowntimeInfo)
            DispatchQueue.main.async {
                guard token == self.downtimeTempToken else { return }
                self.downtimeTempBusy = false
                if ok {
                    if let mapped = mapped { self.downtimeInfo = mapped }
                    self.downtimeTempMessage = L("Temporary Downtime override removed; the schedule is active again.")
                } else {
                    self.downtimeTempError = err?.localizedDescription ?? L("Failed to restore Downtime schedule")
                }
            }
        }
    }

    private func load() {
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Screen Time editing is unavailable. Run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        loadToken += 1
        let token = loadToken
        isLoading = true
        errorMessage = nil
        eyeErrorMessage = nil
        alwaysAllowedErrorMessage = nil
        downtimeErrorMessage = nil
        downtimeTempError = nil
        overrideErrorMessage = nil
        ScreenTimeBridge.queue.async {
            var err: NSError? = nil
            var raw: Any? = nil
            var fatalError: NSError? = nil
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                fatalError = ScreenTimeBridge.abortedError()
                err = fatalError
            } else {
                raw = screentime_restrictions_list(proc, &err)
                if ScreenTimeBridge.isSessionFailure(err) { fatalError = err }
            }
            let rows = (raw as? [[String: Any]]) ?? []
            let mapped: [ScreenTimeRestrictionItem] = rows.enumerated().compactMap { entry -> ScreenTimeRestrictionItem? in
                let index = entry.offset
                let dict = entry.element
                let identifier = (dict["identifier"] as? String) ?? ""
                if identifier.isEmpty { return nil }
                let type = (dict["type"] as? String) ?? ""
                let xml = (dict["payloadXML"] as? String) ?? ""
                let size = (dict["payloadSize"] as? NSNumber)?.intValue ?? (dict["payloadSize"] as? Int) ?? 0
                let rowError = dict["error"] as? String
                let rowToken = (dict["rowToken"] as? String) ?? ""
                let composite = rowToken.isEmpty ? "\(identifier)|\(type)|#\(index)" : rowToken
                return ScreenTimeRestrictionItem(identifier: identifier,
                                                 type: type,
                                                 payloadXML: xml,
                                                 payloadSize: size,
                                                 errorText: rowError,
                                                 rowToken: rowToken,
                                                 id: composite)
            }.sorted {
                if $0.identifier == $1.identifier {
                    if $0.type == $1.type { return $0.id < $1.id }
                    return $0.type < $1.type
                }
                return $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending
            }

            var eyeErr: NSError? = nil
            var eyeRaw: Any? = nil
            var alwaysErr: NSError? = nil
            var alwaysRaw: Any? = nil
            var downtimeErr: NSError? = nil
            var downtimeRaw: Any? = nil
            var overrideErr: NSError? = nil
            var overrideRaw: Any? = nil

            if fatalError == nil {
                if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                    fatalError = ScreenTimeBridge.abortedError()
                } else {
                    eyeRaw = screentime_eye_relief_list(proc, &eyeErr)
                    if ScreenTimeBridge.isSessionFailure(eyeErr) { fatalError = eyeErr }
                }
            }
            if fatalError == nil {
                if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                    fatalError = ScreenTimeBridge.abortedError()
                } else {
                    alwaysRaw = screentime_always_allowed_list(proc, &alwaysErr)
                    if ScreenTimeBridge.isSessionFailure(alwaysErr) { fatalError = alwaysErr }
                }
            }
            if fatalError == nil {
                if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                    fatalError = ScreenTimeBridge.abortedError()
                } else {
                    downtimeRaw = screentime_downtime_get(proc, &downtimeErr)
                    if ScreenTimeBridge.isSessionFailure(downtimeErr) { fatalError = downtimeErr }
                }
            }
            if fatalError == nil {
                if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                    fatalError = ScreenTimeBridge.abortedError()
                } else {
                    overrideRaw = screentime_app_overrides_list(proc, &overrideErr)
                    if ScreenTimeBridge.isSessionFailure(overrideErr) { fatalError = overrideErr }
                }
            }
            if let fatal = fatalError {
                if err == nil { err = fatal }
                if eyeErr == nil { eyeErr = fatal }
                if alwaysErr == nil { alwaysErr = fatal }
                if downtimeErr == nil { downtimeErr = fatal }
                if overrideErr == nil { overrideErr = fatal }
            }

            let eyeRows = (eyeRaw as? [[String: Any]]) ?? []
            let mappedEye: [ScreenTimeEyeReliefItem] = eyeRows.enumerated().compactMap { entry -> ScreenTimeEyeReliefItem? in
                let index = entry.offset
                let dict = entry.element
                let entity = (dict["entity"] as? String) ?? ""
                if entity.isEmpty { return nil }
                let uid = (dict["uniqueIdentifier"] as? String) ?? ""
                let rowToken = (dict["rowToken"] as? String) ?? ""
                let enabled = (dict["isEyeReliefEnabled"] as? NSNumber)?.boolValue ?? (dict["isEyeReliefEnabled"] as? Bool) ?? false
                let composite = rowToken.isEmpty ? "\(entity)|\(uid)|#\(index)" : rowToken
                return ScreenTimeEyeReliefItem(entity: entity,
                                               uniqueIdentifier: uid,
                                               rowToken: rowToken,
                                               isEnabled: enabled,
                                               id: composite)
            }.sorted {
                if $0.entity == $1.entity {
                    if $0.uniqueIdentifier == $1.uniqueIdentifier { return $0.id < $1.id }
                    return $0.uniqueIdentifier < $1.uniqueIdentifier
                }
                return $0.entity < $1.entity
            }

            let alwaysRows = (alwaysRaw as? [[String: Any]]) ?? []
            let mappedAlways = alwaysRows.enumerated().compactMap { entry -> ScreenTimeAlwaysAllowedItem? in
                parseAlwaysAllowedItem(entry.element, index: entry.offset)
            }.sorted {
                if $0.identifier == $1.identifier { return $0.id < $1.id }
                return $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending
            }

            let mappedDowntime: ScreenTimeDowntimeInfo? = (downtimeRaw as? [String: Any]).flatMap { dict in
                parseDowntimeInfo(dict)
            }
            let overrideRows = (overrideRaw as? [[String: Any]]) ?? []
            let mappedOverrides = overrideRows.compactMap(parseOverrideItem).sorted {
                if $0.expirationEpoch == $1.expirationEpoch {
                    return $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending
                }
                return $0.expirationEpoch < $1.expirationEpoch
            }

            DispatchQueue.main.async {
                guard token == self.loadToken else { return }
                self.isLoading = false
                if let e = err {
                    self.errorMessage = e.localizedDescription
                } else {
                    self.items = mapped
                }
                if let e = eyeErr {
                    self.eyeErrorMessage = e.localizedDescription
                } else {
                    self.eyeItems = mappedEye
                }
                if let e = alwaysErr {
                    self.alwaysAllowedErrorMessage = e.localizedDescription
                } else {
                    self.alwaysAllowedItems = mappedAlways
                }
                if let e = downtimeErr {
                    self.downtimeErrorMessage = e.localizedDescription
                } else {
                    self.downtimeInfo = mappedDowntime
                }
                if let e = overrideErr {
                    self.overrideErrorMessage = e.localizedDescription
                } else {
                    self.overrideItems = mappedOverrides
                }
            }
        }
    }

    private func overrideAppsDescription(_ item: ScreenTimeAppOverrideItem) -> String {
        if item.apps.isEmpty {
            return L("App identifiers unavailable")
        }
        let names = item.apps.prefix(3).map { bid in
            appCatalog.app(bundleID: bid)?.name ?? bid
        }
        let joined = names.joined(separator: ", ")
        if item.apps.count > 3 {
            return joined + LF(" +%d more", item.apps.count - 3)
        }
        return joined
    }

    private func applyEyeRelief(_ item: ScreenTimeEyeReliefItem, enabled: Bool) {
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            eyeErrorMessage = L("Screen Time editing is unavailable. Run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        eyeErrorMessage = nil
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        eyeBusyKey = item.id
        eyeOperationToken += 1
        let token = eyeOperationToken
        let entity = item.entity
        let rowToken = item.rowToken
        let uid = item.uniqueIdentifier
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.eyeOperationToken else { return }
                    self.eyeBusyKey = nil
                    self.eyeErrorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_eye_relief_set(proc, entity, rowToken, uid, enabled, &err)
            DispatchQueue.main.async {
                guard token == self.eyeOperationToken else { return }
                self.eyeBusyKey = nil
                if ok {
                    if let idx = self.eyeItems.firstIndex(where: { $0.id == item.id }) {
                        self.eyeItems[idx].isEnabled = enabled
                    }
                } else {
                    self.eyeErrorMessage = err?.localizedDescription ?? L("Failed to update eye-relief setting")
                }
            }
        }
    }
}

struct ScreenTimeAppPickerView: View {
    let title: String
    let footer: String?
    let selected: [String]
    let allowsMultipleSelection: Bool
    let onDone: ([String]) -> Void
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var catalog = ScreenTimeAppCatalog.shared
    @State private var selection: Set<String>
    @State private var query = ""

    init(title: String,
         footer: String? = nil,
         selected: [String],
         allowsMultipleSelection: Bool = true,
         onDone: @escaping ([String]) -> Void) {
        self.title = title
        self.footer = footer
        self.selected = selected
        self.allowsMultipleSelection = allowsMultipleSelection
        self.onDone = onDone
        _selection = State(initialValue: Set(selected))
    }

    private var filteredApps: [ScreenTimeInstalledApp] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return catalog.apps }
        return catalog.apps.filter {
            $0.name.lowercased().contains(trimmed) ||
            $0.bundleID.lowercased().contains(trimmed)
        }
    }

    var body: some View {
        List {
            if let footer, !footer.isEmpty {
                Section {
                    Text(L(footer))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            if catalog.isLoading && catalog.apps.isEmpty {
                Section {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text(L("Loading installed apps…"))
                            .foregroundColor(.secondary)
                    }
                }
            } else if filteredApps.isEmpty {
                Section {
                    Text(catalog.apps.isEmpty ? L("No installed apps found.") : L("No apps match your search."))
                        .foregroundColor(.secondary)
                }
            } else {
                Section {
                    ForEach(filteredApps) { app in
                        Button {
                            tapped(app)
                        } label: {
                            HStack(spacing: 12) {
                                ScreenTimeAppIconView(app: app, size: 38)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(app.name)
                                            .font(.headline)
                                            .foregroundColor(.primary)
                                        if app.isSystem {
                                            Text(L("System"))
                                                .font(.caption2)
                                                .foregroundColor(.secondary)
                                        }
                                    }
                                    Text(app.bundleID)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                if selection.contains(app.bundleID) {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundColor(.accentColor)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(LF("%@, %@%@", app.name, app.bundleID,
                                               selection.contains(app.bundleID) ? ", " + L("Selected") : ""))
                    }
                } header: {
                    Text(LF("%d apps", filteredApps.count))
                }
            }
            if allowsMultipleSelection && !selection.isEmpty {
                Section {
                    Text(LF("%d selected", selection.count))
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
        }
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
        .navigationTitle(title)
        .toolbar {
            if allowsMultipleSelection {
                ToolbarItem(placement: .confirmationAction) {
                    Button(L("Done")) {
                        onDone(orderedSelection())
                        dismiss()
                    }
                }
            }
        }
        .onAppear {
            catalog.loadIfNeeded()
        }
    }

    private func orderedSelection() -> [String] {
        var ordered: [String] = catalog.apps.filter { selection.contains($0.bundleID) }.map { $0.bundleID }
        let known = Set(ordered)
        for id in selected where !known.contains(id) && selection.contains(id) {
            if !ordered.contains(id) { ordered.append(id) }
        }
        for id in selection where !ordered.contains(id) {
            ordered.append(id)
        }
        return ordered
    }

    private func tapped(_ app: ScreenTimeInstalledApp) {
        if allowsMultipleSelection {
            if selection.contains(app.bundleID) {
                selection.remove(app.bundleID)
            } else {
                selection.insert(app.bundleID)
            }
        } else {
            selection = [app.bundleID]
            onDone([app.bundleID])
            dismiss()
        }
    }
}

struct ScreenTimeGrantTimeView: View {
    @ObservedObject var mgr: laramgr
    @ObservedObject private var catalog = ScreenTimeAppCatalog.shared
    let alwaysAllowedBundleIDs: Set<String>
    let isGloballyLoading: Bool
    let onGranted: () -> Void
    @State private var selection: Set<String> = []
    @State private var query = ""
    @State private var hideAlwaysAllowed = false
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var successMessage: String?
    @State private var showConfirm = false
    @State private var operationToken = 0

    private var filteredApps: [ScreenTimeInstalledApp] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return catalog.apps.filter { app in
            if hideAlwaysAllowed && alwaysAllowedBundleIDs.contains(app.bundleID.lowercased()) {
                return false
            }
            guard !trimmed.isEmpty else { return true }
            return app.name.lowercased().contains(trimmed) ||
                   app.bundleID.lowercased().contains(trimmed)
        }
    }

    private var orderedSelection: [String] {
        var ordered: [String] = catalog.apps.filter { selection.contains($0.bundleID) }.map { $0.bundleID }
        for id in selection where !ordered.contains(id) {
            ordered.append(id)
        }
        return ordered
    }

    private var isLocked: Bool {
        isWorking || isGloballyLoading
    }

    var body: some View {
        List {
            Section {
                Text(L("Select one or more apps. Granting creates a temporary 15-minute Screen Time override for each app so it remains usable during Downtime or App Limits."))
                    .font(.footnote)
                    .foregroundColor(.secondary)
                Toggle(isOn: $hideAlwaysAllowed) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("Hide Always Allowed apps"))
                        Text(L("Only show apps that can be blocked by Downtime or App Limits."))
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                .disabled(isLocked)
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
            }

            Section(header: HeaderLabel(text: LF("Selected (%d)", selection.count), icon: "checkmark.circle")) {
                if selection.isEmpty {
                    Text(L("No apps selected. Scroll down and tap apps to select them."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                } else {
                    let chosen = orderedSelection
                    ForEach(Array(chosen.prefix(6)), id: \.self) { bundleID in
                        HStack(spacing: 10) {
                            ScreenTimeAppIconView(app: catalog.app(bundleID: bundleID), size: 30)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(catalog.app(bundleID: bundleID)?.name ?? bundleID)
                                    .font(.subheadline)
                                Text(bundleID)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            if !isLocked {
                                Button {
                                    selection.remove(bundleID)
                                    successMessage = nil
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundColor(.red)
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(LF("Remove %@", catalog.app(bundleID: bundleID)?.name ?? bundleID))
                            }
                        }
                    }
                    if chosen.count > 6 {
                        Text(LF("+%d more selected", chosen.count - 6))
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Button {
                        showConfirm = true
                    } label: {
                        if isWorking {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text(L("Granting 15 Minutes…"))
                            }
                        } else {
                            Label(LF("Give 15 Minutes to %d Apps", chosen.count), systemImage: "plus.circle.fill")
                        }
                    }
                    .disabled(isLocked || chosen.isEmpty)
                }
            }

            if catalog.isLoading && catalog.apps.isEmpty {
                Section {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text(L("Loading installed apps…"))
                            .foregroundColor(.secondary)
                    }
                }
            } else if filteredApps.isEmpty {
                Section {
                    Text(catalog.apps.isEmpty ? L("No installed apps found.") : L("No apps match your search."))
                        .foregroundColor(.secondary)
                }
            } else {
                Section(header: HeaderLabel(text: LF("%d apps", filteredApps.count), icon: "square.grid.2x2")) {
                    ForEach(filteredApps) { app in
                        Button {
                            toggle(app)
                        } label: {
                            HStack(spacing: 12) {
                                ScreenTimeAppIconView(app: app, size: 38)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(app.name)
                                            .font(.headline)
                                            .foregroundColor(.primary)
                                        if alwaysAllowedBundleIDs.contains(app.bundleID.lowercased()) {
                                            Text(L("Always Allowed"))
                                                .font(.caption2)
                                                .foregroundColor(.green)
                                        } else if app.isSystem {
                                            Text(L("System"))
                                                .font(.caption2)
                                                .foregroundColor(.secondary)
                                        }
                                    }
                                    Text(app.bundleID)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                if selection.contains(app.bundleID) {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundColor(.accentColor)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(isLocked)
                        .accessibilityLabel(LF("%@, %@%@", app.name, app.bundleID,
                                               selection.contains(app.bundleID) ? ", " + L("Selected") : ""))
                    }
                }
            }
        }
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
        .navigationTitle(L("Give +15 Minutes"))
        .onAppear {
            catalog.loadIfNeeded()
        }
        .onChange(of: selection) { _ in
            successMessage = nil
        }
        .confirmationDialog(L("Give +15 Minutes?"),
                            isPresented: $showConfirm,
                            titleVisibility: .visible) {
            Button(LF("Give 15 Minutes to %d Apps", orderedSelection.count)) {
                grant()
            }
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("This immediately creates temporary Screen Time override blueprints for the selected apps."))
        }
    }

    private func toggle(_ app: ScreenTimeInstalledApp) {
        guard !isLocked else { return }
        if selection.contains(app.bundleID) {
            selection.remove(app.bundleID)
        } else {
            selection.insert(app.bundleID)
        }
    }

    private func grant() {
        errorMessage = nil
        successMessage = nil
        let ids = orderedSelection
        guard !ids.isEmpty else { return }
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        isWorking = true
        operationToken += 1
        let token = operationToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.operationToken else { return }
                    self.isWorking = false
                    self.errorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_app_overrides_grant(proc, ids, 15, &err)
            DispatchQueue.main.async {
                guard token == self.operationToken else { return }
                self.isWorking = false
                if ok {
                    self.selection.removeAll()
                    self.successMessage = LF("Granted 15 minutes to %d app(s).", ids.count)
                    self.onGranted()
                } else {
                    self.errorMessage = err?.localizedDescription ?? L("Failed to grant temporary app override")
                }
            }
        }
    }
}

struct ScreenTimeAlwaysAllowedEditorView: View {
    @ObservedObject var mgr: laramgr
    @ObservedObject private var catalog = ScreenTimeAppCatalog.shared
    let item: ScreenTimeAlwaysAllowedItem
    let isGloballyLoading: Bool
    let onSaved: (ScreenTimeAlwaysAllowedItem) -> Void
    @State private var apps: [String]
    @State private var originalApps: [String]
    @State private var newBundleID: String = ""
    @State private var showAppPicker = false
    @State private var showManualEntry = false
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var successMessage: String?
    @State private var saveToken = 0
    @State private var showSaveConfirm = false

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
                Text(LF("Mode preserved: %@", item.mode))
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            if item.exemptApps.isEmpty {
                Text(L("ExemptApps preserved (empty)"))
                    .font(.caption2)
                    .foregroundColor(.secondary)
            } else {
                Text(LF("ExemptApps preserved: %@", item.exemptApps.joined(separator: ", ")))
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
                    Text(L("No Always Allowed apps configured."))
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                ForEach(apps, id: \.self) { app in
                    let info = catalog.app(bundleID: app)
                    HStack(spacing: 10) {
                        ScreenTimeAppIconView(app: info, size: 32)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(info?.name ?? app)
                                .font(.subheadline)
                            if info != nil {
                                Text(app)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        Spacer(minLength: 8)
                        Button {
                            remove(app)
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundColor(.red)
                        }
                        .buttonStyle(.borderless)
                        .disabled(isLocked)
                        .accessibilityLabel(LF("Remove %@", info?.name ?? app))
                    }
                }
                Button {
                    showAppPicker = true
                } label: {
                    Label(L("Choose Installed Apps…"), systemImage: "plus.circle")
                }
                .disabled(isLocked)
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showManualEntry.toggle()
                    }
                } label: {
                    Label(showManualEntry ? L("Hide Custom Bundle ID") : L("Add Custom Bundle ID…"),
                          systemImage: "keyboard")
                }
                .disabled(isLocked)
                if showManualEntry {
                    HStack(spacing: 8) {
                        TextField(L("com.example.app"), text: $newBundleID)
                            .font(.system(.footnote, design: .monospaced))
                            .autocorrectionDisabled(true)
                            .textInputAutocapitalization(.never)
                            .disabled(isLocked)
                        Button(L("Add")) {
                            addBundleID()
                        }
                        .disabled(isLocked || newBundleID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
                if apps != originalApps {
                    Text(L("Unsaved changes"))
                        .font(.caption)
                        .foregroundColor(.orange)
                }
                Button {
                    showSaveConfirm = true
                } label: {
                    if isSaving {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(L("Saving…"))
                        }
                    } else {
                        Label(L("Save Always Allowed Apps"), systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isLocked || apps == originalApps)
            }
        }
        .padding(.vertical, 4)
        .confirmationDialog(L("Save Always Allowed apps?"),
                            isPresented: $showSaveConfirm,
                            titleVisibility: .visible) {
            Button(L("Save Always Allowed Apps"), role: .destructive) {
                save()
            }
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("This immediately updates the Always Allowed app payload for this row."))
        }
        .sheet(isPresented: $showAppPicker) {
            NavigationStack {
                ScreenTimeAppPickerView(
                    title: L("Always Allowed Apps"),
                    footer: L("Select the apps that should stay available during Downtime and App Limits."),
                    selected: apps,
                    allowsMultipleSelection: true
                ) { chosen in
                    apps = chosen
                    errorMessage = nil
                    successMessage = nil
                }
            }
        }
        .onAppear {
            catalog.loadIfNeeded()
        }
        .onChange(of: item.apps) { newApps in
            // Only adopt parent reload data when the user has no unsaved edits
            // and no save is in flight; never clobber an active draft or clear a
            // just-set success message for the same saved value.
            guard !self.isSaving, self.apps == self.originalApps else { return }
            guard newApps != self.apps else { return }
            self.apps = newApps
            self.originalApps = newApps
            self.errorMessage = self.item.errorText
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
            errorMessage = LF("Invalid bundle ID syntax: %@", candidate)
            successMessage = nil
            return
        }
        if apps.contains(where: { $0.caseInsensitiveCompare(candidate) == .orderedSame }) {
            errorMessage = LF("Bundle ID is already in the list: %@", candidate)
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
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let targetIdentifier = item.identifier
        let targetApps = apps
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        isSaving = true
        saveToken += 1
        let token = saveToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.saveToken else { return }
                    self.isSaving = false
                    self.errorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_always_allowed_save(proc, targetIdentifier, targetApps, &err)
            DispatchQueue.main.async {
                guard token == self.saveToken else { return }
                self.isSaving = false
                if ok {
                    self.originalApps = targetApps
                    self.apps = targetApps
                    self.successMessage = L("Saved and read back from ScreenTime CoreData. Screen Time may apply changes asynchronously.")
                    let updated = ScreenTimeAlwaysAllowedItem(identifier: self.item.identifier,
                                                              type: self.item.type,
                                                              dsid: self.item.dsid,
                                                              apps: targetApps,
                                                              exemptApps: self.item.exemptApps,
                                                              mode: self.item.mode,
                                                              errorText: nil,
                                                              rowToken: self.item.rowToken,
                                                              id: self.item.id)
                    self.onSaved(updated)
                } else {
                    self.errorMessage = err?.localizedDescription ?? L("Failed to save Always Allowed apps")
                }
            }
        }
    }
}

struct ScreenTimeDowntimeEditorView: View {
    @ObservedObject var mgr: laramgr
    let baseInfo: ScreenTimeDowntimeInfo
    let isGloballyLoading: Bool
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
    @State private var savedPolicyMode: String
    @State private var showSaveConfirm = false
    @State private var saveToken = 0

    init(mgr: laramgr,
         info: ScreenTimeDowntimeInfo,
         isGloballyLoading: Bool = false,
         onSaved: @escaping (ScreenTimeDowntimeInfo) -> Void) {
        self.mgr = mgr
        self.baseInfo = info
        self.isGloballyLoading = isGloballyLoading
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
        let canonicalInitial = screenTimeCanonicalDowntimeMode(initialMode)
        let policySelection = canonicalInitial ?? (initialMode.isEmpty ? "Ask" : initialMode)
        _enabled = State(initialValue: info.enabled)
        _policyModeSelection = State(initialValue: policySelection)
        _daySchedules = State(initialValue: normalizedDays)
        _commonStartTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: defaultSH, minute: defaultSM))
        _commonEndTime = State(initialValue: ScreenTimeDowntimeEditorView.dateForTime(hour: defaultEH, minute: defaultEM))
        _baselineEnabled = State(initialValue: info.enabled)
        _baselinePolicyMode = State(initialValue: canonicalInitial ?? initialMode)
        _baselineDaySchedules = State(initialValue: normalizedDays)
        _savedPolicyMode = State(initialValue: initialMode)
    }

    private static let floatingGMTTimeZone = TimeZone(secondsFromGMT: 0) ?? TimeZone(identifier: "UTC") ?? .current
    private static let floatingGMTCalendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = floatingGMTTimeZone
        return calendar
    }()

    private static func dateForTime(hour: Int, minute: Int) -> Date {
        var comps = DateComponents()
        comps.calendar = floatingGMTCalendar
        comps.timeZone = floatingGMTTimeZone
        comps.year = 2001
        comps.month = 1
        comps.day = 1
        comps.hour = max(0, min(23, hour))
        comps.minute = max(0, min(59, minute))
        comps.second = 0
        return floatingGMTCalendar.date(from: comps) ?? Date(timeIntervalSince1970: 978307200)
    }

    private static func hourMinute(from date: Date) -> (Int, Int) {
        let comps = floatingGMTCalendar.dateComponents([.hour, .minute], from: date)
        return (comps.hour ?? 0, comps.minute ?? 0)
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
                    self.successMessage = nil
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
                let (hour, minute) = ScreenTimeDowntimeEditorView.hourMinute(from: newDate)
                if isStart {
                    self.daySchedules[idx].startHour = hour
                    self.daySchedules[idx].startMinute = minute
                } else {
                    self.daySchedules[idx].endHour = hour
                    self.daySchedules[idx].endMinute = minute
                }
                self.successMessage = nil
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
        savedPolicyMode
    }

    private var policySelectionValid: Bool {
        screenTimeCanonicalDowntimeMode(policyModeSelection) != nil
    }

    private var canonicalPolicySelection: String? {
        screenTimeCanonicalDowntimeMode(policyModeSelection)
    }

    private var policyModeForSave: String? {
        guard baseInfo.policyAvailable, policyDirty, let mode = canonicalPolicySelection else { return nil }
        return mode
    }

    private var policyDirty: Bool {
        guard baseInfo.policyAvailable, let canonical = canonicalPolicySelection else { return false }
        let baseline = screenTimeCanonicalDowntimeMode(baselinePolicyMode) ?? baselinePolicyMode
        return canonical.caseInsensitiveCompare(baseline) != .orderedSame
    }

    private var scheduleChanged: Bool {
        baseInfo.schedulePresent && !schedulesEquivalent(daySchedules, baselineDaySchedules)
    }

    private var hasEqualStartEnd: Bool {
        daySchedules.contains { day in
            day.active && day.startHour == day.endHour && day.startMinute == day.endMinute
        }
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
                        Text(LF("type: %@", baseInfo.type))
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Text(L("Save writes the Downtime blueprint and reads it back from ScreenTime CoreData. Old schedule and behavior payload are backed up as a plist in Documents/ScreenTimeBackups before saving (save aborts if backup fails); Screen Time may apply changes asynchronously."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            Section(header: HeaderLabel(text: L("Downtime Enabled"), icon: "moon.fill")) {
                Toggle(L("Enable Downtime"), isOn: $enabled)
                    .disabled(isWorking || isGloballyLoading)
                    .onChange(of: enabled) { _ in self.successMessage = nil }
            }

            Section(header: HeaderLabel(text: L("Behavior Mode"), icon: "hand.raised")) {
                if baseInfo.policyAvailable {
                    Picker(L("Behavior Mode"), selection: $policyModeSelection) {
                        Text(L("Ask for More Time (Ask)")).tag("Ask")
                        Text(L("Block at Downtime (Block)")).tag("Block")
                    }
                    .disabled(isWorking || isGloballyLoading)
                    .onChange(of: policyModeSelection) { _ in self.successMessage = nil }
                    Text(LF("Current saved mode: %@ (%@) · %@", screenTimeDowntimeBehaviorLabel(currentPolicyMode), currentPolicyMode, baseInfo.policyIdentifier))
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if !policySelectionValid {
                        Text(LF("Current mode \"%@\" is not Ask or Block; choose a supported mode to change it.", policyModeSelection))
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    if !baseInfo.policyWarning.isEmpty {
                        Text(LF("Policy warning: %@", baseInfo.policyWarning))
                            .font(.caption2)
                            .foregroundColor(.orange)
                    }
                    if !baseInfo.policyCategories.isEmpty || !baseInfo.policyCategoriesVersion2.isEmpty {
                        Text(LF("Policy categories preserved (%d / v2: %d)", baseInfo.policyCategories.count, baseInfo.policyCategoriesVersion2.count))
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Text(L("Saving changes only Payload.Mode; Categories, CategoriesVersion2, ExemptApps, and all other keys are preserved and ServerHash is recomputed."))
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                    Text(baseInfo.policyError.isEmpty
                         ? L("Downtime policy configuration row unavailable; behavior mode editing is disabled. Enabled/schedule edits can still be saved.")
                         : LF("Downtime policy mode unavailable: %@. Enabled/schedule edits can still be saved.", baseInfo.policyError))
                        .font(.footnote)
                        .foregroundColor(.orange)
                }
            }

            if baseInfo.schedulePresent {
                Section(header: HeaderLabel(text: L("Schedule (Per Day)"), icon: "clock")) {
                    Text(L("Screen Time stores these as floating GMT year-1 timestamps. Times below are shown and saved as floating wall-clock values with no local timezone conversion."))
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if schedulesAreMixed(daySchedules) {
                        Text(L("Active days currently use different start/end times."))
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    ForEach(0..<7, id: \.self) { day in
                        VStack(alignment: .leading, spacing: 4) {
                            Toggle(screenTimeWeekdayLabel(day), isOn: activeBinding(day: day))
                                .disabled(isWorking || isGloballyLoading)
                            if self.daySchedules[self.indexForDay(day)].active {
                                DatePicker(L("Start Time"), selection: dateBinding(day: day, isStart: true), displayedComponents: .hourAndMinute)
                                    .environment(\.timeZone, ScreenTimeDowntimeEditorView.floatingGMTTimeZone)
                                    .accessibilityLabel(LF("%@ Start Time", screenTimeWeekdayLabel(day)))
                                    .disabled(isWorking || isGloballyLoading)
                                DatePicker(L("End Time"), selection: dateBinding(day: day, isStart: false), displayedComponents: .hourAndMinute)
                                    .environment(\.timeZone, ScreenTimeDowntimeEditorView.floatingGMTTimeZone)
                                    .accessibilityLabel(LF("%@ End Time", screenTimeWeekdayLabel(day)))
                                    .disabled(isWorking || isGloballyLoading)
                            }
                        }
                    }
                    if hasEqualStartEnd {
                        Text(L("Active days must have different start and end times."))
                            .font(.caption)
                            .foregroundColor(.red)
                    }
                    if activeDayCount == 0 {
                        Text(L("No active days selected; saving clears all schedule day fields."))
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                }

                Section(header: HeaderLabel(text: L("Apply Common Time"), icon: "arrow.triangle.branch")) {
                    DatePicker(L("Common Start"), selection: $commonStartTime, displayedComponents: .hourAndMinute)
                        .environment(\.timeZone, ScreenTimeDowntimeEditorView.floatingGMTTimeZone)
                        .disabled(isWorking || isGloballyLoading)
                    DatePicker(L("Common End"), selection: $commonEndTime, displayedComponents: .hourAndMinute)
                        .environment(\.timeZone, ScreenTimeDowntimeEditorView.floatingGMTTimeZone)
                        .disabled(isWorking || isGloballyLoading)
                    Button {
                        applyCommonTimeToActiveDays()
                    } label: {
                        Label(L("Apply Times to All Active Days"), systemImage: "arrow.down.circle")
                    }
                    .disabled(isWorking || activeDayCount == 0)
                }
            } else {
                Section(header: HeaderLabel(text: L("Schedule"), icon: "clock")) {
                    Text(L("This Downtime blueprint has no BlueprintSchedule attached. Only enabled and behavior mode can be saved until a schedule exists."))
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
                    Text(L("Unsaved changes"))
                        .font(.caption)
                        .foregroundColor(.orange)
                }
                Button {
                    showSaveConfirm = true
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(L("Working…"))
                        }
                    } else {
                        Label(L("Save Downtime Settings"), systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isWorking || isGloballyLoading || !hasChanges || hasEqualStartEnd)
            } footer: {
                Text(L("Save updates Blueprint.enabled, per-day BlueprintSchedule start/end NSDates via the dayNStart/dayNEnd setters, and optionally bedtime_configuration_* Payload.Mode. Old values are backed up first, the DB is verified after save, and failures trigger automatic rollback from the in-memory snapshot."))
            }
        }
        .navigationTitle(L("Edit Downtime"))
        .confirmationDialog(L("Apply Downtime changes?"),
                            isPresented: $showSaveConfirm,
                            titleVisibility: .visible) {
            Button(L("Save Downtime Settings"), role: .destructive) {
                save()
            }
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("This immediately updates the Screen Time Downtime blueprint and optionally its behavior mode."))
        }
    }

    private func applyCommonTimeToActiveDays() {
        let (sh, sm) = ScreenTimeDowntimeEditorView.hourMinute(from: commonStartTime)
        let (eh, em) = ScreenTimeDowntimeEditorView.hourMinute(from: commonEndTime)
        for idx in daySchedules.indices where daySchedules[idx].active {
            daySchedules[idx].startHour = sh
            daySchedules[idx].startMinute = sm
            daySchedules[idx].endHour = eh
            daySchedules[idx].endMinute = em
        }
        successMessage = nil
    }

    private func save() {
        errorMessage = nil
        successMessage = nil
        guard hasEqualStartEnd == false else {
            errorMessage = L("Active days must have different start and end times.")
            return
        }
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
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
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        isWorking = true
        saveToken += 1
        let token = saveToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.saveToken else { return }
                    self.isWorking = false
                    self.errorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_downtime_save(proc,
                                              targetIdentifier,
                                              targetEnabled,
                                              updateSchedule,
                                              dayPayload,
                                              targetPolicyMode,
                                              &err)
            DispatchQueue.main.async {
                guard token == self.saveToken else { return }
                self.isWorking = false
                if ok {
                    self.baselineEnabled = targetEnabled
                    let normalized: [ScreenTimeDowntimeDay]
                    if updateSchedule {
                        normalized = targetDays.map { day -> ScreenTimeDowntimeDay in
                            var copy = day
                            if !copy.active {
                                copy.startHour = 0
                                copy.startMinute = 0
                                copy.endHour = 0
                                copy.endMinute = 0
                            }
                            return copy
                        }
                        self.baselineDaySchedules = normalized
                    } else {
                        normalized = targetDays
                    }
                    if let mode = targetPolicyMode {
                        self.baselinePolicyMode = mode
                        self.savedPolicyMode = mode
                    }
                    self.successMessage = L("Saved and read back from ScreenTime CoreData. Screen Time may apply changes asynchronously.")
                    var updated = self.baseInfo
                    updated.enabled = targetEnabled
                    if updateSchedule {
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
                    self.errorMessage = err?.localizedDescription ?? L("Failed to save downtime settings")
                }
            }
        }
    }
}

struct ScreenTimeRestrictionEditorView: View {
    @ObservedObject var mgr: laramgr
    let identifier: String
    let type: String
    let rowToken: String
    let isGloballyLoading: Bool
    @State private var payloadXML: String
    @State private var originalXML: String
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var successMessage: String?
    @State private var operationToken = 0
    @State private var showSaveConfirm = false

    init(mgr: laramgr, item: ScreenTimeRestrictionItem, isGloballyLoading: Bool = false) {
        self.mgr = mgr
        self.identifier = item.identifier
        self.type = item.type
        self.rowToken = item.rowToken
        self.isGloballyLoading = isGloballyLoading
        _payloadXML = State(initialValue: item.payloadXML)
        _originalXML = State(initialValue: item.payloadXML)
        _errorMessage = State(initialValue: item.errorText)
    }

    private var isLocked: Bool {
        isWorking || isGloballyLoading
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
                    Text(L("Editing the Payload plist directly. Any key or value type can be changed; there is no schema validation and changes are applied on Save after confirmation. Payloads are limited to 4 MiB and unsupported/control-character strings are rejected."))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }

            Section(header: HeaderLabel(text: L("Payload (XML plist)"), icon: "doc.text")) {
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
                    .disabled(isLocked)
                if payloadXML != originalXML {
                    Text(L("Unsaved changes"))
                        .font(.caption)
                        .foregroundColor(.orange)
                }
            }

            Section {
                Button {
                    showSaveConfirm = true
                } label: {
                    if isWorking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(L("Working…"))
                        }
                    } else {
                        Label(L("Save Payload"), systemImage: "square.and.arrow.down")
                    }
                }
                .disabled(isLocked || payloadXML == originalXML)

                Button {
                    reload()
                } label: {
                    Label(L("Reload from ScreenTimeAgent"), systemImage: "arrow.clockwise")
                }
                .disabled(isLocked)
            } footer: {
                Text(L("Save parses the XML plist, replaces the row's Payload, recomputes ServerHash = SHA-1 of the sorted-key XML plist, backs up the old payload, saves through ScreenTimeAgent, and verifies the refetched bytes. If verification fails, the old payload is restored automatically when possible."))
            }
        }
        .navigationTitle(L("Edit Payload"))
        .onChange(of: payloadXML) { _ in
            self.successMessage = nil
        }
        .confirmationDialog(L("Save payload changes?"),
                            isPresented: $showSaveConfirm,
                            titleVisibility: .visible) {
            Button(L("Save Payload"), role: .destructive) {
                save()
            }
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("This replaces the row's Payload and applies immediately through ScreenTimeAgent. Incorrect edits can break Screen Time."))
        }
    }

    private func save() {
        errorMessage = nil
        successMessage = nil
        guard payloadXML != originalXML else { return }
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let xml = payloadXML
        let targetIdentifier = identifier
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        isWorking = true
        operationToken += 1
        let token = operationToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.operationToken else { return }
                    self.isWorking = false
                    self.errorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let ok = screentime_restrictions_save(proc, targetIdentifier, xml, &err)
            DispatchQueue.main.async {
                guard token == self.operationToken else { return }
                self.isWorking = false
                if ok {
                    self.originalXML = xml
                    self.successMessage = L("Saved and read back from ScreenTime CoreData. Screen Time may apply changes asynchronously.")
                } else {
                    self.errorMessage = err?.localizedDescription ?? L("Save failed (no error message)")
                }
            }
        }
    }

    private func reload() {
        errorMessage = nil
        successMessage = nil
        guard let proc = ScreenTimeBridge.usableProc(mgr) else {
            errorMessage = L("Unavailable: run Exploit, Initialize System, and initialize a live SpringBoard RemoteCall session first.")
            return
        }
        let targetIdentifier = identifier
        let targetRowToken = rowToken
        let generation = mgr.lifecycleGeneration
        let mgrSnapshot = mgr
        isWorking = true
        operationToken += 1
        let token = operationToken
        ScreenTimeBridge.queue.async {
            if ScreenTimeBridge.isStale(mgrSnapshot, generation: generation, proc: proc) {
                let aborted = ScreenTimeBridge.abortedError()
                DispatchQueue.main.async {
                    guard token == self.operationToken else { return }
                    self.isWorking = false
                    self.errorMessage = aborted.localizedDescription
                }
                return
            }
            var err: NSError?
            let raw = screentime_restrictions_list(proc, &err)
            let rows: [[String: Any]] = raw ?? []
            DispatchQueue.main.async {
                guard token == self.operationToken else { return }
                self.isWorking = false
                if let e = err {
                    self.errorMessage = e.localizedDescription
                    return
                }
                let matches = rows.filter { dict in
                    let rowToken = (dict["rowToken"] as? String) ?? ""
                    if !targetRowToken.isEmpty && !rowToken.isEmpty {
                        return rowToken == targetRowToken
                    }
                    return (dict["identifier"] as? String) == targetIdentifier
                }
                guard matches.count == 1, let row = matches.first else {
                    self.errorMessage = matches.count > 1
                        ? LF("Multiple rows match in ScreenTimeAgent: %@; refusing to guess", targetIdentifier)
                        : LF("Row not found in ScreenTimeAgent: %@", targetIdentifier)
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
                self.successMessage = L("Reloaded payload from ScreenTimeAgent.")
            }
        }
    }
}
