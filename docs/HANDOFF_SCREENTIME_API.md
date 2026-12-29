# Handoff — Screen Time restrictions: API route

Last updated: 2026-12-29 (post-audit hardening, offline implementation).

**Status:** The earlier approved one-off write (`allowAppRemoval` → true) was
completed via the Screen Time API route; its details and rollback payload hashes
are recorded below. The in-app experimental editor and bridge have since been
hardened with serialization, rollback, backups, and validation. This document
separates **live-validated facts** from **implemented but not yet device-tested**
behavior. Personal device identifiers, DSIDs, tailnet addresses, and host-local
paths from the original investigation are omitted/genericized.

See also `docs/RMADMINSTORE_SCREENTIME.md` for the restriction inventory, Store
paths, `remotemanagementd` access details, and ServerHash notes.

## Completed write — 2026-12-28

- Target row: `BlueprintConfiguration` identifier
  `digital_health_restrictions.<family-dsid>.application.store`
  (`type = application.store`; the family DSID is intentionally redacted here).
- Old payload: 314 bytes, `Payload = { allowAppRemoval: false,
  forceITunesStorePasswordEntry: true }`,
  `ServerHash = eef0f53a4a94616af5dedf8c7c84db3c6a61c255`.
- New payload: same 314 bytes; byte 211 (`0xd3`) `0x08` → `0x09`;
  `Payload = { allowAppRemoval: true, forceITunesStorePasswordEntry: true }`;
  recomputed `ServerHash = 8d2b6f92348ae237e9be9a821f78191de363f79d`
  (SHA-1 of the XML plist of `Payload`).
- Rollback/new payload blobs were kept in local (uncommitted) workspace
  artifacts under `.jj-opencode/artifacts/`:
  `allowAppRemoval-old-payload.bin` and `allowAppRemoval-new-payload.bin`.
- All other restriction rows were verified unchanged (26 rows before/after).

How it was done (all inside ScreenTimeAgent via lara RemoteCall):

1. The live ScreenTimeAgent process had no `Daemon`/`STDaemonPersistenceController`
   instance. Created one with `+[ScreenTimeAgent.DaemonFactory makeDaemon]`,
   called `-[Daemon start]`, then read the `ConcreteDependencyFactory`
   `$__lazy_storage_$_persistenceController` ivar (`STDaemonPersistenceController`)
   and called `-viewContext`.
2. Fetched `BlueprintConfiguration` (note: actual CoreData entity name is
   **`BlueprintConfiguration`**, *not* `STBlueprintConfiguration`; `Blueprint`
   is likewise unprefixed in CoreData, while the SQLite tables are
   `ZBLUEPRINTCONFIGURATION`/`ZBLUEPRINT`).
3. Built an `NSData` from the patched 314-byte bplist and called
   `-[row setPayloadPlist:]`.
4. Saved via `-[STDaemonPersistenceController saveContext:error:]`
   (signature `B32@0:8@16^@24`); returned YES with `error = NULL`.
5. Called `-[NSManagedObjectContext refreshAllObjects]`, fetched again:
   target row read back the new payload byte-for-byte (`314` bytes), and all 25
   other rows' payloads were identical. 26 rows before/after.

Important implementation notes (historical investigation, still relevant):

- Direct new `NSPersistentStoreCoordinator` + `addPersistentStoreWithType:`
  against `RMAdminStore-Local.sqlite` throws an uncaught CoreData NSException
  and aborts ScreenTimeAgent. Do **not** do that.
- NSXPCStore client route (`com.apple.ScreenTimeAgent.persistence`) fails with
  `NSCocoaErrorDomain 134070` `insufficient permission`.
- Never instantiate a second `STDaemonPersistenceController` inside
  ScreenTimeAgent; it aborted with `SIGABRT`. Use the existing
  `DaemonFactory`/`ConcreteDependencyFactory` path above.
- `NSInvocation` path validated; method type encodings can begin with
  qualifiers (`r*`) — strip `[rnoONRVA]+`.
- `mach_vm_region` can return a zero-size submap entry; skip it by advancing
  `+0x1000` when enumerating memory regions.

## RemoteCall object-return fault — root cause (historical research notes)

The earlier `objc_msgSend` return fault was **not CoreData-specific**. It was
`objc_autoreleaseReturnValue` (libobjc, `0x19a413ef0`) inspecting the caller's
instruction at the return address. lara's RemoteCall sets `LR = 0x401` for every
call; page 0 is unmapped, so any ObjC method returning an object through ARC's
`objc_autoreleaseReturnValue` faults reading address `0x401`
(`pc≈0x19a413f7c`, `lr≈0x19a413f24`, `EXC_BAD_ACCESS 0x1/0x401`).

- Confirmed with `-[NSPersistentStoreDescription type]` after
  `+[STPersistenceConfiguration localPersistentXPCStoreDescription]` succeeded.
  `localPersistentXPCStoreDescription` and `description` work because they do
  not go through that return path.
- The fault kills/restarts `ScreenTimeAgent` (observed pid change on the next
  attach). It did not reboot the phone.
- `localPersistentXPCStoreDescription` returned
  `<NSPersistentStoreDescription: ...> (type: NSXPCStore, url: file:///dev/null)`.
- A target-side `NSMethodSignature`/`NSInvocation` trampoline (remote invocation
  through `invoke`/`getReturnValue:`) avoids this fault and is what the current
  `screentime.m` bridge uses. Validated with `-[NSMutableString description]`.
- Target trampoline/anonymous-memory details from the investigation: `callAddr`
  applies `nativestrip()` to the function address; with the 39-bit VA profile,
  anonymous `mmap` addresses above `0x4000000000` were sign-extended to an
  invalid high address, so low-address target allocation is required if adding
  trampolines. Code-page patching of `__TEXT` via remote write faults on
  instruction fetch; `mprotect` adding write on `__TEXT` is rejected. These are
  historical constraints; the current bridge does not inject trampolines.

### Local store facts

- `STPersistenceConfiguration` `localPersistentXPCStoreDescription`:
  - `type` = `NSXPCStore`
  - `URL` = `file:///dev/null`
  - `configuration` = `Local`
  - options: `NSXPCStoreServiceName = "com.apple.ScreenTimeAgent.persistence"`,
    `NSXPCStoreDaemonize = 1`, history tracking + remote-change options on.
- `persistentStoreURLForConfigurationName:@"Local"` =
  `file:///var/mobile/Library/Application%20Support/com.apple.remotemanagementd/RMAdminStore-Local.sqlite`
- Building a **client** `NSPersistentStoreCoordinator` in ScreenTimeAgent with
  the NSXPCStore description fails with `NSCocoaErrorDomain` code `134070`
  (`insufficient permission`).

## Device / lara lifecycle notes (genericized)

- Reference device: iPhone on iOS 27.0.1; lara USB debug build. Device/network
  identifiers from the original session are intentionally not recorded here.
- lara must be able to run RemoteCall work. Historically lara stayed in the
  foreground for RemoteCall work; backgrounding entered the lifecycle handler
  which destroys daemon RemoteCall sessions and clears `rcready`. With the
  persistent daemon feature (`docs/DAEMON_AUTOMATION.md`), background teardown
  is conditional on KeepAlive health, so the old absolute "backgrounding always
  tears down" wording is no longer accurate. Long-running Screen Time RemoteCall
  operations still race lifecycle teardown; the UI serializes bridge work and
  checks `sbProc`/target liveness before and after each call, but a background
  transition during an active remote call is still not atomic.
- After a device reboot re-run lara exploit + Initialize System to restore
  `dsready/vfs/sbx`.

## API route findings

### Screen Time stack / which process owns what

- The SQLite DB schema matches `ScreenTime.momd`, with CoreData entity names
  `Blueprint`, `BlueprintConfiguration`, `CoreUser`, etc. (not `STBlueprint` /
  `STBlueprintConfiguration`). The store is at
  `/private/var/mobile/Library/Application Support/com.apple.remotemanagementd/RMAdminStore-Local.sqlite`.
- `ScreenTimeAgent` (`/System/Library/PrivateFrameworks/ScreenTimeCore.framework/ScreenTimeAgent`)
  is the CoreData owner/applier. `ScreenTimeSettingsAgent`
  (`.../ScreenTimeSettingsFoundation.framework/ScreenTimeSettingsAgent`) is the
  Settings-side XPC backend. Persistent history writers include
  `ScreenTimeAgent` and `Preferences`.
- `remotemanagementd` only loads RemoteManagement framework classes, not
  ScreenTimeCore (`STPersistenceController` is not present there).

### Safe wake for ScreenTimeAgent RC attach

A normal RC attach to `ScreenTimeAgent` fails when its threads are idle and the
injected guard AST never runs; lara's built-in wake-timer XPC wake also failed.
The working approach is to pulse the
`com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification` Darwin
notification during RC init (implemented in `stx_attach_agent`) and use
`RemoteCall` with target-side `NSInvocation` for object-returning calls.

Historical pitfalls (still valid):

- Never pass a raw/stripped lara function pointer as a `dispatch_after_f` work
  function: arm64e PAC rejects it when GCD calls it, crashing lara and possibly
  rebooting the device. Use a signed symbol pointer when scheduling callbacks.
- Do not schedule callbacks before `initSpringboard` succeeds; if lara is in the
  background, `initSpringboard` returns `ok:false, rcready:false`.

### ScreenTimeAgent class/API surface discovered

Runtime introspection shows these classes/methods:

- `STPersistenceConfiguration`: `managedObjectModel`,
  `managedObjectModelURL`, `getLocalPersistentXPCStoreDescription`,
  `localPersistentXPCStoreDescription`,
  `persistentStoreDescriptionForConfigurationName:type:`,
  `persistentStoreURLForConfigurationName:`.
- `STPersistenceController`: `initWithPersistentContainer:persistentStoreChangeHandler:notificationDebouncer:`,
  `newBackgroundContext`, `performBackgroundTask:`,
  `performBackgroundTaskAndWait:`, `viewContext`, `saveContext:error:`,
  `persistentContainer`, `localStore`, `cloudStore`.
- `STDaemonPersistenceController` (subclass): `init`, `viewContext`,
  `newBackgroundContext`, `resume`, `_loadLocalPersistentStore`,
  `hasStoreLoaded`, etc.
- `Blueprint`/`STBlueprint` class methods:
  `fetchRequestForBlueprintsOfType:`,
  `fetchRequestMatchingBlueprintsForUserWithDSID:ofType:fromOrganization:`,
  `fetchRequestMatchingBlueprintsForUserWithDSID:ofType:withIdentifier:fromOrganization:`,
  `saveRestrictionsBlueprintWithValuesForPresetRestrictions:forUser:error:`,
  `disableRestrictionsBlueprintForUser:error:`,
  `createBlueprintWithType:user:`, `_updateConfiguration:withDeclaration:context:error:`.
- `BlueprintConfiguration`/`STBlueprintConfiguration`:
  `identifier`, `type`, `payloadPlist`, `blueprint`, `syncableRootObject`,
  `hash`; class methods `fetchOrCreateWithDictionaryRepresentation:inContext:error:`,
  `fetchRequestMatchingBlueprintsConfigurationForBlueprint:ofType:includeTombstones:`,
  `blueprintConfigurationTypeForDeclaration:`; instance methods
  `dictionaryRepresentation`, `updateWithDictionaryRepresentation:`,
  `cemConfiguration`, `setCemConfiguration:`.
- `STRestrictions` model/DTO properties include `isEnabled`,
  `allowDeletingApps` (ScreenTime-legacy name for app removal; payload key is
  `allowAppRemoval`), and the other restriction flags listed in
  `docs/RMADMINSTORE_SCREENTIME.md`.
- `STRestrictionsFetcher`,
  `STScreenTimeOrganizationController`,
  `STScreenTimeAgentConnection` as described in the original investigation.

### What did NOT work / hazards

- Creating a new `STDaemonPersistenceController` inside ScreenTimeAgent caused
  `SIGABRT`; do not do it.
- Direct `STPersistenceConfiguration` calls that return objects through
  `objc_autoreleaseReturnValue` originally faulted because of the `LR=0x401`
  issue above; resolved by the `NSInvocation` path.
- `ScreenTimeSettingsAgent` synthetic worker attach hit a pinned thread-port
  guard (`KERN_DENIED`, `EXC_GUARD`); original-thread mode was investigated but
  is not used by the current bridge.
- Backgrounding/reboot resets; re-run exploit + Initialize System afterward.
- Broken RemoteCall sessions skip target autorelease-pool pop/arena free as a
  safety tradeoff; that leaves memory in ScreenTimeAgent until it restarts
  (documented in code).
- CoreData `viewContext` is a main-queue context in standard CoreData, while
  this bridge executes RemoteCall-injected code on the target thread parked by
  RemoteCall (not guaranteed to be the main queue). Executing fetches/mutations
  directly on it is a confinement risk; all lara bridge calls are serialized and
  failures roll back/refresh, but the bridge cannot marshal a block to the
  context queue without target code injection. This remains an unproven device
  assumption (live writes succeeded; CoreData concurrency-debug has not been
  validated). See "Current implementation" for the mitigation.

## Historical next steps (SUPERSEDED — do not execute)

The original handoff contained raw-byte/SQLite fallback instructions for the
`allowAppRemoval` experiment, including editing byte `211` (`0xd3`) from `0x08`
to `0x09` and recomputing `ServerHash`. **Those are historical notes only and
are superseded by the API route above.** Do not patch store bytes or the SQLite
file directly; use the in-app Screen Time editor / bridge (`screentime.h`),
which performs backups, save-context transactions, read-back verification, and
automatic rollback. Local host artifacts from the original investigation
(extracted binaries, DB copies) are not part of the repository and should not be
assumed to exist.

## Current implementation — experimental in-app Screen Time editors

The old Tweaks → Screen Time UI (daemon disable/enable via `screentime_disable` /
`screentime_enable`) was replaced by an **experimental** editor in
`lara/views/tweaks/ScreenTimeView.swift`; the old C functions still exist for
USB debug / autorun compatibility.

### Bridge architecture and serialization

Implemented in `lara/kexploit/screentime.{h,m}` and `ScreenTimeView.swift`:

- Swift routes **every** Screen Time bridge/RemoteCall call (parent reload, Eye
  Relief toggle, Always Allowed save, Downtime get/save, restriction editor
  save/reload) through one shared serial `DispatchQueue`
  (`com.roooot.lara.screentime.bridge`). UI mutations still happen on the main
  queue; per-view operation tokens guard against stale async completions
  overwriting newer state. Child editors are disabled while a global reload or
  any Screen Time mutation is in flight, and parent reload preserves the last
  good data on per-section failure instead of clearing lists. Attach/session
  failures short-circuit the remaining section calls.
- The Objective-C public bridge entry points also take a process-wide recursive
  lock, so concurrent callers (UI or other code) are serialized around
  `stx_attach_agent`, controller creation/cache, and session lifetime.
- `sbProc` is validated (`isBroken`/`isTargetAlive`) before each wake/call; a
  broken/not-alive session or broken background lifecycle fails with a clear
  error instead of proceeding. `stx_attach_agent` checks liveness before/after
  wakes and retries.
- Target symbol calls resolve through `rc_target_address_for_symbol(proc, sym)`
  (shared-cache slide adjusted) instead of raw host `dlsym` addresses. This
  preserves the delta-0 ScreenTimeAgent behavior and handles nonzero slides.
- Controller acquisition resolves `STDaemonPersistenceController` /
  `DaemonFactory`, creates a daemon via `makeDaemon` + `start` (cached per
  ScreenTimeAgent pid; cache is cleared when a session breaks), then polls the
  `$__lazy_storage_$_persistenceController` ivar with a bounded timeout instead
  of a single fixed sleep. The raw-memory isa scan path was removed.
- Object-returning ObjC methods are invoked through target-side
  `NSMethodSignature`/`NSInvocation`; void invocations also check session
  health after `invoke`; target errors are decoded and propagated. Input
  property reads abort on failure instead of producing false-empty lists.
  Target-side `NSData`/`NSString` allocations are balanced/released on success
  and failure.
- Read properties invoke selectors via `NSInvocation` without a strict
  `respondsToSelector` pre-check, so dynamic CoreData accessors are handled and
  missing selectors return a clean error rather than a KVC exception.

### Backups and rollback guarantees

- Backups live in `Documents/ScreenTimeBackups/`.
  - Restrictions / Always Allowed: raw old payloadPlist (`.bin`).
  - Downtime: XML plist with old enabled state, all 7 schedule day fields, old
    policy mode/payload/identifier (`downtime-*.plist`).
  - Eye Relief: XML plist with entity, row identity, and old
    `isEyeReliefEnabled` value (`eyerelief-*.plist`).
- Filenames use a SHA-1 prefix of the identifier instead of raw
  identifiers/DSIDs; logs avoid printing identifiers/DSIDs. Files and directory
  get `NSFileProtectionCompleteUntilFirstUserAuthentication`. Only the newest
  30 backup files are retained; older files are pruned.
- A backup write failure **aborts the mutation before any CoreData change**.
- On failures after the initial mutation (save error, invocation failure,
  post-save verification mismatch, Eye Relief writer failure), the bridge rolls
  back/restores the affected row(s) in memory and re-saves/verifies where
  possible (for restrictions/Always Allowed: restore old payload; for Downtime:
  restore old enabled/schedule/policy; for Eye Relief: restore old DB flag).
  Error messages state whether automatic rollback succeeded; if rollback itself
  fails, the message explicitly warns that device state may still contain the
  new value. CoreData `rollback` is called on pre-save failures.
- Limits of the guarantee: if the RemoteCall session itself is broken/dead,
  rollback cannot run (reported clearly); backups are durable manual snapshots
  for inspection/recovery, **there is no in-app restore-from-backup UI/API**.
  The old advisory wording that "failure paths roll back" is only true within
  these stated limits.

### Restrictions editor (`ScreenTimeRestrictionEditorView`)

Lists live `BlueprintConfiguration` rows, edits `Payload` as XML plist text,
recomputes `ServerHash` as SHA-1 of sorted-key canonical XML, preserves root
`Identifier`/`Type`, saves via `saveContext:error:`, and verifies refetched bytes
plus other rows unchanged. Enhancements:

- Duplicate `BlueprintConfiguration` identifiers are rejected in save/verify
  paths; target lookup requires exactly one matching row. Row identity in
  SwiftUI uses the CoreData objectID token when available, falling back to an
  index-composite so duplicate rows cannot collapse in `ForEach`.
- Save is disabled when XML is unchanged; saving a changed payload requires a
  confirmation dialog warning that edits apply immediately and may break Screen
  Time. XML/payload size is capped at 4 MiB.
- Canonical XML serializer rejects non-string dictionary keys, non-finite
  numbers, unsupported plist classes, XML-invalid control characters, and
  escapes CR as `&#13;`; bool/int/real/data/date/string/array/dict are emitted
  in sorted-key Apple-style XML. This preserves the live-validated hashes for
  simple string/array/bool payloads, but byte-for-byte parity with Apple's own
  serializer for Data/Date/real/Unicode/control-character payloads is **not
  device-validated**; unsupported/invalid values are rejected rather than
  silently hashed wrong.

### Eye Relief / Screen Distance

Lists concrete entities `LocalOrganizationSettings`,
`FamilyOrganizationSettings`, `CloudOrganizationSettings` (skipping entities or
rows missing the expected property with a diagnostic rather than failing the
whole list). Each row returns a stable `rowToken` (CoreData
`objectID.URIRepresentation`) plus display `uniqueIdentifier`. Toggling targets
the exact row by `rowToken`; duplicate identity matches are rejected instead of
editing the first row.

The toggle asks for confirmation (destructive action), writes the old value to
a hashed/protected backup, resolves `STConcreteEyeReliefStateWriter` with
retry/Swift-aware class lookup, validates its method signatures, and creates
the writer **before** mutating CoreData. It then sets
`isEyeReliefEnabled`, saves/verifies the CoreData value, and invokes
`writeEyeReliefState:`. The writer's return value is checked when its method
encoding is non-void; if invocation fails or returns failure, the DB value is
rolled back to the old boolean and reported. If the writer method returns void,
its ManagedSettings update is asynchronous and cannot be read back by this
bridge; a bounded settle wait is kept for that case and the system effect is
**best-effort**. `initWithMigrationProvider:nil` and the exact async timing /
ManagedSettings `eyeRelief.forceScreenDistanceOn` effect are still unproven on
device. UI success is not shown for Eye Relief beyond the checked DB update;
errors include rollback status.

### Always Allowed Apps

Lists rows matching `always_allow_app_configuration_*` /
`com.apple.configuration.policy.application`, edits `Payload.Apps` while
preserving `ExemptApps`, `Mode`, and all other keys, validates bundle IDs in
Swift and ObjC (ASCII alnum/hyphen components, dot required, ≤63 per component,
≤255 total, case-insensitive duplicate rejection), and recomputes `ServerHash`.
Save changes:

- Requires exactly one candidate row and validates both the
  `always_allow_app_configuration_*` identifier prefix and
  `com.apple.configuration.policy.application` type; refuses to rewrite an
  arbitrary BlueprintConfiguration row.
- Rejects duplicate identifiers, duplicate app IDs, malformed existing
  `ExemptApps`/`Apps`/`Mode` values, and >1024 apps; the encoded payload size is
  capped at 4 MiB.
- Uses the shared backup + transaction + verification + automatic rollback
  path. The success message now says the row was saved/read back and Screen Time
  may apply asynchronously (it does not claim system enforcement already took
  effect).

### Downtime

Reads `bedtime_activation_*` Blueprint rows of type `downtime`; selection is
deterministic and rejects ambiguity if multiple candidates match. Policy row
selection prefers the exact `bedtime_configuration_family_<dsid>` match,
ignores fallback rows carrying a different extracted DSID, and rejects ambiguity
instead of picking the first row.
Saving validates target type/prefix and rejects duplicate Blueprint/
BlueprintConfiguration identifiers.

Schedule semantics (live-validated on reference device):

- `day0Start`/`day0End` ... `day6Start`/`day6End` are NSDate values in floating
  GMT year-1 coordinates; verified base epoch is **`-62135769600.0`**
  (`0001-01-01 00:00:00 UTC`). Day 0..6 maps Sunday..Saturday.
- Updates use direct dynamic setters `setDayNStart:`/`setDayNEnd:` with KVC
  `setValue:forKey:` fallback; never call
  `STBlueprintSchedule setStartTime:endTime:forDay:` (caused a RemoteCall
  return fault/session break on device).
- The Swift DatePickers now use a fixed Gregorian GMT calendar/timezone so
  wall-clock components do not shift across local DST changes.
- Validation rejects equal start/end per active day, hours outside 0–23, minutes
  outside 0–59, duplicate/extra days, boolean/fractional numeric fields, and
  invalid day indices. Inactive days clear fields via the same setters (passing
  nil for the date attribute). The exact on-device semantic of nil/cleared day
  fields versus a sentinel and whether the KVC nil fallback is always safe are
  still unproven.
- Policy mode is normalized case-insensitively to canonical `"Ask"`/`"Block"` in
  both Swift and ObjC (matching lowercase stored values). Only `Payload.Mode` is
  changed; `Categories`, `CategoriesVersion2`, `ExemptApps`, and all other keys
  are preserved and `ServerHash` is recomputed. Malformed category arrays are
  reported as `policyWarning` rather than silently hidden.
- Swift sends `policyMode` only when the user actually changed it. Downtime
  verification checks policy mode/hash **only when the policy row was written**;
  schedule-only/enabled-only saves compare the untouched policy payload bytes
  and do not fail on an unrelated stored hash formatting difference.
- Backup abort, staging/pre-save read-back, single `saveContext:error:`, refresh
  + refetch verification of enabled/days/policy/other rows, and automatic
  restore from the in-memory old state on post-save verification failure are
  implemented. As with restrictions, if the session dies before restore, the
  error states that rollback failed.

### Bridge functions in `lara/kexploit/screentime.h`

- `screentime_restrictions_list(sbProc, &err)` -> rows with `identifier`,
  `type`, `payloadXML`, `payloadSize`, optional `error`, `rowToken`.
- `screentime_restrictions_save(sbProc, identifier, payloadXML, &err)`.
- `screentime_eye_relief_list(sbProc, &err)` -> rows with `entity`,
  `uniqueIdentifier`, `rowToken`, `isEyeReliefEnabled`.
- `screentime_eye_relief_set(sbProc, entity, rowToken, uniqueIdentifier,
  enabled, &err)`.
- `screentime_always_allowed_list(sbProc, &err)`.
- `screentime_always_allowed_save(sbProc, identifierOrNil, apps, &err)`.
- `screentime_downtime_get(sbProc, &err)` -> dictionary with `identifier`,
  `type`, `dsid`, `enabled`, `schedulePresent`, `calendarIdentifier`, `days[7]`,
  `activeDays`, representative times, `policyIdentifier`, `policyMode`,
  `behaviorMode`, `askForMoreTime`, `policyAvailable`, `policyError`,
  `policyWarning`, `policyCategories`, `policyCategoriesVersion2`,
  `policyServerHash`.
- `screentime_downtime_save(sbProc, identifierOrNil, enabled, updateSchedule,
  days, policyMode, &err)`.

## Live-validation status matrix

| Area | Status |
|---|---|
| Year-1 GMT base epoch `-62135769600`, Sunday=day0 mapping, direct `setDayNStart:`/`setDayNEnd:` writes with read-back | Live-validated on reference device, original values restored |
| Mode `"Ask"`/`"Block"` payload edit preserving Categories/ExemptApps and `ServerHash` recompute | Live-validated; original payload/hash restored |
| Repeated direct `DaemonFactory makeDaemon` + `start` | Live-validated |
| Always Allowed bundle ID update (`com.roooot.lara.FTTWJ8T8FY`) | Live-validated per task context; enforcement unverified beyond stored payload |
| `allowAppRemoval` → true via API route | Completed on device (see above) |
| Current hardened bridge/UI (serial queue, rowToken, rollback, backups, confirmation dialogs, validation) | Implemented offline; **not yet built/run on device** |
| CoreData `viewContext` main-queue confinement under RemoteCall thread | Unproven; mitigated by serialization/rollback/refresh only |
| Inactive-day clearing semantics / KVC nil behavior | Unproven on device |
| Eye Relief `STConcreteEyeReliefStateWriter` init with nil migration provider, return type, async timing, actual ManagedSettings effect | Unproven; writer return checked if observable, DB rollback implemented |
| ServerHash parity for Data/Date/real/Unicode/CR/control payloads | Unproven; invalid/unsupported values rejected, simple types preserved |
| Immediate Screen Time/Settings/ManagedSettings enforcement after CoreData save | Unproven; UI wording now says saved/read back with possible async application |
| Backup restore from file / backup file protection / 30-file pruning | Implemented in code, not device-tested |
| UI localization/accessibility | Accessibility labels added for some controls; new UI strings remain largely literal English and locale files were not updated (out of scope for this change) |
