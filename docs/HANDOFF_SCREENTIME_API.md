# Handoff — Screen Time restrictions: API route

Last updated: 2026-12-28 (write completed). **The approved write is done:**
`allowAppRemoval` → true on `digital_health_restrictions.18610590672.application.store`
(BlueprintConfiguration). `allowAccountModification` and all other restrictions
were left unchanged (25 other rows verified identical). See "Completed write"
below for details and rollback payloads.

See also `docs/RMADMINSTORE_SCREENTIME.md` for the full restriction inventory,
Store paths, `remotemanagementd` access details, and ServerHash notes.

## Completed write — 2026-12-28

- Target row: `BlueprintConfiguration` identifier
  `digital_health_restrictions.18610590672.application.store`
  (`type = application.store`).
- Old payload: 314 bytes, `Payload = { allowAppRemoval: false,
  forceITunesStorePasswordEntry: true }`,
  `ServerHash = eef0f53a4a94616af5dedf8c7c84db3c6a61c255`.
- New payload: same 314 bytes; byte 211 (`0xd3`) `0x08` → `0x09`;
  `Payload = { allowAppRemoval: true, forceITunesStorePasswordEntry: true }`;
  recomputed `ServerHash = 8d2b6f92348ae237e9be9a821f78191de363f79d`
  (SHA-1 of the XML plist of `Payload`).
- Rollback/new payload blobs: `.jj-opencode/artifacts/allowAppRemoval-old-payload.bin`
  and `.jj-opencode/artifacts/allowAppRemoval-new-payload.bin`.

How it was done (all inside ScreenTimeAgent via lara RC):

1. The live ScreenTimeAgent process had no `Daemon`/`STDaemonPersistenceController`
   instance. Created one with `+[ScreenTimeAgent.DaemonFactory makeDaemon]`,
   called `-[Daemon start]`, then read the `ConcreteDependencyFactory`
   `$__lazy_storage_$_persistenceController` ivar (`STDaemonPersistenceController`)
   and called `-viewContext`.
2. Fetched `BlueprintConfiguration` (note: actual CoreData entity name is
   **`BlueprintConfiguration`**, *not* `STBlueprintConfiguration`; 26 rows).
3. Built an `NSData` from the patched 314-byte bplist and called
   `-[row setPayloadPlist:]`.
4. Saved via `-[STDaemonPersistenceController saveContext:error:]`
   (signature `B32@0:8@16^@24`); returned YES with `error = NULL`.
5. Called `-[NSManagedObjectContext refreshAllObjects]`, fetched again:
   target row read back the new payload byte-for-byte (`314` bytes,
   `targetAfterMatchesNew = true`), and all 25 other rows' payloads were
   identical. 26 rows before/after.
6. Sent the user the "you're good to leave foreground" ntfy.

Important implementation notes:
- Direct new `NSPersistentStoreCoordinator` + `addPersistentStoreWithType:`
  against `RMAdminStore-Local.sqlite` throws an uncaught CoreData NSException
  and aborts ScreenTimeAgent (crash log 14:18/14:23). Do **not** do that.
- NSXPCStore client route (`com.apple.ScreenTimeAgent.persistence`) fails with
  `NSCocoaErrorDomain 134070` `insufficient permission`.
- `NSInvocation` path validated; method type encodings can begin with
  qualifiers (`r*`) — strip `[rnoONRVA]+`.
- `mach_vm_region` can return a zero-size submap entry; skip it by advancing
  +0x1000 when enumerating memory regions.
- Checking leftover lara ScreenTime disable state: `disabled.plist` had no
  ScreenTimeAgent/UsageTrackingAgent entries; `com.apple.ScreenTimeAgent.plist`
  and `.bak` both existed with the same key set and `ScreenTimeEnabled = true`
  (only dynamic fields differed).

## Continued research — RemoteCall object-return fault root cause

The earlier `objc_msgSend` return fault is **not CoreData-specific**. It is
`objc_autoreleaseReturnValue` (libobjc, `0x19a413ef0`) inspecting the caller's
instruction at the return address. lara's RemoteCall sets `LR = 0x401` for
every call; page 0 is unmapped, so any ObjC method returning an object through
ARC's `objc_autoreleaseReturnValue` faults reading address `0x401`
(`pc≈0x19a413f7c`, `lr≈0x19a413f24`, `EXC_BAD_ACCESS 0x1/0x401`).

- Confirmed with `-[NSPersistentStoreDescription type]` after
  `+[STPersistenceConfiguration localPersistentXPCStoreDescription]` succeeded.
  `localPersistentXPCStoreDescription` and `description` work because they do
  not go through that return path.
- The fault kills/restarts `ScreenTimeAgent` (observed pid 266 replaced by 765
  on the next attach). It did not reboot the phone.
- `localPersistentXPCStoreDescription` returned
  `<NSPersistentStoreDescription: ...> (type: NSXPCStore, url: file:///dev/null)`.

Workaround being tested: call ObjC through a tiny target-process trampoline
that uses `BLR` so the method's `LR` points at valid executable memory inside
the trampoline (a `NOP` return site), then restores `LR=0x401` for lara's return
trap. `mprotect(PROT_EXEC)` on an anonymous target mapping works in
`ScreenTimeAgent`.

Important constraint: `callAddr` applies `nativestrip()` to the function
address. With the 39-bit VA profile, anonymous `mmap` returned high user
addresses like `0x797ff78000`, which `nativestrip` sign-extends to
`0xfffffff97ff78000` and jumps to a fault. The trampoline page must live below
`0x4000000000` (e.g. via `mach_vm_allocate` at a fixed low free address) or the
call must avoid sign-extension.

Device/lara was backgrounded during the next probe (Tailscale up, port 4712
connection refused); bring lara foreground/unlocked to continue.

### Working invocation path (validated)

- `+[NSMethodSignature signatureWithObjCTypes:]` and
  `+[NSInvocation invocationWithMethodSignature:]` can be called directly via
  `objc_msgSend` in ScreenTimeAgent; they return usable objects (their raw
  pointers may carry tag/PAC bits — pass the raw value back to ObjC, do not
  remote-read it).
- Build an invocation per call:
  1. Get exact type encoding with `class_getInstanceMethod`/`class_getClassMethod`
     (or the meta class) + `method_getTypeEncoding`.
  2. Create `NSMethodSignature` -> `NSInvocation`, then `setTarget:`,
     `setSelector:`, `setArgument:atIndex:` (indices start at 2),
     `invoke`, `getReturnValue:`.
- Pitfall: type encodings can start with type qualifiers (`r*` for
  `const char *`). Strip `[rnoONRVA]+` before classifying the return type.
- Reading C strings from target memory: shared-cache addresses fail
  `remote_read` (`vmmapfindentry failed`). Use target `strlen` + `memcpy` into
  a target malloc buffer, then read that buffer.
- Validated: invoked `-[NSMutableString description]` via `NSInvocation`,
  captured the returned NSString and read `"invHi"`.

### Local store facts

- `STPersistenceConfiguration` `localPersistentXPCStoreDescription`:
  - `type` = `NSXPCStore`
  - `URL` = `file:///dev/null`
  - `configuration` = `Local`
  - options: `NSXPCStoreServiceName = "com.apple.ScreenTimeAgent.persistence"`,
    `NSXPCStoreDaemonize = 1`, history tracking + remote-change options on.
- `persistentStoreURLForConfigurationName:@"Local"` =
  `file:///var/mobile/Library/Application%20Support/com.apple.remotemanagementd/RMAdminStore-Local.sqlite`
- `persistentStoreDescriptionForConfigurationName:@"Local" type:@"NSSQLiteStoreType"`
  returns an SQLiteStore description for that same URL.
- Building a **client** `NSPersistentStoreCoordinator` in ScreenTimeAgent with
  the NSXPCStore description and calling
  `addPersistentStoreWithType:configuration:URL:options:error:` fails with
  `NSCocoaErrorDomain` code `134070`, `UserInfo={Problem=request failed,
  insufficient permission}` (XPC store server rejects the client).
- Next test: open the same SQLite store directly with `NSSQLiteStoreType`
  inside ScreenTimeAgent and fetch `STBlueprintConfiguration` rows.
- Also validated: direct `objc_msgSend` works for `alloc`, `init...` family
  methods, and primitive/void-returning methods; 0-arg object-returning getters
  also work via `pthread_create` + `pthread_join` (valid LR inside pthread
  wrapper), though newly autoreleased objects can die at thread exit.
- `bsearch` passes `x0=key`, `x1=element ptr`, `x2=nel`, `x3=width` to its
  comparator; `qsort_r` skips callbacks when `width == 0`. bsearch can invoke
  a 2-extra-arg method IMP safely once but discards the return value.
- Code-page patching is blocked by code signing: writing bytes into `__TEXT`
  padding via `remote_write` is visible to the target (`memchr` sees them) but
  instruction fetch faults; `mprotect` adding write on `__TEXT` returns
  `EINVAL`/`mach_vm_protect` returns `KERN_PROTECTION_FAILURE`. Anonymous
  `mach_vm_allocate` + `mprotect RX` also faults on execute.

## Current device / lara state

- iPhone14,7, iOS 27.0.1 (24A446); lara-f2 USB debug build (`4e4962d`).
- Device is on Tailscale: phone node `100.64.0.4` (`localhost`, iOS); host
  `jj-desktop` is `100.64.0.3`. `tailscale ping 100.64.0.4` works.
- Last USB `/status` (through `127.0.0.1:4712`):
  - `lan: true`, `dangerMode: true`, `mutationsAllowed: true`
  - `dsready: false`, `vfsready: false`, `sbxready: false`, `rcready: false`
  - So after the last reboot lara is running but **Run Exploit + Initialize
    System have not been run yet**.
- Token is the existing per-app token (kept out of the repo; read it from lara
  Settings or the current session environment).
- Tailscale pairing: lara currently reports `lan: true` but the listener may
  have been started before the pref (`lara.usbdebug.lan` / `USBDebugServer.allowLAN()`)
  was set (startup binds 127.0.0.1 when false, and toggling the pref alone does
  not recreate the NWListener). To pair:
  1. In lara → Settings → USB / Remote Debug, make sure
     **Allow LAN binding (0.0.0.0)** is ON.
  2. Toggle **Enable Debug Server** OFF then ON (or relaunch lara) so the
     listener is created after the pref is true.
  3. From the host: `python3 tools/lara_usb.py --host 100.64.0.4 --port 4712 status`
     (no `iproxy`/USB needed). If this fails, verify the iPhone Tailscale app is
     connected and test `curl http://100.64.0.4:4712/status` with the token.
- lara must stay in the foreground for RemoteCall work; backgrounding triggers
  the lifecycle handler which destroys daemon RC sessions and clears `rcready`.
  A foregrounded lara with the screen locked can also suspend.

## What was added this session

- `RemoteCall` shared-cache slide detection + target symbol adjustment
  (`4e4962d`): `remotemanagementd`/`RemoteManagementAgent` use a private
  dyld shared-region submap. Previous boot delta `-0x44c0000`; last boot delta
  `+0x1079c000`. Normal processes have delta `0`.
- Script helpers: `lara.sharedSlideInfo/Delta(process)`,
  `lara.rc.slideDelta`, `lara.rc.dlsymStripped`, `lara.processInfo`,
  `lara.kreadBytes/kwriteBytes/readKernelCString`,
  `lara.rc.readBytesFile/writeFileBytes`.
- Documentation of the restriction inventory and `remotemanagementd` access
  path in `docs/RMADMINSTORE_SCREENTIME.md` (`d537547`).
- Research scripts copied into `tools/research/`:
  - `wake_st3.js` — delayed PAC-signed notification wake + `ScreenTimeAgent`
    RC init (attach works, attempts=1).
  - `st_introspect.js`, `st_introspect2.js`, `st_introspect3.js` — ObjC runtime
    method/property enumeration inside ScreenTimeAgent.
  - `st_coredata_read.js`, `st_xpcdesc.js` — initial (caution: partial/broken;
    see pitfalls below).
  - `rm_dump_full.js`, `rm_read_origthread.js`, `rmd_api_probe.js` —
    original-thread RC + chunked RMAdminStore copy and REM class probing.

## API route findings

### ScreenTime stack / which process owns what

- The SQLite DB schema matches `ScreenTime.momd` (entities `STBlueprint`,
  `STBlueprintConfiguration`, `STCoreUser`, ...), not `RemoteManagement.momd`.
  The store is at
  `/private/var/mobile/Library/Application Support/com.apple.remotemanagementd/RMAdminStore-Local.sqlite`.
- `ScreenTimeAgent` (`/System/Library/PrivateFrameworks/ScreenTimeCore.framework/ScreenTimeAgent`)
  is the CoreData owner/applier. `ScreenTimeSettingsAgent`
  (`.../ScreenTimeSettingsFoundation.framework/ScreenTimeSettingsAgent`) is the
  Settings-side XPC backend. Persistent history writers include
  `ScreenTimeAgent` and `Preferences`.
- `remotemanagementd` only loads RemoteManagement framework classes
  (`RMConfiguration`, `RMModel*`, `RMStoreXPCConnection`, ...), not
  ScreenTimeCore (`STPersistenceController` is not present there).

### Safe wake for ScreenTimeAgent RC attach

A normal `lara.rc.initProcess("ScreenTimeAgent", ...)` fails because its threads
are idle and the injected guard AST never gets a chance to run. lara's built-in
wake-timer XPC wake also fails:

```
failed lookup: name = com.apple.ScreenTimeAgent, requestor = lara, error = 3: No such process
System session daemon must not initiate XPC to the User session
```

Working approach (read-only; tested successfully, attempts=1):

1. `lara.rc.initSpringboard()`.
2. Schedule repeated delayed notifications from lara using GCD:
   - `work = lara.dlsymSigned("notify_post")` — MUST be the PAC-signed pointer.
   - `ctx = lara.allocString("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification")`
   - `q = lara.callNative("dispatch_get_global_queue", [0, 0])`
   - `when = lara.callNative("dispatch_time", [0, delayMs * 1000000])`
   - `lara.callNative("dispatch_after_f", [when, q, ctx, work])`
   - repeat every 800 ms (e.g. 30–65 s) to cover the RC init attempts.
3. Call `lara.rc.initProcess("ScreenTimeAgent", "com.apple.ScreenTimeAgent", "")`.

Why the notification works: ScreenTimeAgent registers for
`com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification` (also listed in
its LaunchEvents; other observed notify names include
`...MigrationStateDidChangeNotification`, `...UserNeedsMigrationNotification`,
`com.apple.family.family_updated`, `com.apple.dmd.iCloudAccount.didChange`).
The notification wakes the main/worker thread so the injected `AST_MACH_EXCEPTION`
guard fires.

Pitfalls:

- **Never** pass a raw/stripped lara function pointer (e.g.
  `textBase + lara_usdbg_notify_post offset`) as the `dispatch_after_f` work:
  arm64e PAC rejects it when GCD calls it, crashing lara and (in practice)
  rebooting the phone. Always use `lara.dlsymSigned("notify_post")` (verified
  safe with a harmless probe notification).
- Do not schedule callbacks before `initSpringboard` succeeds; if lara is in the
  background, `initSpringboard` returns `ok:false, rcready:false` and the script
  aborts.

### ScreenTimeAgent class/API surface discovered

Runtime introspection (`tools/research/st_introspect*.js`) shows these classes:

- `STPersistenceConfiguration` class methods:
  - `managedObjectModel`
  - `managedObjectModelURL`
  - `getLocalPersistentXPCStoreDescription`
  - `localPersistentXPCStoreDescription`
  - `persistentStoreDescriptionForConfigurationName:type:`
  - `persistentStoreURLForConfigurationName:`
- `STPersistenceController` instance methods include:
  - `initWithPersistentContainer:persistentStoreChangeHandler:notificationDebouncer:`
  - `newBackgroundContext`, `performBackgroundTask:`, `performBackgroundTaskAndWait:`,
    `viewContext`, `saveContext:error:`, `persistentContainer`, `localStore`, `cloudStore`
- `STDaemonPersistenceController` (subclass of `STPersistenceController`) has
  `init`, `viewContext`, `newBackgroundContext`, `resume`, `_loadLocalPersistentStore`,
  `hasStoreLoaded`, etc.
- `STBlueprint` class methods include:
  - `fetchRequestForBlueprintsOfType:`
  - `fetchRequestMatchingBlueprintsForUserWithDSID:ofType:fromOrganization:`
  - `fetchRequestMatchingBlueprintsForUserWithDSID:ofType:withIdentifier:fromOrganization:`
  - `saveRestrictionsBlueprintWithValuesForPresetRestrictions:forUser:error:`
  - `disableRestrictionsBlueprintForUser:error:`
  - `createBlueprintWithType:user:`
  - `_updateConfiguration:withDeclaration:context:error:`
- `STBlueprintConfiguration`:
  - properties: `identifier`, `type`, `payloadPlist`, `blueprint`,
    `syncableRootObject`, `hash`
  - class methods: `fetchOrCreateWithDictionaryRepresentation:inContext:error:`,
    `fetchRequestMatchingBlueprintsConfigurationForBlueprint:ofType:includeTombstones:`,
    `blueprintConfigurationTypeForDeclaration:`
  - instance methods: `dictionaryRepresentation`,
    `updateWithDictionaryRepresentation:`, `cemConfiguration`,
    `setCemConfiguration:`
- `STRestrictions` (model/DTO, 20 props): `isEnabled`, `allowDeletingApps`,
  `allowInstallingApps`, `allowInAppPurchases`, `allowMusicVideos`,
  `allowMusicProfiles`, `tvShowsRating`, `moviesRating`, `appsRating`,
  `allowExplicitBooks`, `allowExplicitMediaContent`, `webFilterState`,
  `allowAvatarAndNicknameChanges`, `allowPrivateMessaging`,
  `allowProfilePrivacyChanges`, `allowWebContentSearchInSiri`,
  `allowExplicitLanguageInSiri`, `allowExternalIntelligenceIntegrations`,
  `allowWritingTools`, `allowImageCreation`. Note: `allowDeletingApps` is the
  ScreenTime-legacy name for app removal; payload-level key is
  `allowAppRemoval`. `setPayloadAllowAppRemoval:` /
  `setPayloadAllowAccountModification:` selector strings exist in the
  ScreenTimeAgent binary but were not on the `STBlueprintConfiguration` or
  `STRestrictions` method lists (owner class still to identify at runtime).
- `STScreenTimeAgentConnection` class methods: `newConnection`, `newInterface`
  (XPC client to ScreenTimeAgent; `STScreenTimeAgentPrivateConnection` adds
  contacts methods).
- `STRestrictionsFetcher` class methods include
  `fetchRestrictionsForUserDSID:persistenceController:organizationSettingsRestrictionUtility:completionHandler:`.
- `STScreenTimeOrganizationController` has persistence/blueprint observation
  methods (`startObservingBlueprints`, `processBlueprintChanges`,
  `_applyManagedSettingsIfNeeded`) and restrictions-fetching helpers.

### What did NOT work / hazards

- Creating a **new `STDaemonPersistenceController`** inside ScreenTimeAgent and
  calling `resume` caused ScreenTimeAgent to abort with `SIGABRT` (launchd log:
  `exited due to SIGABRT | sent by ScreenTimeAgent[...]`, then respawn). Do not
  instantiate a second daemon persistence controller inside ScreenTimeAgent.
- Calling `STPersistenceConfiguration managedObjectModel`/related class methods
  in ScreenTimeAgent produced a RemoteCall return fault
  (`EXC_BAD_ACCESS code=0x1/0x401`, fault address `0x401` = fake LR marker) inside
  an `objc_msgSend` call (`fn=callAddr_19a89c800`, `pc=0x192caa948`,
  `lr=0x192caa8f0`) on one run. The RC session was marked broken; ScreenTimeAgent
  stayed alive that run, but the phone later rebooted/disconnected. Root cause
  unresolved (possibly nil/invalid object argument, missing autorelease pool, or
  wrong selector/args; verify with `dladdr` for those addresses after next boot).
  Be cautious constructing CoreData containers/client stacks inside ScreenTimeAgent.
- `ScreenTimeSettingsAgent` normal synthetic worker hit the same **pinned
  thread-port guard** as `remotemanagementd`: `thread_resume` returned `0x35`
  (`KERN_DENIED`), synthetic guard never arrived, and `thread_terminate` raised
  `EXC_GUARD` (`0x2000000200001f4b`), causing launchd to log
  `OS_REASON_GUARD` and exit. If attaching to ScreenTimeSettingsAgent, use the
  original-thread mode (`g_rc_disable_synthetic_next = 1` at
  `__TEXT + 0x805140`, verified runtime via lara's own first vm_map entry) plus a
  delayed notification wake (`com.apple.managedconfiguration.effectivesettingschanged`
  is in its LaunchEvents). This path has not yet been tested.
- Backgrounding lara destroys daemon RC sessions; the phone rebooting resets
  `dsready/vfs/sbx`. Re-run lara exploit + Initialize System afterward.
- Host-side `GET /file` and scripts stop responding when lara is backgrounded
  (or a script is blocked in a native call); don't assume the bridge is dead
  until checking device presence and lara lifecycle.

## Recommended next steps (API write, only after user confirms)

1. Bring lara foreground; **Run Exploit + Initialize System**; verify status
   `dsready/vfsready/sbxready: true`; enable Dangerous Writes. For wireless use,
   restart the debug server after `lan: true` (see Tailscale section) and use
   `--host 100.64.0.4 --port 4712`.
2. Avoid new `STDaemonPersistenceController`. Preferred read-only test:
   - Inside ScreenTimeAgent, call
     `[STPersistenceConfiguration localPersistentXPCStoreDescription]` (and
     `managedObjectModel`), inspect its `type`, `URL`, `configuration`, `options`,
     and build a **client** `NSPersistentContainer` / `NSPersistentStoreCoordinator`
     (or reuse an existing controller/context if one can be obtained safely).
   - Alternatively attach to `ScreenTimeSettingsAgent` via original-thread mode +
     delayed notify wake and use its Settings client stack.
   - Verify read-only fetch of `STBlueprintConfiguration` identifier
     `digital_health_restrictions.18610590672.application.store` and read
     `payloadPlist` (314 bytes; expected byte at offset `0xd3` = `0x08`).
3. Prepare the new payload offline/host-side before touching device:
   - Copy current payload bytes from DB backup (or read via API).
   - Set byte `211` (`0xd3`) from `0x08` to `0x09`.
   - Recompute `ServerHash` = SHA-1 hex of XML plist of the `Payload` dict
     (unchanged hash currently `eef0f53a4a94616af5dedf8c7c84db3c6a61c255`; new
     hash must be computed after the flip).
   - Only modify `allowAppRemoval`; leave `forceITunesStorePasswordEntry`,
     `allowAccountModification`, and every other restriction untouched.
4. **Show the user the exact API call, old/new payload, and hashes before
   writing.** After approval, perform the write through the API, save context,
   verify read-back, and verify ScreenTime/ManagedSettings effect. Keep rollback
   (original binary payload blob + hash).
5. If CoreData API path remains blocked, the documented fallback is direct
   SQLite/CoreData-store editing using the backed-up DB copy in
   `/tmp/opencode/rmdb/` (and app-container `Documents/rmdump/`), but user
   prefers the API route.

## Useful artifacts

- Restrictions & DB backup inventory: `docs/RMADMINSTORE_SCREENTIME.md`
- Host DB copy: `/tmp/opencode/rmdb/RMAdminStore-Local.sqlite{,-wal,-shm}`
- Extracted binaries on host:
  - `/tmp/opencode/st/ScreenTimeAgent`
  - `/tmp/opencode/st/ScreenTimeSettingsAgent`
  - `/tmp/opencode/st/RemoteManagementAgent`
  - `/tmp/opencode/st/ManagedSettingsSubscriber`
  - `/tmp/opencode/st/RemoteManagement.momd` model files
  - `/tmp/opencode/st/st_otool.txt` (private copy of otool -ov output)
- lara binary for symbol offsets:
  `/tmp/opencode/lara_bin_extract/Payload/lara.app/lara`
- Token/credentials are intentionally omitted from this document.

## Experimental in-app Screen Time restrictions editor (2026-12-28)

The old Tweaks → Screen Time UI (daemon disable/enable via `screentime_disable` /
`screentime_enable`) was replaced by an **experimental** restriction editor. The old C
functions still exist for USB debug and autorun compatibility; they are no longer wired
to the Screen Time tweak screen.

The editor (`lara/views/tweaks/ScreenTimeView.swift`) lists every live
`BlueprintConfiguration` row from `ScreenTimeAgent` and lets the user edit the row's
`Payload` as XML plist text. It can change any payload key/type, warns clearly that the
feature is experimental with no validation and immediate application, saves via
`screentime_restrictions_save` in `lara/kexploit/screentime.m`, recomputes `ServerHash`
as SHA-1 hex of the sorted-key XML plist of `Payload`, preserves the root
`Identifier`/`Type` fields, and verifies the refetched bytes (and that other rows are
unchanged). Before saving, the old binary payload is copied to
`Documents/ScreenTimeBackups/`.

The editor also exposes **Eye Relief / Screen Distance** (`isEyeReliefEnabled`) on the
concrete OrganizationSettings CoreData entities (`LocalOrganizationSettings`,
`FamilyOrganizationSettings`, `CloudOrganizationSettings`). That setting is not a
`BlueprintConfiguration` row. Toggling it sets the row's `isEyeReliefEnabled`, saves the
daemon view context, verifies the refetched value, and calls
`STConcreteEyeReliefStateWriter writeEyeReliefState:` so ScreenTimeAgent writes/clears
ManagedSettings `eyeRelief.forceScreenDistanceOn` (through `MOLocalSettingsStore` named
`EyeRelief`). Note `CoreOrganizationSettings` is the parent entity, so querying it alone
duplicates Local/Family rows; the bridge queries the concrete subentities.

Bridge functions exposed through `lara/kexploit/screentime.h`:

- `screentime_restrictions_list(RemoteCall *sbProc, NSError **err)`
- `screentime_restrictions_save(RemoteCall *sbProc, NSString *identifier, NSString *payloadXML, NSError **err)`
- `screentime_eye_relief_list(RemoteCall *sbProc, NSError **err)`
- `screentime_eye_relief_set(RemoteCall *sbProc, NSString *entity, NSString *uniqueIdentifier, bool enabled, NSError **err)`

The bridge attaches a short-lived `RemoteCall` session to `ScreenTimeAgent` (waking it if
needed and pulsing `com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification` during
init), uses the existing controller if found by writable-memory isa scan or creates one
via `DaemonFactory makeDaemon`/`start`, invokes all object-returning methods through
target-side `NSMethodSignature`/`NSInvocation`, and destroys the RC session on return.
This code intentionally does not depend on `USBDebugServer.swift` or any USB debug files.
