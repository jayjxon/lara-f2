# RMAdminStore / Screen Time findings and `remotemanagementd` access

Historical read-only investigation notes (no database writes were made during this
investigation). Reference device: iPhone, iOS 27.0.1 (build 24A446), lara build with the
shared-cache slide fix. Device identifiers, host paths, family account IDs, and other
personal operational details from the original session have been removed/genericized.

For the current experimental write bridge, backup/rollback guarantees, in-app editors,
privacy handling, and the live-validation matrix, see
[`HANDOFF_SCREENTIME_API.md`](HANDOFF_SCREENTIME_API.md). This document records the Store
layout, `remotemanagementd` access technique, and historical investigation context; the
current bridge supersedes the obsolete raw-byte/obfuscation steps and does not require direct
SQLite edits.

## Store location and files

Path:

```
/private/var/mobile/Library/Application Support/com.apple.remotemanagementd/
```

Files observed in the context of `remotemanagementd`:

| File | Notes |
|---|---|
| `RMAdminStore-Local.sqlite` | SQLite 3, page size 4096 |
| `RMAdminStore-Local.sqlite-wal` | WAL grows while daemons are active |
| `RMAdminStore-Local.sqlite-shm` | WAL shared memory |
| `RMAdminStore-Local.sqlite-journal` | absent (WAL mode is active) |

The database is mostly Core Data persistent history (`ACHANGE` has millions of rows and
`ATRANSACTION` thousands at capture); the actual configuration tables are small. A host-side
copy of the SQLite/WAL/SHM files was used for read-only analysis; it was not a device backup
and is not part of the repository.

A copy of the same data was written by lara to the app container as chunk files under
`Documents/rmdump/` (`main_0000.bin`..`main_NNNN.bin`, `wal_0000.bin`.., `shm_0000.bin`).
The app container path changes on reinstall; query `lara.home()`.

## How `remotemanagementd` was accessed

### 1. Spawning the transient daemon

`com.apple.remotemanagementd` is a user/501 launchd job with LaunchEvents:

- notifyd matching: `com.apple.remotemanagement.accountsChanged`
- `com.apple.bg.system.task` periodic events

It is not permanently running. It can be spawned from lara with:

```js
lara.notify("com.apple.remotemanagement.accountsChanged");
```

then wait for `lara.procExists("remotemanagementd")`. It exits when idle, so RC init must
happen immediately after it appears. SpringBoard's `wake_up_daemon` path cannot start it:
launchd logs `denied lookup: name = com.apple.remotemanagementd, requestor = SpringBoard[...],
error = 159: Sandbox restriction` (same for lara and `RemoteManagementAgent`).

### 2. Why normal RemoteCall failed: private dyld shared-cache slide

`remotemanagementd` and `RemoteManagementAgent` run with a **private clone of the shared
region submap**, whose entries are shifted relative to lara's global submap. Other tested
processes (SpringBoard, launchd, sharingd, amsaccountsd, containermanagerd, appconduitd,
backboardd, remoted, profiled, ScreenTimeAgent, ManagedSettingsAgent, etc.) shared lara's
submap (delta 0).

The observed per-boot deltas were nonzero and boot-specific (tens of MB, positive or
negative); do not hardcode them. How the delta is found:

1. Walk the target task's `vm_map` with kernel R/W (`task + off_task_map`, then `vm_map`
   header at `+0`, `vm_map_entry` next `+0x08`, start `+0x10`, end `+0x18`, tagged object
   `+0x28`, alias/offset `+0x30`, flags `+0x38`). Kernel pointers read from fields must be
   normalized with `lara.stripPtr` / `nativestrip` (PAC bits in high bits).
2. Find the top-level submap entry containing lara's `mmap` address. Its nested submap has
   many mapped entries; in the target, a one-off clone has the same mapped-entry size
   sequence but every mapped entry is shifted by a constant delta; the first/last hole
   entries are bounded at fixed limits and are ignored when matching.
3. Apply the delta to all shared-cache symbols in the target.

With the old code the target executed lara's unadjusted `mmap` address and faulted as an
instruction (`EXC_BAD_INSTRUCTION` / `EXC_ARM_UNDEFINED`, faulting instruction word); it was
not a stack fault.

**Fix:**

- `rc_shared_slide_delta_for_task()` / `rc_shared_slide_delta_for_process()` detect the
  per-process delta from the kernel `vm_map`.
- `RemoteCall` stores the delta per session (`rc_term_session_t.slideDelta`) and adjusts
  all shared-cache symbols resolved in lara before using them in a target:
  `mmap`, `memset`, `pthread_create_suspended_np`, `pthread_mach_thread_np`,
  `thread_resume`, `thread_terminate`, `getpid` during init, and every name-based script
  RC call via `rc_target_address_for_symbol()`.
- Script helpers added: `lara.sharedSlideInfo(process)`, `lara.sharedSlideDelta(process)`,
  `lara.rc.slideDelta(process)`, `lara.rc.dlsymStripped(process, symbol)`,
  `lara.processInfo(nameOrPid)`, `lara.kreadBytes/kwriteBytes/readKernelCString`,
  `lara.rc.readBytesFile/writeFileBytes`.

### 3. Why the synthetic worker failed on this daemon: pinned thread-port guard

After the slide fix, the original thread guard, `mmap`, `memset`, and
`pthread_create_suspended_np` all worked in `remotemanagementd`, but the synthetic worker
still failed:

- `pthread_create_suspended_np` returned a synthetic thread/port, but resuming it returned
  `KERN_DENIED` (0x35) and the synthetic guard never arrived.
- Cleanup `thread_terminate` then raised `EXC_GUARD` (`code=0x2000000200004313` = guard type
  1 (Mach port), flavor 2 (`MOD_REFS`/pinned), target port matching the synthetic port,
  subcode 3).
- launchd reported the process exited with `OS_REASON_GUARD, code
  0x2000000200004313`.
- On iOS 27, `thread_resume`/`thread_terminate` in `libsystem_kernel` are `mach_msg2` MIG
  client stubs (disassembly shows `mig_get_reply_port` + `mach_msg2_internal`), not simple
  trap stubs. Sending to the synthetic pthread's thread port hits the pinned-send-right
  guard. This did **not** happen in `sharingd`, `amsaccountsd`, or SpringBoard (their
  synthetic-worker init succeeds), so it is specific to the REM processes/ports.

### 4. Working workaround: original-thread RemoteCall mode

`RemoteCall` has an existing `g_rc_disable_synthetic_next` switch
(`rc_set_next_init_no_synthetic(1)`), which makes Terminus init use the hijacked original
target thread and skip creating/resuming the synthetic worker.

That symbol is not exported to `dlsym` from JS; the historical investigation located it in
lara's own Mach-O and wrote `1` to its `__DATA` slot via `lara.writeBytes` before
`lara.rc.initDaemon()`, then restored `0` afterwards. The exact symbol offset is
build-specific and must not be hardcoded across builds. The current research toolkit
exposes original-thread mode through `rc.withOriginalThread(...)` / `attachPreset(...)`
(which locate and toggle the flag for you), and the daemon/SpringBoard session helpers use
their own lifecycle handling; prefer those helpers.

With original-thread mode there is no synthetic pthread, so there is no guarded
`thread_resume`. Caveat: the session keeps the target's original thread parked until the
script ends and lara auto-destroys the session (or until `rc.destroy()`); do the intended
reads/writes within that same script.

### 5. Reading the 86 MB database

`rcReadFile` starts at offset 0 and reads up to its `max` cap; it is not suitable for
arbitrary offset chunks of a huge DB by itself. Instead, while the original-thread session
was alive:

1. `open(path, O_RDONLY)` and `pread(fd, targetBuf, want, offset)` inside
   `remotemanagementd` via `lara.rc.call`.
2. `lara.rc.memReadBase64(process, targetBuf, n)` copies the buffer out (kernel-backed
   `remoteRead` page mapping).
3. `lara.writeFileBase64(home() + "/Documents/rmdump/<name>", b64)` writes raw bytes into
   lara's app container. **Important:** the destination must be under the app's
   `Documents/` or tmp, otherwise the bridge treats it as a VFS overwrite and fails with
   `Cannot read target before overwrite` (or rejects growth the same way).
4. Host fetches each chunk with `GET /file?path=<app>/Documents/rmdump/<name>` and
   concatenates locally.

The copy completed in one RC session over a series of 1 MiB chunk files. The extracted
SQLite + WAL + SHM opened cleanly with Python `sqlite3` (schema 4, 100 schema objects,
35 tables).

## Restrictions found in RMAdminStore

Active Screen Time restrictions belong to the primary `ZBLUEPRINT` row:

- `ZIDENTIFIER`: `digital_health_restrictions.<family-dsid>`
- `ZTYPE`: `restrictions`
- `ZENABLED`: 1
- `ZLIMITENABLED`: 1
- `ZORGANIZATION`: 2
- assigned to the family user/DSID via `Z_3USERS` (`Z_17USERS=1`)

Decoded `ZBLUEPRINTCONFIGURATION` rows for that blueprint:

| Config PK | DDM type | Payload |
|---:|---|---|
| 3 | `com.apple.configuration.application.store` | `allowAppRemoval: false`, `forceITunesStorePasswordEntry: true` |
| 284 | `com.apple.configuration.account.settings` | `allowAccountModification: false` |
| 283 | `com.apple.configuration.passcode.settings` | `allowPasscodeModification: false` |
| 7 | `com.apple.configuration.media.settings` | `allowBookstoreErotica: false` |
| 8 | `com.apple.configuration.system.ratings` | `ratingTVShows: 500`, `ratingMovies: 300`, `ratingApps: 300`, `allowExplicitContent: false` |
| 10 | `com.apple.configuration.system.siri` | `forceAssistantProfanityFilter: true` |
| 217 | `com.apple.configuration.system.icloud` | `allowFindMyFriendsModification: false` |
| 1 | `com.apple.configuration.system.web.contentfilter.basic` | `restrictWeb: true`, `useContentFilter: true` |
| 4 | `com.apple.configuration.system.music` | `{}` |

Other blueprints (family suffix genericized as `<family-dsid>`):

- **PK 4** `bedtime_activation_family_<family-dsid>` (type `downtime`, enabled):
  - `policy.category` PK 2: `Mode: "Ask"`, all categories `DH1001`–`DH1013`
    (`CategoriesVersion2` includes `DH1011`–`DH1013`)
  - active `ZBLUEPRINTSCHEDULE` PK 1
- **PK 2** `always_allow_activation_family_<family-dsid>` (type `always-allowed-apps`,
  enabled):
  - `policy.application` PK 9: `Mode: "Override"`, `ExemptApps: []`,
    `Apps: ["com.apple.mobilephone", "com.apple.MobileSMS", "com.apple.facetime", "com.apple.Maps"]`
- **PK 1** `managed_user_activation_<family-dsid>` (type `managed-user`, **ZENABLED=0**):
  - `system.dateandtime`: `forceAutomaticDateAndTime: true`
  - `policy.icloud.account`: `Mode: "Disallowed"`
- **Temporary usage overrides**: multiple `one_more_minute_*` (`usage-limit-override`)
  blueprints, each with one `policy.website` or one `policy.category` payload.

Non-DDM fields in the store:

`ZCOREORGANIZATIONSETTINGS` PK 2 (`ZUNIQUEIDENTIFIER = famset:<family-dsid>`):

- `ZISMANAGED=1`, `ZALLLIMITSENABLED=1`, `ZISAPPANDWEBSITEACTIVITYENABLED1=1`
- `ZCOMMUNICATIONWHILELIMITEDPOLICY=3`, `ZCONTACTMANAGEMENTSTATE=2`
- `ZISCOMMUNICATIONSAFETYSENDINGRESTRICTED=1`, `ZISCOMMUNICATIONSAFETYRECEIVINGRESTRICTED=1`
- `ZISEYERELIEFENABLED=1`
- `ZCONTENTPRIVACYSIRIIMAGEGENERATIONRESTRICTION=1`
- `ZSHAREWEBUSAGE=1`
- `ZPASSCODE1` populated (Screen Time passcode present)
- other content-privacy restriction columns are `0`

`ZSCREENTIMESETTINGS` PK 1: `ZSCREENTIMEENABLED=1`, `ZCLOUDSYNCENABLED=1`.

`ZUSERDEVICESTATE` records that management and Screen Time are enabled for the managed user
on the reference device. Device identifiers/names from that row are intentionally not
recorded here.

### Target keys and payload details

Only one row contains each target key:

- `allowAppRemoval` -> `ZBLUEPRINTCONFIGURATION.Z_PK=3`, payload length 314 bytes,
  binary plist (`bplist00`). Key string at offset 164 (`0xa4`); its boolean `false` object
  is at offset 211 (`0xd3`, `0x08`); `forceITunesStorePasswordEntry`'s `true` boolean is the
  adjacent byte at offset 212 (`0xd4`, `0x09`). Flip `0xd3` to `0x09` (historical raw-byte
  research only; use the API/editor bridge instead).
- `allowAccountModification` -> `ZBLUEPRINTCONFIGURATION.Z_PK=284`, payload length 271
  bytes, binary plist. Key string at offset 160 (`0xa0`); its `false` boolean is at offset
  184 (`0xb8`, immediately before the `ServerHash` string object); flip `0xb8` to `0x09`.
- `ServerHash` in both payloads is the **SHA-1 hex digest of the XML plist of the `Payload`
  dictionary**. If the payload is edited, this hash can be recomputed to stay internally
  consistent (the current bridge does this for supported payload types; see HANDOFF for
  canonicalization limits).

These raw-byte offsets are documented only to explain the original read-only research; the
current in-app editor and `screentime.h` bridge operate through Core Data objects and
backups/rollback, not direct SQLite or byte edits.

## Using Settings/Screen Time APIs instead of raw DB edits

The original investigation recommended calling the ScreenTime/Settings persistence APIs
rather than editing SQLite. That API route is now implemented in the experimental Screen
Time bridge (`lara/kexploit/screentime.{h,m}` and the in-app editor); see
[`HANDOFF_SCREENTIME_API.md`](HANDOFF_SCREENTIME_API.md) for the current implementation,
guarantees, and what remains unverified. The findings below remain useful background:

- `ScreenTimeAgent` (`ScreenTimeAgent`, `ScreenTimeSettingsAgent`,
  `ManagedSettingsAgent`, `ManagedSettingsSubscriber`, `PasscodeSettingsSubscriber`,
  `ManagedAppsSubscriber`, `FamilyControlsAgent`, `profiled`, `manageddeviced`,
  `appmanagedfeaturesd`) were observed running and sharing lara's shared-cache layout
  (slide delta 0).
- `ATRANSACTION`/`ATRANSACTIONSTRING` show history authors including
  `com.apple.ScreenTimeAgent`, `ScreenTimeAgent`, `com.apple.Preferences`, `Preferences`,
  and `STPersistLocalAppsOperation`, confirming ScreenTimeCore/CoreData is the normal
  writer path and Settings also edits the same store.
- In a live `remotemanagementd` RC session, the following RemoteManagement framework
  classes are reachable via `lara.rc.classAddr`:
  `RMConfiguration`, `RMModelDeclarationBase`, `RMModelConfigurationBase`,
  `RMModelPasscodeSettingsDeclaration`, `RMStoreXPCConnection`, `RMStoreUtility`,
  `RMConfigurationSubscriberClient`, `RMConfigurationSubscriberDescription`.
  `STPersistenceController`/`STBlueprint*` and `ManagedSettingsStore` are not loaded in
  `remotemanagementd`.
- The RemoteManagement API surface is callable from lara via target `objc_msgSend`
  helpers. The ScreenTime/Settings persistence API (`STPersistenceController`,
  `STBlueprint`, `STBlueprintConfiguration`) lives in `ScreenTimeAgent` (ScreenTimeCore);
  `ManagedSettings` APIs live in `ManagedSettingsAgent`.

Attempting to attach RC to `ScreenTimeAgent` with the normal synthetic-worker path failed
because its threads are idle (likely blocked in `mach_msg`): the injected guard AST does not
fire before the wait times out. This is the same wake problem seen with
`RemoteManagementAgent`. The current bridge uses original-thread/wake handling and
target-side `NSInvocation`/Core Data calls as documented in the handoff; the old raw-byte
or direct SQLite fallback is superseded (and risky).

## Research artifacts

Temporary host-only research scripts/artifact copies from the original investigation
(spawn + original-thread RC + chunked DB copy; first original-thread init; class/loaded-image
probe; host SQLite copy; extracted lara Mach-O for symbol lookup) were not committed and are
not required to use the current bridge. Any new device research should live in temporary
local notes rather than the repository and should avoid recording device identifiers,
family account IDs, tailnet addresses, or host paths.
