# RMAdminStore / Screen Time findings and `remotemanagementd` access

Read-only investigation notes (no database writes performed). Device: iPhone14,7, iOS 27.0.1
(24A446), lara build with the `4e4962d` shared-cache slide fix.

## Store location and files

Path:

```
/private/var/mobile/Library/Application Support/com.apple.remotemanagementd/
```

Files observed in the context of `remotemanagementd`:

| File | Size at capture | Notes |
|---|---:|---|
| `RMAdminStore-Local.sqlite` | 86,499,328 bytes | SQLite 3, page size 4096 |
| `RMAdminStore-Local.sqlite-wal` | 519,152 bytes | WAL grows while daemons are active |
| `RMAdminStore-Local.sqlite-shm` | 32,768 bytes | WAL shared memory |
| `RMAdminStore-Local.sqlite-journal` | absent | WAL mode is active |

The database is mostly Core Data persistent history: `ACHANGE` has 1,984,430 rows and
`ATRANSACTION` 2,116 rows at capture. The actual configuration tables are small.

Host-side capture used for analysis (not a device backup):

```
/tmp/opencode/rmdb/RMAdminStore-Local.sqlite
/tmp/opencode/rmdb/RMAdminStore-Local.sqlite-wal
/tmp/opencode/rmdb/RMAdminStore-Local.sqlite-shm
```

A copy of the same data was written by lara to the app container as 86 chunk files under
`Documents/rmdump/` (`main_0000.bin`..`main_0082.bin`, `wal_0000.bin`..`wal_0001.bin`,
`shm_0000.bin`). The app container path changes on reinstall; query `lara.home()`.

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
launchd logs `denied lookup: name = com.apple.remotemanagementd, requestor = SpringBoard[37],
error = 159: Sandbox restriction` (same for lara and `RemoteManagementAgent`).

### 2. Why normal RemoteCall failed: private dyld shared-cache slide

`remotemanagementd` and `RemoteManagementAgent` run with a **private clone of the shared
region submap**, whose entries are shifted relative to lara's global submap. Other tested
processes (SpringBoard, launchd, sharingd, amsaccountsd, containermanagerd, appconduitd,
backboardd, remoted, profiled, ScreenTimeAgent, ManagedSettingsAgent, etc.) shared lara's
submap (delta 0).

Observed deltas:

- Previous boot: `-0x44c0000`
- Current boot: `+0x1079c000` (`mmap` target `0x2553eed8c` vs lara `0x244c52d8c`)

How it was found:

1. Walk target task's `vm_map` with kernel R/W (`task + off_task_map`, then `vm_map` header
   at `+0`, `vm_map_entry` next `+0x08`, start `+0x10`, end `+0x18`, tagged object `+0x28`,
   alias/offset `+0x30`, flags `+0x38`). Kernel pointers read from fields must be normalized
   with `lara.stripPtr` / `nativestrip` (PAC bits in high bits).
2. Find the top-level submap entry containing lara's `mmap` address. Its nested submap has
   143 entries. In the target, a one-off clone has the same mapped-entry size sequence but
   every mapped entry is shifted by a constant delta; the first/last hole entries are bounded
   at fixed limits and are ignored when matching.
3. Apply the delta to all shared-cache symbols in the target.

With the old code the target executed lara's `mmap` address (`0x24edb2d8c` in that boot) and
fetched `0x2701ffff` as an instruction: `EXC_BAD_INSTRUCTION` was `code=0x1/0x2701ffff`
(`EXC_ARM_UNDEFINED`, faulting instruction word) — it was not a stack fault.

**Fix (commit `4e4962d`):**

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

```
(rc.term) shared-cache slide delta=276414464 target_mmap=0x2553eed8c
(rc.term) session ready original_pc=...
(rc.term) scratch mmap=0x71ee688000
(rc.term) synthetic pthread_create ret=0x0 ...
(rc.term) synthetic thread=0xffffffde1e2ad2a0 port=0x4313 ...
(rc.term) resume_synth: got original return fault pc=0x401
(rc.term) resume_synth: original thread resumeFn returned 0x35 (synthPort=0x4313); synthetic guard never arrived
```

- `0x35` = `KERN_DENIED` (53).
- Cleanup `thread_terminate(0x4313)` then raised `EXC_GUARD`:
  `code=0x2000000200004313` = guard type 1 (Mach port), flavor 2 (`MOD_REFS`/pinned),
  target port `0x4313`, subcode 3.
- launchd reported the process exited with
  `OS_REASON_GUARD, code 0x2000000200004313`.
- On iOS 27, `thread_resume`/`thread_terminate` in `libsystem_kernel` are `mach_msg2` MIG
  client stubs (disassembly shows `mig_get_reply_port` + `mach_msg2_internal`), not simple
  trap stubs. Sending to the synthetic pthread's thread port hits the pinned-send-right
  guard. This did **not** happen in `sharingd`, `amsaccountsd`, or SpringBoard (their
  synthetic-worker init succeeds), so it is specific to the REM processes/ports.

### 4. Working workaround: original-thread RemoteCall mode

`RemoteCall` has an existing `g_rc_disable_synthetic_next` switch
(`rc_set_next_init_no_synthetic(1)`), which makes Terminus init use the hijacked original
target thread and skip creating/resuming the synthetic worker.

The symbol is not exported to `dlsym` from JS, so the flag was set directly in lara's
`__DATA`:

- Symbol in the built lara Mach-O: `_g_rc_disable_synthetic_next` at vmaddr
  `0x100805140` (offset `0x805140` from `__TEXT` base `0x100000000`).
- Runtime `__TEXT` base: read from lara's own `vm_map` first entry start via kernel R/W
  (e.g. `0x1008c8000` this boot).
- Write `1` to `text_base + 0x805140` with `lara.writeBytes` (safe own-process `vm_write`),
  verify the word changed from `0` to `1`.
- Immediately spawn `remotemanagementd`, call `lara.rc.initDaemon()` (attempts=1,
  `ok:true`, `pid:625`), then restore the flag to `0`.

With original-thread mode there is no synthetic pthread, so no guarded `thread_resume`.
Caveat: the session keeps the target's original thread parked until the script ends and
lara auto-destroys the session; do the intended reads/writes within that same script.

### 5. Reading the 86 MB database

`rcReadFile` starts at offset 0 and is not suitable for the full DB in chunks. Instead, while
the original-thread session was alive:

1. `open(path, O_RDONLY)` and `pread(fd, targetBuf, want, offset)` inside
   `remotemanagementd` via `lara.rc.call`.
2. `lara.rc.memReadBase64(process, targetBuf, n)` copies the buffer out (kernel-backed
   `remoteRead` page mapping).
3. `lara.writeFileBase64(home() + "/Documents/rmdump/<name>", b64)` writes raw bytes into
   lara's app container. **Important:** the destination must be under the app's
   `Documents/` or tmp, otherwise the bridge treats it as a VFS overwrite and fails with
   `Cannot read target before overwrite`.
4. Host fetches each chunk with `GET /file?path=<app>/Documents/rmdump/<name>` and
   concatenates locally.

The copy completed in one RC session:
`main_0000.bin..main_0082.bin` (1 MiB chunks, last 516,096 bytes), WAL 2 chunks, SHM 1
chunk. The extracted SQLite + WAL + SHM opened cleanly with Python `sqlite3` (`schema 4`,
100 schema objects, 35 tables).

## Restrictions found in RMAdminStore

Active Screen Time restrictions belong to `ZBLUEPRINT` PK 3:

- `ZIDENTIFIER`: `digital_health_restrictions.18610590672`
- `ZTYPE`: `restrictions`
- `ZENABLED`: 1
- `ZLIMITENABLED`: 1
- `ZORGANIZATION`: 2
- assigned to user DSID `18610590672` via `Z_3USERS` (`Z_17USERS=1`)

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

Other blueprints:

- **PK 4** `bedtime_activation_family_18610590672` (type `downtime`, enabled):
  - `policy.category` PK 2: `Mode: "Ask"`, all categories `DH1001`–`DH1013`
    (`CategoriesVersion2` includes `DH1011`–`DH1013`)
  - active `ZBLUEPRINTSCHEDULE` PK 1
- **PK 2** `always_allow_activation_family_18610590672` (type `always-allowed-apps`, enabled):
  - `policy.application` PK 9: `Mode: "Override"`, `ExemptApps: []`,
    `Apps: ["com.apple.mobilephone", "com.apple.MobileSMS", "com.apple.facetime", "com.apple.Maps"]`
- **PK 1** `managed_user_activation_18610590672` (type `managed-user`, **ZENABLED=0**):
  - `system.dateandtime`: `forceAutomaticDateAndTime: true`
  - `policy.icloud.account`: `Mode: "Disallowed"`
- **Temporary usage overrides**: blueprint PK 3436–3448, all `one_more_minute_*`
  (`usage-limit-override`), each with one `policy.website` (m.youtube.com for PK 3436) or
  one `policy.category` payload.

Non-DDM fields in the store:

`ZCOREORGANIZATIONSETTINGS` PK 2 (`ZUNIQUEIDENTIFIER = famset:18610590672`):

- `ZISMANAGED=1`, `ZALLLIMITSENABLED=1`, `ZISAPPANDWEBSITEACTIVITYENABLED1=1`
- `ZCOMMUNICATIONWHILELIMITEDPOLICY=3`, `ZCONTACTMANAGEMENTSTATE=2`
- `ZISCOMMUNICATIONSAFETYSENDINGRESTRICTED=1`, `ZISCOMMUNICATIONSAFETYRECEIVINGRESTRICTED=1`
- `ZISEYERELIEFENABLED=1`
- `ZCONTENTPRIVACYSIRIIMAGEGENERATIONRESTRICTION=1`
- `ZSHAREWEBUSAGE=1`
- `ZPASSCODE1` populated (Screen Time passcode present)
- other content-privacy restriction columns are `0`

`ZSCREENTIMESETTINGS` PK 1: `ZSCREENTIMEENABLED=1`, `ZCLOUDSYNCENABLED=1`.

`ZUSERDEVICESTATE`: management and Screen Time enabled for the managed user on this device
(`Z_PK=1`, `ZUSER=1`, `ZDEVICE=6` where `ZCOREDEVICE.ZIDENTIFIER =
00008110-001835910CF2601E`, name `fbi van`).

### Target keys and payload details

Only one row contains each target key:

- `allowAppRemoval` → `ZBLUEPRINTCONFIGURATION.Z_PK=3`, payload length 314 bytes,
  binary plist (`bplist00`). Key string at offset 164 (`0xa4`); its boolean `false`
  object is at offset 211 (`0xd3`, `0x08`); `forceITunesStorePasswordEntry`'s `true`
  boolean is the adjacent byte at offset 212 (`0xd4`, `0x09`). Flip `0xd3` to `0x09`.
- `allowAccountModification` → `ZBLUEPRINTCONFIGURATION.Z_PK=284`, payload length 271 bytes,
  binary plist. Key string at offset 160 (`0xa0`); its `false` boolean is at offset 184
  (`0xb8`, immediately before the `ServerHash` string object); flip `0xb8` to `0x09`.

`ServerHash` in both payloads is the **SHA-1 hex digest of the XML plist of the `Payload`
dictionary** (verified for both rows; e.g. PK 3
`eef0f53a4a94616af5dedf8c7c84db3c6a61c255`, PK 284
`9e2c39409ed3eaee7a3cf4238e042ae5372ee473`). If the payload is edited, this hash can be
recomputed to stay internally consistent.

No files were modified during this investigation.

## Using Settings/Screen Time APIs instead of raw DB edits

Current findings:

- `ScreenTimeAgent` (pid 253), `ScreenTimeSettingsAgent` (260), `ManagedSettingsAgent`
  (83), `ManagedSettingsSubscriber` (637), `PasscodeSettingsSubscriber` (628),
  `ManagedAppsSubscriber` (629), `FamilyControlsAgent` (343), `profiled` (180),
  `manageddeviced` (170), `appmanagedfeaturesd` (382) are running and all currently share
  lara's shared-cache layout (slide delta 0).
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
- The RemoteManagement API surface is therefore callable from lara via target
  `objc_msgSend` helpers. The ScreenTime/Settings persistence API (`STPersistenceController`,
  `STBlueprint`, `STBlueprintConfiguration`) lives in `ScreenTimeAgent` (ScreenTimeCore);
  `ManagedSettings` APIs live in `ManagedSettingsAgent`.

Attempting to attach RC to `ScreenTimeAgent` with the normal synthetic-worker path failed:

```
[usbdebug] rcinit ScreenTimeAgent: attempt 1
(rc.term) shared-cache slide delta=0 target_mmap=0x244c52d8c
(rc.term) failed to receive first guard exception
```

Its threads are idle (likely blocked in `mach_msg`), so the injected guard AST does not fire
before the wait times out. This is the same wake problem seen with `RemoteManagementAgent`.
The next step for the API approach is to attach RC to `ScreenTimeAgent` /
`ManagedSettingsAgent` with original-thread mode + a wake (signal or service
notification), then introspect the exact class/selector methods and call the same
CoreData/ManagedSettings methods Settings uses. If that works, it should be preferable to
raw SQLite edits because it produces proper CoreData transactions/persistent history and
notifies the policy daemons.

## Read-only research scripts / artifacts

Temporary scripts from this session (host only, not part of the app):

- `/tmp/opencode/rm_dump_full.js` — spawn + original-thread RC + chunked DB copy
- `/tmp/opencode/rm_read_origthread.js` — first successful original-thread init
- `/tmp/opencode/rmd_api_probe.js` — class/loaded-image probe in `remotemanagementd`
- `/tmp/opencode/rmdb/` — host copy of the three SQLite files
- `/tmp/opencode/lara_bin_extract/` — extracted lara Mach-O used to resolve
  `_g_rc_disable_synthetic_next` (`llvm-nm` offset)
