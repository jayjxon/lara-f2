# USB / Remote Debug Bridge (local patch)

Adds an authenticated localhost HTTP control server to lara-f2 so a host script can inspect
and modify files on the device over USB (`iproxy`) or, optionally, over LAN. The same server
also exposes a JSON-RPC 2.0 surface for daemon status and experimental UI automation; see
[`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md) for the RPC contract, UI session leases, and
mutation gates.

## Files added / changed

| File | Purpose |
|---|---|
| `lara/classes/USBDebugServer.swift` | `NWListener` HTTP server, auth-before-body, connection/timeout caps, routing, dangerous-writes gate, filesystem/plist/RC helpers, backup/pruning, allowlisted `/cmd` actions, script runtime host, JSON-RPC dispatch |
| `lara/classes/USBDebugConfig.swift` | Shared defaults, limits/timeouts, header names, UserDefaults keys, backup caps, RC timeouts, script/memory caps, RPC validation limits, paths |
| `lara/classes/USBDebugScriptPrelude.swift` | JavaScript prelude evaluated in every `/script` context; exposes `lara.*`, `lara.rc.*`, kernel/host native helpers with strict UTF-8/base64 handling and byte helpers |
| `lara/classes/USBDebugToolkit.js` | Bundled research toolkit auto-loaded into `/script` contexts as `lara.x` |
| `lara/classes/USBDebugWake.m` | JavaScriptCore execution-time watchdog (`JSContextGroupSetExecutionTimeLimit` wrapper) plus XPC wake/notify and safe `vm_read`/`vm_write` helpers |
| `lara/classes/LaraDaemon.swift` | Opt-in in-process daemon mode, KeepAlive ownership hold, background decision/fail-closed teardown, UI automation toggle, shared status snapshot |
| `lara/classes/UIAutomationSession.swift` | Expiring UI session leases, serialized transitions and operation barriers, SpringBoard screen-awake preference journal/save/restore |
| `lara/classes/LaraAutomation.{h,m}` | Experimental UI automation primitives (HID touch/key/keys/buttons/ObjC/clipboard/app launch) with entitlement checks, verified clipboard writes, and honest dispatch status |
| `lara/classes/LaraUIAutomationSupport.{h,m}` | SpringBoard main-thread/RemoteCall helpers for UI state, foreground app, app list/terminate, clipboard, app launch/openURL |
| `lara/classes/LaraUIAutomationOverlay.swift` | SpringBoard top-bar + action marker/HUD overlay (lara-rendered PNGs hosted by a non-interactive SpringBoard UIWindow; hidden for clean screenshots) |
| `lara/classes/LaraScreenshot.{h,m}` | Multi-tier native screen capture (private symbols resolved via `dlsym`), runtime capability/status reporting, caps and error attempts |
| `lara/classes/laramgr.swift` | Lifecycle state snapshots/locks, generation-guarded RemoteCall init/teardown, background teardown serialized with debug-bridge RC operations |
| `lara/views/app/settings/USBDebugSettingsView.swift` | Settings UI: bridge enable, port, LAN toggle, dangerous writes, daemon/UI session controls, token display/copy/regenerate |
| `lara/views/app/settings/SettingsView.swift` | Added "USB / Remote Debug" link under "Debug Bridge" |
| `lara/views/tweaks/systemtweaks/PreferenceStore.swift` | Serialized preference writes/restores used by screen-awake and System/Camera tweaks; plist padding and read-back verification |
| `lara/views/tweaks/cyanide/tools/KeepAliveManager.swift` | Daemon KeepAlive ownership hold and lock-protected health snapshots |
| `lara/lara.swift` | Auto-start server on launch if enabled; skip persistent-daemon auto-start for diagnostic launch flags unless `-daemon` is explicit |
| `lara/lara-Bridging-Header.h` | Imports `LaraAutomation.h` and `LaraScreenshot.h` for Swift |
| `Config/lara.entitlements`, `lara/other/lara.entitlements` | Include `com.apple.private.hid.client.event-dispatch` (needed for HID UI automation) and other private entitlements |
| `tools/lara_usb.py` | Stdlib-only host client library and CLI |

Xcode's synchronized root groups pick up new `.swift`, `.m`, `.h`, and resource files under
`lara/` automatically; no `project.pbxproj` edit is required. See
[`RESEARCH_TOOLKIT.md`](RESEARCH_TOOLKIT.md) for the script-side research toolkit reference.

## Build and install

Requires macOS + Xcode. See [`BUILD.md`](BUILD.md) for the full build/signing notes,
`scripts/build_ipa.sh` vs `scripts/ipabuild.sh`, and entitlement behavior.

The CI/release script applies the HID/private entitlements with `ldid`:

```bash
# macOS with ldid available (CI installs Procursus ldid):
./scripts/build_ipa.sh
# -> build/lara.ipa (ldid -SConfig/lara.entitlements applied to Payload/lara.app/lara)
# -> build/xcodebuild.log (full xcodebuild output; uploaded with PR artifacts)
```

`scripts/ipabuild.sh` instead produces an unsigned Release (or `--debug`) IPA with
`CODE_SIGN_ENTITLEMENTS=""` and removes the signature, intended for iLoader/external signing.
If you package manually (after staging `lara.app` as `Payload/lara.app`), sign the main
binary with the entitlements file before installing:

```bash
ldid -SConfig/lara.entitlements /tmp/lara_pkg/Payload/lara.app/lara
(cd /tmp/lara_pkg && zip -qry /tmp/lara-usbdebug.ipa Payload)
```

Normal Apple-ID/free-developer re-signing flows (iLoader/SideStore) generally strip or
reject the private entitlements in `Config/lara.entitlements`. Without
`com.apple.private.hid.client.event-dispatch`, `ui.capabilities` reports
`entitlementChecked:true`, `entitled:false`, `authorized:false` for lara's direct provider,
but the UI RPC still works via the SpringBoard RemoteCall fallback: touch (`ui.tap`,
`ui.doubleTap`, `ui.longPress`, `ui.swipe`), keyboard/keys/buttons (`ui.typeText`,
`ui.pressHome`, `ui.pressKey`, `ui.pressButton`), state/wake/waits (`ui.state`, `ui.wake`,
`ui.waitFor`, `app.waitForForeground`), clipboard read/write, screenshot capture, app
launch/openURL/list/terminate and the session idle-timer keep-awake fall back to SpringBoard
APIs. Results include `provider:"springboard_rc"`; `ui.screenshot` uses
`strategy:"springboard_rc_screenshot"`. `ui.capabilities.springBoardFallback` reports
session/auto-init readiness, requires **Allow Dangerous Writes** for auto-init (an existing
SpringBoard session can still be used), and requires a healthy daemon keepalive for
background init. The automation overlay/top bar (default on; **Show UI Automation Overlay**)
also uses the SpringBoard session; screenshots exclude it unless `includeOverlay:true`.
Even in an entitled build, actual HID dispatch acceptance cannot be verified (see the HID and
fallback sections in [`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md)).

## DANGER model (dangerous writes gate)

Every mutating HTTP endpoint (`PUT /file`, `PUT /rc/file`, `POST /plist`, `POST /cmd`,
`POST /rc/delete`, `POST /rc/mkdir`, `POST /script`) requires authentication and is gated by
**one** explicit opt-in:

1. **Authentication:** all requests require `X-Lara-Token`.
2. **Settings opt-in:** `Allow Dangerous Writes` is OFF by default. Without it, every
   mutating endpoint returns `403 Forbidden` with the full danger warning and makes no change.
3. **Direct execution:** once authenticated and `Allow Dangerous Writes` is enabled, the
   mutating request executes immediately. There is no preview, digest, or confirmation-token
   second step. `GET /danger` returns the manifest of warning levels, mutation policy, RPC
   policy, and endpoint risk/warning entries.

Mutating responses include an `X-Lara-Danger` header with the level and warning for the
operation that executed. Sensitive reads (`disabled.plist`, `EffectiveUserSettings`,
`ConfigurationProfiles`, `RMAdminStore`, `ManagedSettings`, `ScreenTimeAgent`,
`CloudConfigurationDetails`) also return an `X-Lara-Danger` warning header.

`POST /v1/rpc` is not part of the HTTP mutation flow; it has its own gates
(`Allow Dangerous Writes` for `daemon.enable`/`daemon.disable` and for SpringBoard RemoteCall
auto-init / session idle-timer fallback, `Allow UI Automation RPC` plus an active UI session
for `ui.*`/`app.*`). `X-Lara-Danger` is attached to regular HTTP endpoint responses, not
JSON-RPC responses. See [`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md).

## Use

1. On the phone: **Run Exploit**, then **Initialize System** (VFS + SBX must be ready
   for root filesystem access).
2. Settings → **USB / Remote Debug** → enable the server, copy the token, and only if you
   intend to write, enable **Allow Dangerous Writes**.
3. On the host, forward the device's localhost port over USB:

   ```bash
   iproxy 4712 4712
   ```

4. Export the token and use the client. Mutating commands execute immediately once
   `Allow Dangerous Writes` is enabled on the device; read the target first and verify after:

   ```bash
   export LARA_USB_TOKEN=<token>
   python3 tools/lara_usb.py status
   python3 tools/lara_usb.py danger
   python3 tools/lara_usb.py capabilities
   python3 tools/lara_usb.py plist /private/var/mobile/Library/UserConfigurationProfiles/EffectiveUserSettings.plist
   python3 tools/lara_usb.py cat /private/var/db/com.apple.xpc.launchd/disabled.plist --out disabled.plist
   python3 tools/lara_usb.py logs 100
   # Kernel namecache listing/stat (read-only; works on files open() denies, e.g. RMAdminStore):
   python3 tools/lara_usb.py listdir "/private/var/mobile/Library/Application Support/com.apple.remotemanagementd"
   python3 tools/lara_usb.py stat "/private/var/mobile/Library/Application Support/com.apple.remotemanagementd/RMAdminStore-Local.sqlite"

   # Mutating commands (require Allow Dangerous Writes on the device):
   python3 tools/lara_usb.py plist-set /private/var/mobile/Library/UserConfigurationProfiles/EffectiveUserSettings.plist \
       restrictedBool.allowAppRemoval.value bool true

   python3 tools/lara_usb.py put /path/to/target /local/file
   python3 tools/lara_usb.py cmd screentime_disable
   python3 tools/lara_usb.py repl                                             # interactive CLI
   ```

### JSON-RPC and generic endpoints

```bash
# Single call (params optional; --params accepts JSON, @file, or - for stdin):
python3 tools/lara_usb.py rpc system.status
python3 tools/lara_usb.py rpc system.logs --params '{"lines": 50}'
python3 tools/lara_usb.py rpc ui.capabilities
python3 tools/lara_usb.py rpc ui.session.begin --params '{"ttlSeconds": 60}'
# Batch (JSON array of JSON-RPC requests):
python3 tools/lara_usb.py rpc --batch requests.json
# Complete request object from file/stdin:
python3 tools/lara_usb.py rpc --request request.json

# Any raw endpoint; JSON is pretty-printed by default (use --raw for bytes):
python3 tools/lara_usb.py raw GET /v1/status
python3 tools/lara_usb.py raw POST /v1/rpc --data '{"jsonrpc":"2.0","id":1,"method":"system.status"}'
```

`rpc` methods keep their RPC-specific gates. `raw` handles the regular HTTP endpoints,
including direct execution of mutating ones when `Allow Dangerous Writes` is enabled.
JSON-RPC notifications (valid request without `id`) and all-notification batches return HTTP
204 with no body; the CLI handles the empty response without error.

### Client library

`tools/lara_usb.py` is also importable (stdlib only):

```python
import os
from lara_usb import Client

c = Client(token=os.environ["LARA_USB_TOKEN"])
print(c.status())
print(c.rpc("system.status"))
print(c.rpc_batch(["system.status", "ui.capabilities"]))
data = c.read_file("/private/var/db/com.apple.xpc.launchd/disabled.plist")
# Mutating helpers execute directly (device must have Allow Dangerous Writes enabled):
c.plist_set(path, "key.path", "bool", "true")
```

The client never prints the auth token. `--retries N` (or `Client(..., retries=N)`) only
retries safe read-only `GET`/`HEAD` requests on transport errors or `502/503/504`; mutating
requests are never retried automatically. `--timeout N` changes the HTTP timeout for all
calls; `--script-timeout N` sets the server-side JS timeout and raises the HTTP timeout for
that script request to at least `N + 15` seconds (default script HTTP timeout is at least
120 + 15 s).

## API

All requests require `X-Lara-Token: <token>`. Default bind is `127.0.0.1:4712` (USB-only
via `iproxy`); "Allow LAN binding" switches to `0.0.0.0` and should be left off. The server
generates a 24-byte random hex token (`SecRandomCopyBytes`); random-generation failures fail
closed (an empty token never authenticates). Token comparison is constant-time. Header
authentication is checked before a request body is accepted; unauthenticated requests are
closed with `401` once headers are parsed. HTTP requests are single-request,
`Connection: close`; headers are capped at 64 KiB (`431`), malformed headers/duplicate header
names/unsupported `Transfer-Encoding`/invalid or negative `Content-Length` are rejected
(`400`), bodies at 64 MiB (`/v1/rpc` at 1 MiB), at most 64 connections are active
(`503` over cap), connections time out after 30 s (`408`), and total buffered bytes across
connections are capped (128 MiB, `503`). `/v1/rpc` oversized bodies return HTTP `413` with a
JSON-RPC `-32600` error (`id: null`); other endpoints return HTTP `413` plain text.

| Endpoint | Description |
|---|---|
| `GET /status` | `debugServer` (`running`, `starting`, `daemonOwned`, `lastError`), `dsready`, `vfsready`, `sbxready`, `rcready`, `hasOffsets`, `port`, `lan`, `vfs_isready`, `dangerMode`, `mutationsAllowed`, `rcDaemonAlive`, `daemon` (full daemon status incl. `state`, `failedClosed`, keepalive/server flags, `uiSession`), `uiAutomation` (HID/touch local-preconditions bool), `uiAutomationStatus`, `uiSession` |
| `GET /danger` | danger banner/level, mutation policy, RPC policy, and endpoint risk/warning entries |
| `GET /v1/status` | versioned status (`apiVersion`): time, device, daemon, UI session, exploit states, transport flags (`port`, `lan`, `dangerousWrites`, `uiAutomationEnabled`), capability summary, full `uiAutomation` and `screenshotStatus` objects |
| `GET /v1/capabilities` | JSON-RPC `transport` info, general `limits` object, method manifest, UI session policy, error codes, and notes (see `DAEMON_AUTOMATION.md`) |
| `POST /v1/rpc` | JSON-RPC 2.0 request (single object or batch array up to 32; body cap 1 MiB; oversized body returns HTTP 413 JSON-RPC `-32600` with `id:null`) |
| `GET /logs?lines=N` | tail of app logs (`0...10000`, default 200; RPC `system.logs` default 100) |
| `GET /listdir?path=<abs>&limit=N` | **READ-ONLY**; tries SBX/POSIX listing (`source: "sbx-contentsOfDirectory"`), then kernel namecache (`kernel-vfs_listdir`), then chdir-resolved kernel vnode (`kernel-chdir-vnode`); no `open()` of entries, so EPERM-denied dirs can still list by name/type. `limit` 1...10000 default 1000; response `count` total, `truncated`, `entries` |
| `GET /stat?path=<abs>` | **READ-ONLY**; `stat()` attributes + kernel size (`vfs_filesize`/`vfs_vnodefilesize`) + APFS uid/gid/mode via namecache vnode (`vnodebychdir`/`vn_childvnode`/`vn_fsnode`/`apfs_get*`) — no `open()` |
| `GET /file?path=<abs>` | raw file bytes (+ `X-Lara-Danger` on sensitive paths); optional ranged read with `length` 1...64 MiB (`offset` defaults to 0 if omitted) or full read (cap 64 MiB) |
| `PUT /file?path=<abs>` | **CRITICAL; requires Allow Dangerous Writes**; overwrite file. Existing targets are backed up and the write aborts if backup fails. Root/VFS targets require an existing readable file and new data `<=` original size (`.plist` targets are newline-padded); app-writable (`Documents/` or tmp) targets use atomic write and may grow |
| `GET /plist?path=<abs>` | plist as JSON (falls back to 200 text description for a non-JSON-compatible root) |
| `POST /plist?path=<abs>&op=set\|remove&key=<dot.path>&type=bool\|int\|string&value=...` | **CRITICAL; requires Allow Dangerous Writes**; targeted plist edit (bool accepts `true/false/1/0`; int base-10 integer; string raw). Reads target once, encodes XML then binary fallback if too large, requires result `<=` original size, pads with `\n` to original length, backs up via `writeFile` |
| `GET /diag` | **READ-ONLY**; bundle version/build, OS, machine, uptime, exploit/VFS/SBX/RC states, `rcDaemonProcess`, `rcDaemonAlive`, `mutationsAllowed`, `lan`, `port` |
| `GET /tree?path=<abs>&depth=N&max=N` | **READ-ONLY**; recursive SBX listing (`depth` 0...4, default 2; `max` default 1000, cap 10000); response `count`/`truncated`; sandbox-denied dirs fail (use `/listdir`) |
| `GET /backups` | **READ-ONLY**; list `Documents/USBDebugBackups/` (last 200 names; `count` shown, `total` total entries, `backups[{name,size}]`) |
| `GET /rc/file?process=<remotemanagementd\|SpringBoard>&path=<abs>&max=N` | **INTRUSIVE READ**; file read executed inside the target process via its RemoteCall session (bypasses sandbox container denial for owning-process paths, e.g. RMAdminStore); requires a live session (409 otherwise); `process` defaults to `remotemanagementd`; `max` 1...64 MiB default 16 MiB |
| `PUT /rc/file?process=<…>&path=<abs>` | **CRITICAL; requires Allow Dangerous Writes**; in-target write (body cap 64 MiB). Reads/backs up existing target first (targets >64 MiB are refused rather than truncated-backup; ENOENT skips backup), stages payload before opening/truncating, writes then truncates/fsyncs, reads back and SHA-256 verifies; backup failure aborts, verification failure returns an error |
| `POST /rc/delete?process=<…>&path=<abs>` | **CRITICAL; requires Allow Dangerous Writes**; in-target `unlink` (no backup; irreversible) |
| `POST /rc/mkdir?process=<…>&path=<abs>` | **CRITICAL; requires Allow Dangerous Writes**; in-target `mkdir` 0755 |
| `POST /cmd` actions `run`, `vfsinit`, `sbxescape`, `screentime_disable`, `screentime_enable`, `respring`, `rcinit_springboard`, `rcinit_remotemanagementd`, `rcgetpid_remotemanagementd`, `rcdestroy`, `signal_remotemanagementd` (`{"signal":9\|15\|17\|19}`) | **CRITICAL; requires Allow Dangerous Writes**; RemoteCall session lifecycle (SpringBoard first, then daemon), POSIX signals to remotemanagementd (`9/15/17/19` only; requires a live daemon session for its PID), and allowlisted live actions. Session init is serialized/generation-guarded (see `DAEMON_AUTOMATION.md`); RemoteCall calls use a 10 s per-call timeout |
| `POST /script` (JS body or `?path=<abs>`, optional `&timeout=<seconds>` default 120 clamp 1...600, optional `&keeprc=1`) | **CRITICAL; requires Allow Dangerous Writes**; runs UTF-8 JavaScript inside lara with full native capability bridge (see Scripting below) — updates via `/file` + `/script` need no rebuild |

Mutating HTTP endpoints execute immediately once authenticated and `Allow Dangerous Writes`
is enabled, and return `403 Forbidden` with the danger warning when the toggle is off. All
`path` values must be absolute, at most 4096 UTF-8 bytes, contain no `..` path component, and
contain no NUL or control characters (`< 0x20`, `0x7F`). Script-side local filesystem helpers
(`lara.mkdir`/`remove`/`rename`/`copy`/`fileExists`) are direct Foundation operations on
lara's own filesystem and do not add this path validation or the backup wrapper.

### Scripting (JavaScriptCore)

`POST /script` runs JS in lara's process with the global `lara` object (the prelude lives in
`lara/classes/USBDebugScriptPrelude.swift`, and the native FFI bindings are registered from a
single data table in `USBDebugServer.swift`):

```js
// files (VFS/SBX/app container; root writes are same-size overwrite)
lara.readFile(path) / lara.readFileBase64(path) / lara.readFileBytes(path) / lara.readJSON(path)
// readFile decodes strict UTF-8 (errors on binary); readFileBytes returns a byte array;
// writeFile encodes UTF-8 text; writeFileBase64/writeFileBytes take base64 or byte arrays.
lara.writeFile(path, text) / lara.writeFileBase64(path, b64) / lara.writeFileBytes(path, bytes)
lara.listdir(path, limit) / lara.stat(path) / lara.diag() / lara.backups()
lara.home() / lara.fileExists(path) / lara.mkdir(path) / lara.remove(path)
lara.rename(from, to) / lara.copy(from, to)
// plists (mutable values, XML->binary fallback, padded overwrite, backup)
lara.plistRead(path)
lara.plistSet(path, "dot.key.path", value /* bool/int/string/object/array/null; null removes */)
lara.plistRemove(path, "dot.key.path")
lara.plistWrite(path, rootValue) // full root replacement; fits original size and pads
// RemoteCall (process: "SpringBoard" | "remotemanagementd" | any init'd name)
lara.rc.initSpringboard() / lara.rc.initDaemon() / lara.rc.initProcess(name, service?, framework?)
lara.rc.readFile(process, path, max) / lara.rc.readBase64(...) / lara.rc.readBytesFile(...)
lara.rc.readFileBytes(...) // alias of readBytesFile
lara.rc.writeFile(process, path, text) / lara.rc.writeBase64(...) / lara.rc.writeFileBytes(...)
lara.rc.writeBytesFile(...) // alias of writeFileBytes
lara.rc.delete(process, path) / lara.rc.mkdir(process, path)
lara.rc.call(process, "symbolName", [arg1, arg2])  // ints/hex strings, up to 8 args -> hex result
lara.rc.pid(process)                               // live session pid, or null
lara.rc.memReadBase64(process, ptrHex, size)       // remote_read -> base64 (size <= 64 MiB)
lara.rc.memWriteBase64(process, ptrHex, b64)       // remote_write (<= 64 MiB)
lara.rc.alloc(process, size)                       // target malloc -> pointer hex (<= 64 MiB)
lara.rc.allocString(process, str)                  // target malloc + UTF-8 string + NUL -> pointer hex
lara.rc.free(process, ptrHex)                      // target free
lara.rc.dlsym(process, "symbolName")               // target dlsym(RTLD_DEFAULT) -> address hex
lara.rc.dlsymStripped(process, "symbolName")
lara.rc.callAddr(process, addrHex, [arg1, arg2])   // call arbitrary target address, up to 8 args -> hex
lara.rc.readBytes/writeBytes(process, ptr, ...) / readCString / readU8..U64 / writeU8..U64
lara.rc.fileExists(process, path) / lara.rc.fileSize(process, path)
lara.rc.classAddr(process, name) / lara.rc.selAddr(process, name) / lara.rc.msgSend(process, obj, sel, args)
lara.rc.slideDelta(process) / lara.rc.destroy()
// kernel R/W
lara.kread64/kread32/kread16/kread8(addrHex) -> hex string
lara.kwrite64/kwrite32/kwrite16/kwrite8(addrHex, valueHex)
lara.kreadBuf(addrHex, n) -> base64 / lara.kwriteBuf(addrHex, b64)  // <= 16 MiB
lara.kreadBytes(addrHex, n) -> byte array / lara.kwriteBytes(addrHex, bytes)
lara.readKernelCString(addrHex, max)
lara.kernelBase() / lara.ownProc() / lara.sharedSlideInfo(process)  // delta signed decimal, deltaHex, deltaDec, targetMmap
lara.sharedSlideDelta(process)
// in-process native FFI (lara's address space)
lara.dlsym(name) / lara.dlsymSigned(name) -> hex addr / lara.stripPtr(ptr)
lara.callAddr(addrHex, args) / lara.callNative(name, args)  // integer/pointer ABI, up to 8 args
lara.alloc(n) / lara.allocString(str) / lara.free(ptr)       // host alloc capped at 256 MiB
lara.readBytes(ptr, n) / lara.writeBytes(ptr, bytes)         // memory transfer capped at 64 MiB
lara.readCString(ptr, max) / lara.readU8/U16/U32/U64(ptr) / lara.writeU8/U16/U32/U64(ptr, v)
// misc
lara.processInfo(nameOrPid) / lara.procList(search) / lara.pidOf(name) / lara.procExists(name)
lara.wake(service) / lara.notify(name)
lara.cmd(action, params)   // same actions as POST /cmd
lara.sleep(ms)             // clamped to 60 s; not preemptible by the JS watchdog
print(...)/console.log(...) // collected and returned as logs
lara.b64encode(str)/lara.b64decode(b64) // UTF-8 string <-> base64; decode is strict on UTF-8/base64
lara.bytesToBase64(bytes)/lara.base64ToBytes(b64)
lara.hexToBigInt(hex)
lara.limits                 // listdirDefault, rcReadDefault, cstringDefault
```

**Autoreleased ObjC results from `/script` native calls:** `lara.callAddr` and
`lara.callNative` pass raw pointers and do not retain Objective-C return values.
The autorelease pool around a JS→native callback drains when that call returns,
so an autoreleased object returned by `objc_msgSend` or a native helper (for
example, the `NSString` from `-[NSBundle bundlePath]`) must not be kept as a raw
pointer for a later script call. It can already be freed/reused by the next
`lara.callAddr`, causing `objc_msgSend` to authenticate a stale `isa` and kill
lara with `EXC_BAD_ACCESS`/`SIGBUS` `EXC_ARM_PAC_FAIL` (observed crash report
`lara-2026-12-29-200333.ips`). `-[NSBundle mainBundle]` only survived because it
is a cached singleton. Do all work on such an object inside the same native
callback, parameterize a helper that retains its result, or explicitly send
`retain`/`objc_retain` before returning to JS (and balance the release). This
is a script-side raw-ObjC hazard, not a JSC/PAC issue in lara itself.

Safety/format constraints:

- Binary vs text: `readFile`/`lara.rc.readFile` require valid UTF-8 and return/throw an error
  for binary data (the RC error points to `readBase64`/`readBytesFile`); use
  `readFileBase64`/`readFileBytes` and `writeFileBase64`/`writeFileBytes` for raw bytes.
  `b64decode` throws on invalid base64 or invalid UTF-8; `readBytes`/`kreadBytes` return
  arrays of bytes. C-string helpers stop at the first NUL and decode UTF-8 with replacement.
- Integer arguments accept BigInt, integer numbers, and signed decimal/hex strings; negative
  values become unsigned two's-complement 64-bit words. Call helpers cap arguments at 8.
- Memory/alloc caps: host `alloc` 256 MiB, host memory transfer 64 MiB, kernel buffer 16 MiB,
  RC/target alloc and memory transfers 64 MiB, kernel/RC read file default 16 MiB / max 64 MiB,
  listdir default 1000 / max 10000, cstring default 256.
- Write caps: script body/path file and HTTP body cap 64 MiB; VFS/root writes cannot grow a
  file (same-size overwrite, `.plist` padded); app-writable writes use atomic replacement.
  Every overwrite through `lara.writeFile*`/`lara.plist*`/RC writes goes through the backup
  path and aborts on backup failure. Direct `lara.mkdir/remove/rename/copy` bypass the
  backup/path validation wrapper.
- Every `/script` context auto-loads and evaluates `lara/classes/USBDebugToolkit.js` after
  the prelude, before user code; it is also mirrored at
  `tools/research/lara_research_toolkit.js` (byte-identical, not auto-staged). Runtime lookup
  tries the bundle resource root, `classes/USBDebugToolkit.js`, then
  `lara/classes/USBDebugToolkit.js`; if the resource is missing it logs an error and user
  code still runs without `lara.x`. The toolkit adds script-side research wrappers on top of
  the primitives above: host `dlsym`/call helpers, PAC-safe `dispatch_after_f` notification
  wake helpers, original-thread RemoteCall attach (`rc.init`/`attachPreset`), target
  symbol/slide/offset calls, ObjC class/method/property/ivar introspection, Mach-O
  image/symbol/offset resolution, target chunked file reads, kernel helpers, and
  SHA-1/SHA-256. See [`docs/RESEARCH_TOOLKIT.md`](RESEARCH_TOOLKIT.md),
  [`docs/HANDOFF_SCREENTIME_API.md`](HANDOFF_SCREENTIME_API.md), and the toolkit header for
  usage.
- Scripts run with lara's full privileges: no per-write confirmation inside the script; the
  `Allow Dangerous Writes` gate at `POST /script` launch is the control point. Scripts are
  serialized globally (`scriptLock`), and RemoteCall operations are serialized with the HTTP
  RC helpers.
- Scripts run with a JavaScriptCore execution-time watchdog:
  `POST /script?timeout=<seconds>` (default 120, clamped to 1...600; non-finite falls back to
  default). The watchdog terminates runaway pure-JS execution, but cannot preempt a native
  `lara.sleep()` call or another long blocking native call. `POST /script?path=` reads the
  referenced file once and executes those exact bytes (no TOCTOU re-read).
- `__logs`/print output is returned as `logs`; success is
  `{"ok":true,"result":<string>,"logs":[...]}` and script/prelude/toolkit exceptions return
  HTTP 500 `{"ok":false,"error":...,"logs":[...]}`. By default (`keeprc` absent/false),
  completion destroys only daemon RemoteCall sessions created during that script (preexisting
  `remotemanagementd`/extra sessions survive; the SpringBoard session is not destroyed).
  Pass `?keeprc=1` (or `?keeprc=true`) to keep sessions created by the script as well.
  Calling `lara.rc.destroy()` inside the script destroys all daemon sessions plus the
  SpringBoard session, including preexisting ones.
- CLI: `python3 tools/lara_usb.py script local.js` (or `--code '...'` /
  `--path /private/.../Documents/script.js`). Use `--script-timeout N` to set the server-side
  JS timeout (the client HTTP timeout is raised to `N + 15`); the global `--timeout N` still
  controls the HTTP request timeout for all commands and can only raise the script timeout
  above that minimum.

## Constraints and safety

* Paths: `?path=` values and script/RC paths must be absolute, <=4096 UTF-8 bytes, no `..`
  component, and no NUL/control characters (`< 0x20`, `0x7F`).
* `vfs_overwritefile` patches `vm_map_entry` protections and overwrites in place: **new data
  must be <= original size** for root/VFS targets. `POST /plist` compacts XML->binary and
  pads with `\n` to the original length; `PUT /file` returns `413` if the payload is larger;
  app-writable (`Documents/` or tmp) targets use atomic replacement and can grow.
* **Backups:** writes through `PUT /file`, `POST /plist`, `PUT /rc/file`, and
  `POST /script` file/plist writes read the existing target first and write a backup under
  `Documents/USBDebugBackups/` (`<ms>_<random>_<name>`) before overwriting. A backup
  read/write/size-verification failure aborts the overwrite (HTTP 507/error) instead of
  proceeding; a target that does not exist skips backup (RC write reports
  `no prior file (ENOENT); no backup`). RC writes refuse targets larger than 64 MiB rather
  than backing up a truncated prefix. Backups are pruned before each new backup to at most
  **200 files** and **256 MiB total** (oldest names removed first; failed pruning is
  best-effort). `GET /backups` lists at most the last 200 names. `POST /rc/delete`/`mkdir`
  do not create backups. File backup caps are 64 MiB per target read.
* **RC verification:** `PUT /rc/file` stages the full payload in target memory before opening
  the destination, avoids truncating until the write completes, then ftruncates/fsyncs and
  reads back `data.count + 1` bytes; a size/hash mismatch returns an error (HTTP 500 / script
  `ok:false`) rather than success. RC ops use a 10 s per-call `doStable` timeout
  (`rcCallTimeoutMillis`) and are serialized with lifecycle teardown. A verification failure
  after a destructive write leaves the backup in place for manual recovery.
* **Security model:** the HTTP layer installs no `launchd` persistence or debugserver, and
  `/cmd` accepts only the fixed allowlist above. However `POST /script` is arbitrary
  JavaScript executing in-process with native call (`lara.callNative`/`callAddr`), kernel
  R/W, and RemoteCall access, and UI automation injects input/reads screen/clipboard. The
  `Allow Dangerous Writes` gate is the control point for HTTP mutations; review scripts and
  treat the token as a password. Tokens are never logged.
* **Limits** are centralized in `USBDebugConfig.swift`: headers 64 KiB, HTTP bodies 64 MiB
  (`/v1/rpc` 1 MiB), max 64 connections, 30 s connection timeout, 128 MiB total buffered
  bytes, directory listing cap 10,000 entries (default 1,000), tree
  depth 0...4 (default 2) and max entries 10,000 (default 1,000), log tail 0...10,000 lines
  (default 200 HTTP / 100 RPC), file read cap 64 MiB, RC default read 16 MiB / max 64 MiB,
  RC per-call timeout 10 s (`rcCallTimeoutMillis`), RC init timeout 60 s, RC target/script
  memory transfers 64 MiB, kernel buffer 16 MiB, host alloc 256 MiB, script sleep 60 s,
  RPC batch 32, text 65,536 bytes, clipboard 262,144 bytes, bundle ID 256 bytes, URL 4,096
  bytes. All limits are also exposed by `GET /v1/capabilities` (`limits` and `transport`
  objects).
* The server is off by default and bound to `127.0.0.1`; `Allow LAN binding` changes it to
  `0.0.0.0` and should be left off. Treat the token as a password and regenerate it if it
  leaks (regeneration invalidates existing clients).
* **Verification status:** the bridge/daemon/UI session/screenshot code has been built in
  CI and partially exercised on device, but HID dispatch acceptance, SpringBoard fallback
  lifecycle/orphan safety, screen-awake preference/fallback timing, screenshot behavior
  while locked/backgrounded, and some RemoteCall/private-API behaviors remain
  best-effort/unverified; see the device-validation
  notes in [`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md),
  [`RESEARCH_TOOLKIT.md`](RESEARCH_TOOLKIT.md), and
  [`HANDOFF_SCREENTIME_API.md`](HANDOFF_SCREENTIME_API.md). Private HID constants and
  dispatch ABI are not verified against private headers on every iOS build.

## No-rebuild fallback (AFC file sharing)

`lara/Info.plist` sets `UIFileSharingEnabled = true`, so the app's `Documents/` folder is
already reachable over USB with `ifuse` / `pymobiledevice3 afc` / `idevicebackup2`. You can
stage input files or pull backups/logs from the app container without rebuilding, but AFC
cannot reach root filesystem paths — that needs the SBX/VFS bridge above.
