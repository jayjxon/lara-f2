# USB / Remote Debug Bridge (local patch)

Adds an authenticated localhost HTTP control server to lara-f2 so a host script can inspect
and modify files on the device over USB (`iproxy`) or, optionally, over LAN. The same server
also exposes a JSON-RPC 2.0 surface for daemon status and experimental UI automation; see
[`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md) for the RPC contract, UI session leases, and
mutation gates.

## Files added / changed

| File | Purpose |
|---|---|
| `lara/classes/USBDebugServer.swift` | `NWListener` HTTP server, auth, routing, danger/confirm gate, filesystem/plist/RC helpers, allowlisted commands, script runtime host |
| `lara/classes/USBDebugConfig.swift` | Shared defaults, limits/timeouts, header names, UserDefaults keys, RC process names, and paths |
| `lara/classes/USBDebugScriptPrelude.swift` | JavaScript prelude evaluated in every `/script` context inside the `lara` runtime object |
| `lara/classes/USBDebugToolkit.js` | Bundled research toolkit auto-loaded into `/script` contexts as `lara.x` |
| `lara/classes/LaraDaemon.swift` | Opt-in in-process daemon mode, UI automation toggle, shared state snapshot |
| `lara/classes/UIAutomationSession.swift` | Expiring UI session leases and SpringBoard screen-awake preference save/restore |
| `lara/classes/LaraAutomation.{h,m}` | Experimental UI automation primitives (HID/ObjC/clipboard/app launch) |
| `lara/views/app/settings/USBDebugSettingsView.swift` | Settings UI: bridge enable, port, LAN toggle, dangerous writes, daemon/UI session controls, token display/copy/regenerate |
| `lara/views/app/settings/SettingsView.swift` | Added "USB / Remote Debug" link under "Debug Bridge" |
| `lara/lara.swift` | Auto-start server on launch if enabled |
| `tools/lara_usb.py` | Stdlib-only host client library and CLI |

Xcode's synchronized root groups pick up new `.swift` files under `lara/` automatically; no
`project.pbxproj` edit is required. See [`RESEARCH_TOOLKIT.md`](RESEARCH_TOOLKIT.md) for the
script-side research toolkit reference.

## Build and install

Requires macOS + Xcode and your own signing team/bundle ID (see `docs/BUILD.md` §1, §2, §4):

```bash
xcodebuild -project lara.xcodeproj -scheme lara -configuration Release -sdk iphoneos \
  -derivedDataPath /tmp/lara_dd build CODE_SIGNING_ALLOWED=NO

rm -rf /tmp/lara_pkg && mkdir -p /tmp/lara_pkg/Payload
cp -R /tmp/lara_dd/Build/Products/Release-iphoneos/lara.app /tmp/lara_pkg/Payload/
(cd /tmp/lara_pkg && zip -qry /tmp/lara-usbdebug.ipa Payload)
```

Re-sign/package with your usual toolchain (Xcode `xcrun devicectl` or your Linux
`iloader` / `isideload` flow) and install over USB.

## DANGER model (no one-shot mutations)

Every mutating HTTP endpoint is gated by **three** independent safeguards:

1. **Settings opt-in:** `Allow Dangerous Writes` is OFF by default. Without it, every
   mutating endpoint returns `403 Forbidden` with the full danger warning and makes no change.
2. **Preview-only default:** calling `PUT /file`, `PUT /rc/file`, `POST /plist`, `POST /cmd`,
   `POST /rc/delete`, `POST /rc/mkdir`, or `POST /script` without `?confirm=1` **never writes
   anything**. It returns `409 Confirmation Required` with `danger`, `warning`, a SHA-256
   `digest` of the exact request+body, and a short-lived `confirmToken` (TTL 120 s).
   `GET /danger` lists all warnings.
3. **Exact-payload second step:** repeat the identical request with `?confirm=1` and
   `X-Lara-Confirm-Token: <token>`. The server rejects expired tokens or any payload whose
   digest differs from the preview. The host client additionally requires
   `--confirm --ack DANGER` and prompts for `DANGER` on a TTY; otherwise it exits after the
   preview with code 2.

Sensitive reads (`disabled.plist`, `EffectiveUserSettings.plist`, `ConfigurationProfiles`,
`RMAdminStore`, `ManagedSettings`, `ScreenTimeAgent`) return an `X-Lara-Danger` warning header.

`POST /v1/rpc` is not part of the HTTP preview-token flow; it has its own gates
(`Allow Dangerous Writes` for `daemon.enable`/`daemon.disable`, `Allow UI Automation RPC` plus
an active UI session for `ui.*`/`app.*`). See [`DAEMON_AUTOMATION.md`](DAEMON_AUTOMATION.md).

## Use

1. On the phone: **Run Exploit**, then **Initialize System** (VFS + SBX must be ready
   for root filesystem access).
2. Settings → **USB / Remote Debug** → enable the server, copy the token, and only if you
   intend to write, enable **Allow Dangerous Writes**.
3. On the host, forward the device's localhost port over USB:

   ```bash
   iproxy 4712 4712
   ```

4. Export the token and use the client. Mutating commands preview first; add
   `--confirm --ack DANGER` only after inspecting the warning and digest:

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

   # Preview (exit code 2, no changes made):
   python3 tools/lara_usb.py plist-set /private/var/mobile/Library/UserConfigurationProfiles/EffectiveUserSettings.plist \
       restrictedBool.allowAppRemoval.value bool true
   # Execute the exact same operation after verifying preview:
   python3 tools/lara_usb.py --confirm --ack DANGER plist-set \
       /private/var/mobile/Library/UserConfigurationProfiles/EffectiveUserSettings.plist \
       restrictedBool.allowAppRemoval.value bool true

   python3 tools/lara_usb.py put /path/to/target /local/file                  # preview
   python3 tools/lara_usb.py --confirm --ack DANGER put /path/to/target /local/file
   python3 tools/lara_usb.py cmd screentime_disable                           # preview
   python3 tools/lara_usb.py --confirm --ack DANGER cmd screentime_disable
   python3 tools/lara_usb.py repl                                             # read-only + previews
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

`rpc` methods keep their RPC-specific gates and do not use the HTTP preview/confirm flow.
`raw` handles the regular HTTP endpoints, including preview/confirm for mutating ones.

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
# Mutating helpers preview and raise PreviewOnly unless confirm=True and ack="DANGER":
c.plist_set(path, "key.path", "bool", "true", confirm=False)
```

The client never prints the auth token. `--retries N` (or `Client(..., retries=N)`) only
retries safe read-only `GET`/`HEAD` requests on transport errors or `502/503/504`; mutating
requests are never retried automatically. `--timeout N` changes the HTTP timeout for all
calls; `--script-timeout N` sets the server-side JS timeout and raises the HTTP timeout for
that script request to at least `N + 15` seconds.

## API

All requests require `X-Lara-Token: <token>`. Default bind is `127.0.0.1:4712` (USB-only
via `iproxy`); "Allow LAN binding" switches to `0.0.0.0` and should be left off.

| Endpoint | Description |
|---|---|
| `GET /status` | `dsready`, `vfsready`, `sbxready`, `rcready`, `hasOffsets`, `vfs_isready`, `dangerMode`, `mutationsAllowed`, `twoStepConfirmation`, `rcDaemonAlive`, `daemon`, `uiAutomation`, `uiAutomationStatus`, `uiSession` |
| `GET /danger` | all danger warnings, required flow, and endpoint risk levels |
| `GET /v1/status` | versioned status: API version, device, daemon, UI session, exploit states, transport flags, capability summary, full UI automation status |
| `GET /v1/capabilities` | JSON-RPC method manifest, UI session policy, error codes, and limits (see `DAEMON_AUTOMATION.md`) |
| `POST /v1/rpc` | JSON-RPC 2.0 request (single object or batch array up to 32; body cap 1 MiB) |
| `GET /logs?lines=N` | tail of app logs (`0...10000`, default 200) |
| `GET /listdir?path=<abs>&limit=N` | **READ-ONLY**; tries SBX `contentsOfDirectory`, then kernel namecache (`vfs_listdir`), then chdir-resolved kernel vnode (`vfs_listdir_vnode`) — response `source` says which; no `open()` of entries, so EPERM-denied dirs still list by name/type |
| `GET /stat?path=<abs>` | **READ-ONLY**; `stat()` attributes + kernel size (`vfs_filesize`/`vfs_vnodefilesize`) + APFS uid/gid/mode via namecache vnode (`vnodebychdir`/`vn_childvnode`/`vn_fsnode`/`apfs_get*`) — no `open()` |
| `GET /file?path=<abs>` | raw file bytes (+ `X-Lara-Danger` on sensitive paths); optional `&offset=&length=` ranged read (cap 64 MiB) |
| `PUT /file?path=<abs>` | **CRITICAL, two-step**; overwrite file (size constraint below) |
| `GET /plist?path=<abs>` | plist as JSON (falls back to text for a non-dictionary root) |
| `POST /plist?path=<abs>&op=set\|remove&key=<dot.path>&type=bool\|int\|string&value=...` | **CRITICAL, two-step**; targeted plist edit |
| `GET /diag` | **READ-ONLY**; bundle version, OS, machine, uptime, exploit/VFS/SBX/RC states |
| `GET /tree?path=<abs>&depth=N&max=N` | **READ-ONLY**; recursive SBX listing (`depth` 0...4, default 2; `max` default 1000, cap 10000) |
| `GET /backups` | **READ-ONLY**; list `Documents/USBDebugBackups/` |
| `GET /rc/file?process=<remotemanagementd\|SpringBoard>&path=<abs>&max=N` | **INTRUSIVE READ**; file read executed inside the target process via its RemoteCall session (bypasses sandbox container denial for owning-process paths, e.g. RMAdminStore); requires prior `rcinit_*` |
| `PUT /rc/file?process=<…>&path=<abs>` | **CRITICAL, two-step**; in-target write (backup read + hash verify); no size limit beyond 64 MiB cap |
| `POST /rc/delete?process=<…>&path=<abs>` | **CRITICAL, two-step**; in-target `unlink` |
| `POST /rc/mkdir?process=<…>&path=<abs>` | **CRITICAL, two-step**; in-target `mkdir` 0755 |
| `POST /cmd` actions `run`, `vfsinit`, `sbxescape`, `screentime_disable`, `screentime_enable`, `respring`, `rcinit_springboard`, `rcinit_remotemanagementd`, `rcgetpid_remotemanagementd`, `rcdestroy`, `signal_remotemanagementd` (`{"signal":9\|15\|17\|19}`) | **CRITICAL, two-step**; RemoteCall session lifecycle (SpringBoard first, then daemon), POSIX signals to remotemanagementd, and allowlisted live actions |
| `POST /script` (JS body or `?path=<abs>`, optional `&timeout=<seconds>` default 120 clamp 1...600, optional `&keeprc=1`) | **CRITICAL, two-step**; runs JavaScript inside lara with full capability bridge (see Scripting below) — updates via `/file` + `/script` need no rebuild |

Mutating HTTP endpoints: first call returns `409` preview with `confirmToken`; repeat with
`?confirm=1` and `X-Lara-Confirm-Token: <token>` within 120 s to execute.

### Scripting (JavaScriptCore)

`POST /script` runs JS in lara's process with the global `lara` object (the prelude lives in
`lara/classes/USBDebugScriptPrelude.swift`, and the native FFI bindings are registered from a
single data table in `USBDebugServer.swift`):

```js
// files (VFS/SBX/app container; root writes are same-size overwrite)
lara.readFile(path) / lara.readFileBase64(path) / lara.readFileBytes(path) / lara.readJSON(path)
lara.writeFile(path, text) / lara.writeFileBase64(path, b64) / lara.writeFileBytes(path, bytes)
lara.listdir(path, limit) / lara.stat(path) / lara.diag() / lara.backups()
// plists (mutable values, XML->binary fallback, padded overwrite, backup)
lara.plistRead(path)
lara.plistSet(path, "dot.key.path", value /* bool/int/string/object/array/null */)
lara.plistRemove(path, "dot.key.path")
// RemoteCall (process: "SpringBoard" | "remotemanagementd" | any init'd name)
lara.rc.initSpringboard() / lara.rc.initDaemon() / lara.rc.initProcess(name, service?, framework?)
lara.rc.readFile(process, path, max) / lara.rc.readBase64(...) / lara.rc.readFileBytes(...)
lara.rc.writeFile(process, path, text) / lara.rc.writeBase64(...) / lara.rc.writeFileBytes(...)
lara.rc.readBytesFile(process, path, max) / lara.rc.writeBytesFile(process, path, bytes)
lara.rc.delete(process, path) / lara.rc.mkdir(process, path)
lara.rc.call(process, "symbolName", [arg1, arg2])  // ints/hex strings, up to 8 args -> hex result
lara.rc.pid(process)                               // live session pid, or null
lara.rc.memReadBase64(process, ptrHex, size)       // remote_read -> base64 (size <= 64 MiB)
lara.rc.memWriteBase64(process, ptrHex, b64)       // remote_write (<= 64 MiB)
lara.rc.alloc(process, size)                       // target malloc -> pointer hex
lara.rc.allocString(process, str)                  // target malloc + UTF-8 string + NUL -> pointer hex
lara.rc.free(process, ptrHex)                      // target free
lara.rc.dlsym(process, "symbolName")               // target dlsym(RTLD_DEFAULT) -> address hex
lara.rc.callAddr(process, addrHex, [arg1, arg2])   // call arbitrary target address, up to 8 args -> hex
lara.rc.destroy()
// kernel R/W
lara.kread64/kread32/kread16/kread8(addrHex) -> hex string
lara.kwrite64/kwrite32/kwrite16/kwrite8(addrHex, valueHex)
lara.kreadBuf(addrHex, n) -> base64 / lara.kwriteBuf(addrHex, b64)
lara.kreadBytes(addrHex, n) -> byte array / lara.kwriteBytes(addrHex, bytes)
lara.readKernelCString(addrHex, max)
lara.kernelBase() / lara.ownProc() / lara.sharedSlideInfo(process)  // delta signed decimal, deltaHex, deltaDec, targetMmap
// in-process native FFI (lara's address space)
lara.dlsym(name) / lara.dlsymSigned(name) -> hex addr
lara.callAddr(addrHex, args) / lara.callNative(name, args)  // integer/pointer ABI, up to 8 args
lara.alloc(n) / lara.allocString(str) / lara.free(ptr)
lara.readBytes(ptr, n) / lara.writeBytes(ptr, bytes)
lara.readU8/U16/U32/U64(ptr) / lara.writeU8/U16/U32/U64(ptr, v)
// misc
lara.processInfo(nameOrPid) / lara.procList(search) / lara.pidOf(name) / lara.procExists(name)
lara.cmd(action, params)   // same actions as POST /cmd
lara.sleep(ms); print(...)/console.log(...); lara.b64encode/decode(str)
lara.limits                 // default listdir/RC read/cstring limits exposed to scripts
```

- Every `/script` context auto-loads `lara.x` from bundled `lara/classes/USBDebugToolkit.js`
  (also mirrored at `tools/research/lara_research_toolkit.js`). It adds script-side research
  wrappers on top of the primitives above: host `dlsym`/call helpers and `dladdr`, PAC-safe
  `dispatch_after_f` notification wake helpers, original-thread RemoteCall attach (`rc.init`),
  target symbol/slide/offset calls, ObjC class/method/property/ivar introspection, Mach-O
  image/symbol/offset resolution, target chunked file reads, kernel helpers, and SHA-1/SHA-256.
  See [`docs/RESEARCH_TOOLKIT.md`](RESEARCH_TOOLKIT.md),
  [`docs/HANDOFF_SCREENTIME_API.md`](HANDOFF_SCREENTIME_API.md), and the toolkit header for usage.
- Addresses/values are hex strings (or numbers for small ints); use `BigInt("0x...")` in JS for arithmetic.
- Scripts run with lara's full privileges: no per-write confirmation inside the script; the two-step
  `Allow Dangerous Writes` + confirm gate at `POST /script` launch is the control point.
- Scripts run with a JavaScriptCore watchdog: `POST /script?timeout=<seconds>` (default 120,
  clamped to 1...600). The watchdog terminates runaway JS. `POST /script?path=` binds the
  referenced file's contents into the confirmation digest, so changing the on-device script
  between preview and confirm fails the digest check.
- `__logs`/print output is returned as `logs`. By default the script runtime destroys extra
  RemoteCall daemon sessions after execution; pass `?keeprc=1` (or `?keeprc=true`) to keep them.
- CLI: `python3 tools/lara_usb.py --confirm --ack DANGER script local.js` (or `--code '...'` /
  `--path /private/.../Documents/script.js`). Use `--script-timeout N` to set the server-side
  JS timeout (the client HTTP timeout is raised to `N + 15`); the global `--timeout N` still
  controls the HTTP request timeout for all commands.

## Constraints and safety

* `vfs_overwritefile` patches `vm_map_entry` protections and overwrites in place: **new data
  must be ≤ original size**. `POST /plist` compacts XML→binary and pads with `\n` to the
  original length; `PUT /file` returns `413` if the payload is larger.
* Every overwrite backs up the original to the app's `Documents/USBDebugBackups/`.
* No arbitrary code execution, no `launchd` persistence, no debugserver/entitlement bypass.
  Commands are a fixed allowlist.
* Limits are centralized in `USBDebugConfig.swift`: headers 64 KiB, HTTP bodies 64 MiB
  (`/v1/rpc` 1 MiB), directory listing cap 10,000 entries, tree depth 0...4, log tail
  0...10,000 lines, RC/script transfers capped at 64 MiB unless noted.
* The server is off by default and bound to loopback; treat the token as a password and
  regenerate it if it leaks.
* No iPhone was connected and no Xcode toolchain was available when this patch was written,
  so it has not been compiled or run on-device yet.

## No-rebuild fallback (AFC file sharing)

`lara/Info.plist` sets `UIFileSharingEnabled = true`, so the app's `Documents/` folder is
already reachable over USB with `ifuse` / `pymobiledevice3 afc` / `idevicebackup2`. You can
stage input files or pull backups/logs from the app container without rebuilding, but AFC
cannot reach root filesystem paths — that needs the SBX/VFS bridge above.
