# Daemon mode and UI automation RPC (experimental)

The debug HTTP bridge has an opt-in **in-process daemon mode**, a versioned
JSON-RPC surface, and a lease-based UI automation session. This is experimental;
daemon mode reuses lara's existing Keep Alive silent-audio session through an
internal ownership hold (it does not overwrite the stored `cyanideKeepAlive`
preference) and suppresses the normal background RemoteCall/carrier teardown
only while that keepalive is actually running.

## Enable

Settings → USB / Remote Debug:

- **Persistent Background Daemon** (`lara.daemon.enabled`)
  Starts the HTTP bridge if needed, holds Keep Alive on, and keeps the
  exploit/RemoteCall state alive on scene `.inactive` / `.background` while the
  keepalive audio loop is healthy. If the keepalive dies, lara attempts to re-arm
  it; if that fails, normal background teardown runs instead of leaving a live
  RemoteCall/carrier without a keepalive. While enabled, the daemon also owns its
  own listener reference, so the UI "Enable Debug Server" toggle can stay off
  while the listener shows **Running (daemon)**. Stopping the daemon releases its
  listener ownership (the listener stops unless the user toggle also owns it),
  ends any active UI session, and performs normal background teardown if lara is
  in the background.
- **Allow UI Automation RPC** (`lara.daemon.uiAutomation`)
  Separate opt-in for `ui.*` and `app.*` methods. It also gates creating a UI
  session (`ui.session.begin`).

Launching with `-daemon` enables daemon mode **for that process only**; it does
not persist `lara.daemon.enabled`. Persistent daemon mode is restored at launch
only when the Settings toggle was left on. Daemon mode is still an app process:
iOS can kill it, and a force-quit while a kernel carrier is active can wedge
SpringBoard/kernel state. Stop the daemon before closing lara.

## Transport, auth, limits

All endpoints use the existing `X-Lara-Token` header. The token is generated with
`SecRandomCopyBytes`; random-generation failures fail closed (empty token never
authenticates) and confirmation-token generation failures return an error.

- `GET /v1/status` — exploit/daemon/device/capability summary, UI automation
  provider status, and active UI session state
- `GET /v1/capabilities` — method manifest, session policy, and error codes
- `POST /v1/rpc` — JSON-RPC 2.0 request (single object or batch array up to 32)

Limits: `/v1/rpc` bodies are capped at **1 MiB** (HTTP 413 before JSON parse),
other HTTP bodies at 64 MiB, headers at 64 KiB, `GET /logs`/`system.logs lines`
at `0...10000`, `ui.typeText` text at 65,536 UTF-8 bytes, `ui.setClipboard` text
at 262,144 UTF-8 bytes, `app.openURL` URL at 4,096 bytes, and `app.launch`
bundle IDs at 256 bytes (ASCII letters/digits/`.`/`_`/`-`). `ui.screenshot`
accepts `format` `png`/`jpeg`, `quality` `0...1`, and integer `maxWidth`
`16...8192`; successful responses embed base64 bytes and are not subject to the
1 MiB request cap. `Transfer-Encoding`, duplicate headers,
invalid/negative `Content-Length`, and malformed headers are rejected.

JSON-RPC semantics:

- Requests must be JSON objects with `"jsonrpc":"2.0"` and a non-empty string
  `"method"`. `"params"` is optional and must be an object.
- `"id"` may be a string, number, or null. Requests without an `id` are
  notifications: they execute but return HTTP 204 with no body. Batches containing
  only notifications return 204; otherwise the response is a JSON array.
- Read-only methods can be called without a UI session unless noted.

Error codes:

| Code | Meaning |
|---|---|
| `-32700` | Parse error (invalid JSON) |
| `-32600` | Invalid Request (bad jsonrpc/method/id/params shape, oversized batch, body too large) |
| `-32601` | Method not found |
| `-32602` | Invalid params (wrong type, bool where number required, non-finite/out-of-range, bounds/size/URL/bundle validation) |
| `-32603` | Internal error (e.g. session id generation failure) |
| `-32001` | Permission denied (UI automation toggle off, or `daemon.enable`/`daemon.disable` without Allow Dangerous Writes) |
| `-32002` | Provider unavailable / action failed (HID symbols, entitlement, client, geometry, app launch, clipboard failure) |
| `-32003` | UI session missing, expired, or invalid |

### RPC mutation gating

- `daemon.enable` / `daemon.disable` are mutating and require **Allow Dangerous
  Writes** (otherwise `-32001`). A token alone cannot flip daemon mode, start the
  keepalive audio loop, or start the listener.
- `ui.session.begin` requires **Allow UI Automation RPC** (`-32001` otherwise).
- `ui.*` (including `ui.getClipboard` and `ui.screenshot`) and `app.*` methods
  require both **Allow UI Automation RPC** and a valid active UI session; they
  accept a `sessionId` param (or alias `session`) and return `-32003` when it is
  missing, expired, or invalid. Each accepted call refreshes the lease to
  now + TTL.
- `ui.session.end` is idempotent, accepts an optional `sessionId` (omitted ends
  any active session), and `ui.session.status` is readable without a session.

## UI automation session lease and screen-awake behavior

Sessions are in-memory leases, not long-lived tokens:

- `ui.session.begin {ttlSeconds?}` returns
  `{sessionId, expiresAt, lastActivityAt, ttlSeconds, screenPower}`. Optional
  `ttlSeconds` defaults to **60** and is bounded **10...300**; invalid values
  return `-32602`.
- Each accepted UI/app request refreshes the lease to `now + ttlSeconds`. A
  server-side timer ends the session automatically after an idle TTL even if no
  further request arrives.
- `ui.session.end {sessionId?}` ends the matching active session (or any active
  session if omitted) and returns `{ended, session}`. Ending an already-idle
  session is a no-op success; ending with a different active `sessionId` returns
  `-32003`.
- `ui.session.status` returns `{active, sessionId?, expiresAt?, lastActivityAt?,
  remainingSeconds, ttlSeconds, minTtlSeconds, maxTtlSeconds, defaultTtlSeconds,
  screenPower:{applied, restorePending, error, keys}}`.
- `/v1/status` and `daemon.status` also include the current `uiSession`
  snapshot.

While a session is active, lara writes SpringBoard preferences
`SBDisableIdleSleep = true` **and** `SBDisableAutoDim = true` in the
`com.apple.springboard` domain, leaving `SBDontDimOrLockOnAC` untouched. The
original presence/value (including absent-vs-present) of both keys is persisted
in UserDefaults before writing, using `PreferenceStore` (binary plist fitting,
cfprefsd flush, and read-back verification). When the session ends explicitly,
expires, UI automation is disabled, the daemon stops, or the app terminates,
lara restores the original values (removing keys that were originally absent),
flushes cfprefsd, verifies, and clears the persisted originals. A session marker
is also persisted; if the process dies while a session is active, the next
launch restores the saved originals and clears the marker. If VFS/SBX is not
ready or the write fails, the error is reported in `screenPower.error` and the
operation is retried on readiness / foreground / next UI request. lara also sets
`UIApplication.shared.isIdleTimerDisabled` as a best-effort foreground aid.

**Caveat:** SpringBoard caches preferences; the screen-sleep/auto-dim change may
require a respring or otherwise not take effect immediately. Restoring works the
same way. Errors are surfaced rather than thrown away.

## Methods

Read-only (no session needed unless noted):

- `system.status`, `system.capabilities`, `system.logs {lines?}`
- `device.state`
- `daemon.status` (includes `uiSession`)
- `ui.capabilities` (truthful HID/entitlement/client/geometry/capability status;
  accepts no session)
- `ui.session.status`
- `ui.getClipboard` — **requires Allow UI Automation RPC + active session**
  (clipboard contents are privacy-sensitive)
- `ui.screenshot {format?, quality?, maxWidth?, sessionId}` — **requires Allow
  UI Automation RPC + active session** (screen contents are privacy-sensitive;
  works over the HTTP/Tailscale listener without USB)

Mutating / lifecycle:

- `daemon.enable`, `daemon.disable` — require Allow Dangerous Writes
- `ui.session.begin {ttlSeconds?}` — requires Allow UI Automation RPC
- `ui.session.end {sessionId?}`
- `ui.tap {x, y, sessionId}`
- `ui.longPress {x, y, duration?, sessionId}` (`duration` 0.15...5.0 s, default 0.8)
- `ui.swipe {x1, y1, x2, y2, duration?, sessionId}` (`duration` 0.05...8.0 s,
  default 0.35)
- `ui.typeText {text, sessionId}` (clipboard + HID Cmd+V; text cap 65,536 bytes)
- `ui.pressHome {sessionId}`
- `ui.setClipboard {text, sessionId}` (text cap 262,144 bytes)
- `ui.getClipboard {sessionId}`
- `ui.screenshot {format?, quality?, maxWidth?, sessionId}` (`format` `png`
  default or `jpeg`, `quality` 0...1 default 0.8, `maxWidth` 16...8192 pixels)
- `app.launch {bundleId, sessionId}`
- `app.openURL {url, sessionId}` (valid non-file URL with scheme)

Example flow:

```bash
# POST /v1/rpc with X-Lara-Token
{"jsonrpc":"2.0","id":1,"method":"ui.session.begin","params":{"ttlSeconds":60}}
# -> result.sessionId = "<id>", expiresAt, screenPower

{"jsonrpc":"2.0","id":2,"method":"ui.tap",
 "params":{"x":196,"y":420,"sessionId":"<id>"}}

{"jsonrpc":"2.0","id":3,"method":"ui.screenshot",
 "params":{"format":"png","maxWidth":1170,"sessionId":"<id>"}}
# -> result: {format, mimeType, width, height, bytes, sha256, base64,
#              strategy, orientation}

{"jsonrpc":"2.0","id":4,"method":"ui.session.end","params":{"sessionId":"<id>"}}
```

### Coordinates and geometry

Coordinates are screen points in the current scene/interface orientation,
bounded by the active `UIWindowScene` coordinate space. Internally lara converts
them to the fixed-portrait digitizer coordinate space using
`scene.coordinateSpace` → `UIScreen.fixedCoordinateSpace`, then normalizes to
`0...1`. Non-finite values and coordinates outside the current bounds are
rejected with `-32602`; unavailable geometry is rejected with `-32002` (there is
no hard-coded fallback resolution). `ui.capabilities` reports geometry validity,
current screen size, fixed-portrait size, and orientation.

### HID injection limitation

Touch/keyboard injection uses private IOKit HID symbols resolved at runtime
(including fallback to `IOHIDEventSystemClientCreateSimpleClient` and cached
load results). Availability does **not** claim success from symbols or client
creation alone: lara checks the process entitlement
`com.apple.private.hid.client.event-dispatch` at runtime (via `SecTask`), and
reports separate `symbolsLoaded`, `touchLoaded`, `keyboardLoaded`,
`clientCreated`, `entitlementChecked`, `entitled`/`authorized`, `available`, and
`keyboardAvailable` fields. The entitlement is included in
`Config/lara.entitlements` and `lara/other/lara.entitlements`, but only a build
signed with it will pass the runtime check; without it these RPCs return
`-32002` instead of pretending to work or crashing. Keyboard/consumer events do
not use the touch digitizer sender ID. Partial failures send best-effort key-up /
touch-up cleanup; sleeps are interruptible (`EINTR`-safe) deadline loops.

Gesture calls serialize on a gesture lock separate from HID state and clipboard
serialization, fetch/convert geometry on the main thread before taking the
gesture lock, and never call `dispatch_sync(main)` while holding the gesture
lock. `ui.typeText` checks HID/entitlement availability before touching the
pasteboard, rejects invalid UTF-8, and serializes clipboard set + Cmd+V with
clipboard operations.

### Pasteboard background behavior

`ui.setClipboard` / `ui.getClipboard` run on the main thread safely and are
serialized with `ui.typeText`. On iOS, pasteboard access from the background is
restricted: background writes may return success without persisting and
background reads may return empty; `ui.typeText` relies on pasteboard + Cmd+V,
so it may not work reliably in the background. This is an iOS limitation, not a
reported success guarantee.

### Screenshots

`ui.screenshot` captures the current display in lara's own process, so it works
over the HTTP/Tailscale listener with no USB connection. It does not use HID
injection and does not require the HID entitlement. It is gated like
`ui.getClipboard`: Allow UI Automation RPC plus an active UI session, and it
refreshes the session lease.

Optional parameters:

- `format`: `png` (default) or `jpeg` (`jpg` accepted as an alias).
- `quality`: JPEG quality `0...1` (default `0.8`; ignored for PNG).
- `maxWidth`: integer `16...8192` maximum output pixel width; wider captures are
  downscaled proportionally. Omitted keeps native resolution.

The result is
`{format, mimeType, width, height, bytes, sha256, base64, strategy, orientation}`
where `width`/`height` are the encoded pixel dimensions and `strategy` names the
capture path used (for example `uikit_screen_image`,
`render_server_capture_display`, `screen_iosurface`, or
`render_server_display`). `orientation` is the interface orientation applied
while redrawing the capture. Captures are redrawn to 8-bit sRGB before
encoding (avoiding 16-bit/wide-gamut encoding failures) and serialized so
concurrent requests do not stack full-screen bitmap memory.

Private symbols are resolved at runtime with `dlsym`; `ui.capabilities.screenshot`
reports which strategies are present (`uikitScreenImageAvailable`,
`uikitScreenImageWithRotationAvailable`,
`renderServerCaptureDisplayAvailable`, `screenIOSurfaceAvailable`,
`renderServerDisplayAvailable`, `strategies`, plus `lastError`/`lastStrategy`).
If capture or encoding fails, the RPC returns `-32002` with the attempted
strategies in `error.data` rather than fake success.

Caveats:

- These are private system APIs; symbol availability or behavior may change
  across iOS versions (for example `UIGetScreenImage` is not used and is not
  present on newer iOS). A missing symbol reports unavailable.
- A locked/off screen can yield a locked-screen image or a capture failure;
  background execution or another foreground app may deny or blank the capture
  depending on iOS. Failures are surfaced as `-32002` with details.
- `ui.screenshot` captures the screen as the system sees it, including
  notifications or sensitive content on screen. Treat it as a sensitive read and
  keep the listener tailnet/trusted-only.

### App launch / URL opening

`app.launch` uses `LSApplicationWorkspace` `openApplicationWithBundleID:`
(with a cached private-framework load fallback) and requires the class/method;
`ui.capabilities.appControlAvailable` reports whether it is usable.
`app.openURL` first tries `LSApplicationWorkspace` `openURL:withOptions:` (not
`openSensitiveURL:`) and falls back to `UIApplication openURL:options:`; private
calls are wrapped in `@try/@catch`, and the public fallback checks the semaphore
timeout instead of reading uninitialized state. `ui.capabilities` reports
`openURLSupported: true`.

### Capabilities truthfulness

`GET /v1/status` `capabilities` reports raw booleans from the runtime check:
`touchInjection`, `keyboardInjection`, `hidLoaded`, `hidAuthorized`,
`appControl`, `appOpenURL`, `clipboard`, `clipboardRead`, `screenshot`,
`uiSession`, plus the full `uiAutomation` and `screenshotStatus` objects.
`screenshot` is independent of HID/touch availability and only reflects whether
a native capture strategy is present. `ui.capabilities` remains the detailed
source for symbol/entitlement/client/geometry fields and session policy, and
includes `screenshotAvailable` plus the `screenshot` capability object.

## Security

The RPC endpoint uses the same token as the USB debug bridge. HTTP mutating
endpoints still require Allow Dangerous Writes plus the preview/digest/token
two-step flow; that flow does not apply to `/v1/rpc`, which instead enforces the
RPC-specific gates above. Sensitive confirmation previews log redacted query
values (names only) plus the digest. UI/app automation is intended for trusted
USB/local or tailnet access only; do not expose the listener publicly.
`ui.screenshot` and `ui.getClipboard` return privacy-sensitive screen/clipboard
contents and therefore require both Allow UI Automation RPC and a valid active
UI session, alongside the API token.
