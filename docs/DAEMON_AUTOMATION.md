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
  keepalive audio loop is healthy. While enabled, the daemon owns its own
  listener reference, so the UI "Enable Debug Server" toggle can stay off while
  the listener shows **Running (daemon)**. Stopping the daemon releases its
  listener ownership (the listener stops unless the user toggle also owns it);
  if the daemon was enabled/held, stopping also ends any active UI session,
  initiates daemon-session destruction, and performs normal background teardown
  if lara is not active.
- **Allow UI Automation RPC** (`lara.daemon.uiAutomation`)
  Separate opt-in for `ui.*` and `app.*` methods. It also gates creating a UI
  session (`ui.session.begin`) and is checked again when validating/touching a
  session or starting an action; disabling it atomically ends the active session.
- **Show UI Automation Overlay** (`lara.daemon.uiOverlay`, default **on**)
  While a UI session is active, shows a persistent SpringBoard top bar
  (`UI AUTOMATION ACTIVE`) and transient markers/HUD for actions. Disable to
  hide all automation overlays. Screenshots exclude the overlay by default
  (`includeOverlay:true` keeps it). The overlay also requires a SpringBoard
  RemoteCall session; if the fallback cannot be created the session still works
  and `overlay.lastError` explains why the overlay is unavailable.
- **SpringBoard RemoteCall fallback auto-init** requires **Allow Dangerous
  Writes** (in addition to Allow UI Automation RPC), because it attaches a
  synthetic RemoteCall worker to SpringBoard. If Dangerous Writes is off, UI
  automation can still use an already-initialized SpringBoard session (for
  example from `/cmd rcinit_springboard`) but cannot auto-create one.

Launching with `-daemon` enables daemon mode **for that process only**; it does
not persist `lara.daemon.enabled`. Persistent daemon mode is restored at launch
only when the Settings toggle was left on **and** the launch is not a
diagnostic/autorun smoke test: launch args `-lifetest`, `-sysinit`,
`-sigtermtest`, `-primtest`, `-autorun`, `-rcprobe`, `-rctest`, `-rcdump2`,
`-rcdump3`, `-doubleinit`, `-holdrc`, and `-holdtest` suppress persistent-daemon
auto-start so lifecycle tests exercise normal teardown; pass `-daemon`
explicitly to opt in during a test. The raw debug-server setting is independent
and still starts on launch if enabled.

Daemon mode is still an app process: iOS can kill it, and a force-quit while a
kernel carrier is active can wedge SpringBoard/kernel state. Stop the daemon
before closing lara.

### Background decisions and fail-closed lifecycle

- The background keepalive decision is made once per background transition on
  the main thread and cached (`backgroundDecisionSuppressed`): if the daemon is
  enabled, not failed closed, and `KeepAliveManager.snapshot().running` is true
  (which requires the `AVAudioPlayer` to actually report `isPlaying`), teardown
  is suppressed. Otherwise lara tries `KeepAliveManager.acquire(owner:)` once,
  re-checks health, and caches the result. `USBDebugServer`,
  `UIAutomationSessionManager`, and the scene-phase handler all go through this
  same `LaraDaemon` decision, so notification observers cannot tear down UI
  sessions/daemon RemoteCall sessions before the keepalive re-arm attempt.
- If the decision is **not** suppressed, `performBackgroundCleanupIfNeeded()`
  runs once: it ends any UI session and calls `destroyDaemonSessionsNow()` with
  `closeForBackground: true` (closing the RemoteCall init gate and advancing the
  daemon session generation), then the normal scene background handler tears
  down SpringBoard/YouTube RemoteCall sessions and suspends/tears down the
  socket carrier under the shared `rcOpLock`. In daemon-suppressed mode the
  scene handler calls `laramgr.noteDaemonBackgroundSuppressed(reason:)` instead
  and returns immediately without blocking the main thread: SpringBoard /
  daemon / extra RemoteCall sessions, the active UI automation session and
  overlay, and the kernel carrier all stay alive, so `/v1/rpc` and UI
  automation remain usable while another app is foreground. On foreground,
  `handleSceneBecameActive()` sees the live session/carrier and preserves it
  instead of resuming the carrier or reinitializing RemoteCall.
- **Fail-closed:** if the daemon is enabled, not already failed closed, and the
  keepalive is not running while `UIApplication.shared.applicationState !=
  .active` (both `.inactive` and `.background`), `keepAliveFailedInBackground()`
  runs once: it sets `failedClosed = true`, releases the daemon KeepAlive owner,
  ends all UI sessions (`keepalive failed`), stops the debug server, sets
  `running = false` and a `lastError`, and starts a background teardown that
  awaits daemon-session destruction before stopping log capture and running
  `suspendForBackground`/carrier teardown and ending the background task.
  `failedClosed` remains true until foreground activation; the persisted
  `enabled` setting stays true, `state` is `"failedClosed"`, and
  `isKeepingProcessAlive` returns false. On foreground, lara clears the cached
  background decision and `failedClosed`, clears the RC background gate
  (`noteForeground`), re-arms KeepAlive if needed, restarts the daemon-owned
  server if needed, and retries.
- `destroyDaemonSessionsNow(completion:closeForBackground:)` always runs on the
  dedicated destroy queue: it takes and clears the daemon/extra session tables
  and advances `rcGeneration`, destroys the sessions under `rcOpLock`, then
  invokes `completion` after destruction finishes. `runBackgroundTeardown` waits
  for that completion before `suspendForBackground` and before ending the
  `UIBackgroundTask`, so the app is not suspended with parked synthetic daemon
  threads. `stop()` foreground path still initiates the async destroy when it
  stops daemon sessions.
- **KeepAlive ownership/transitions:** `KeepAliveManager` keeps authoritative
  state under a lock and publishes `@Published` mirrors on the main thread.
  `acquire(owner:)` records an external owner (`lara.daemon`) without touching
  the stored user setting; `release(owner:)` restores user/other-owner behavior
  and only stops audio when no user setting or external owner remains. Health
  snapshots require both the running flag and `player.isPlaying == true`, so a
  stopped/cancelled player is reported unhealthy and the daemon fails closed
  instead of claiming to be alive. Route/media-services notifications revive or
  rebuild the player within that ownership model.

Daemon status (returned by `daemon.status`, `/v1/status.daemon`, `/status.daemon`)
includes `enabled`, `running`, `state` (`stopped` | `starting` | `running` |
`failedClosed`), `failedClosed`, `keepAliveHeldByDaemon`, `keepAliveRunning`,
`backgroundAudio`, `debugServer`, `debugServerStarting`,
`debugServerOwnedByDaemon`, `debugServerError`, `uiAutomation`,
`uiAutomationEnabled`, `uiSession`, and when available `startedAt`/`lastError`.
`debugServer` is the actual listener running state; start/stop are asynchronous,
so `starting`/`debugServerStarting` can be true briefly.

## Transport, auth, limits

All endpoints use the existing `X-Lara-Token` header. Auth tokens are 24 random
bytes hex (`SecRandomCopyBytes`); random-generation failures fail closed (empty
token never authenticates). Token comparison is constant-time. HTTP headers are authenticated before
a request body is accepted; malformed/duplicate headers, unsupported
`Transfer-Encoding`, and invalid/negative `Content-Length` return `400`.
Connection/header/body limits apply as documented in
[`USB_DEBUG.md`](USB_DEBUG.md#api).

- `GET /v1/status` — API version, device, daemon status, active UI session,
  exploit states, transport flags (`port`, `lan`, `dangerousWrites`,
  `uiAutomationEnabled`), capability summary, full `uiAutomation` object, and
  `screenshotStatus`
- `GET /v1/capabilities` — `transport` info, general `limits` object, method
  manifest, session policy, error codes, and notes
- `POST /v1/rpc` — JSON-RPC 2.0 request (single object or batch array up to 32)

Limits (`USBDebugLimits`): `/v1/rpc` bodies are capped at **1 MiB**; an oversized
`/v1/rpc` body is rejected before JSON parsing with **HTTP 413** and a JSON-RPC
`-32600` error object with `id: null`. Other HTTP bodies are capped at 64 MiB
(HTTP 413 plain text), headers at 64 KiB, connections at 64 (extra connections
get 503), connection timeout 30 s (408), total buffered bytes 128 MiB,
`GET /logs`/`system.logs lines` at `0...10000`
(default 200 HTTP / 100 RPC), `ui.typeText` text at 65,536 UTF-8 bytes,
`ui.setClipboard`/`ui.getClipboard` text at 262,144 UTF-8 bytes, `app.openURL`
URL at 4,096 bytes, and `app.launch` bundle IDs at 256 bytes (ASCII letters/
digits/`.`/`_`/`-`). `ui.screenshot` accepts `format` `png`/`jpeg`, `quality`
`0...1` (JPEG only), and integer `maxWidth` `16...8192`; successful responses
embed base64 bytes and are not subject to the 1 MiB request cap, but the
encoded image is capped at 32 MiB (base64 expands it ~33%, so plan for large
responses and avoid concurrent screenshot requests on memory-constrained
devices).

JSON-RPC semantics:

- Requests must be JSON objects with `"jsonrpc":"2.0"` and a non-empty string
  `"method"`. `"params"` is optional and, when present, must be an object
  (non-object => `-32602`).
- `"id"` may be a string, number, or null (booleans/objects/arrays are invalid
  and produce `-32600` with `id: null`). A syntactically valid request without
  an `id` is a notification: it executes but its response (including method
  errors) is suppressed. **Invalid envelopes without `id` are not
  notifications**: bad `jsonrpc`/`method`/`params` return the corresponding
  error with `"id": null`, including inside batches. Batches containing only
  valid notifications return HTTP 204 with no body; otherwise the response is a
  JSON array. Non-object batch entries receive `-32600` with `id: null`; an
  empty batch or a batch over 32 returns one `-32600` error object.
- Parse errors return JSON-RPC `-32700` with HTTP 200 and `id: null`. JSON-RPC
  method/param/gate errors also use HTTP 200 with the error object, except the
  pre-parse oversized-body HTTP 413 case above.

Error codes:

| Code | Meaning |
|---|---|
| `-32700` | Parse error (invalid JSON) |
| `-32600` | Invalid Request (bad jsonrpc/method/id/params shape, oversized batch, invalid envelope) |
| `-32601` | Method not found |
| `-32602` | Invalid params (wrong type, bool where number required, non-finite/out-of-range, bounds/size/URL/bundle validation) |
| `-32603` | Internal error (e.g. session id generation failure, missing screenshot payload) |
| `-32001` | Permission denied (UI automation toggle off, or `daemon.enable`/`daemon.disable` without Allow Dangerous Writes) |
| `-32002` | Provider unavailable / action failed (HID symbols/entitlement/client, geometry, app launch, clipboard failure, screenshot capture/encode failure) |
| `-32003` | UI session missing, expired, or invalid |

### RPC mutation gating

- `daemon.enable` / `daemon.disable` are mutating and require **Allow Dangerous
  Writes** (otherwise `-32001`). A token alone cannot flip daemon mode, start the
  keepalive audio loop, or start the listener.
- `ui.session.begin` requires **Allow UI Automation RPC** (`-32001` otherwise).
  The manager's own begin check returns permission denied if the toggle changed.
- `ui.*` (including `ui.getClipboard` and `ui.screenshot`) and `app.*` methods
  require both **Allow UI Automation RPC** and a valid active UI session; they
  accept a `sessionId` param (or alias `session`, trimmed) and return `-32003`
  when it is missing/empty, expired, or invalid. Parameters are validated before
  refreshing the lease, so invalid requests do not keep an idle session alive;
  each accepted action refreshes the lease to now + TTL.
- `ui.session.end` is idempotent, accepts optional `sessionId` or `session`
  (omitted ends any active session), and `ui.session.status` / `ui.capabilities`
  are readable without a session. Ending a mismatched active session returns
  `-32003`; ending an expired session returns `ended:false` and triggers restore.
- Only `/v1/rpc` methods listed in the manifest are accepted; unknown methods
  return `-32601`. `system.capabilities` returns the same manifest/limits object
  as `GET /v1/capabilities`.

## UI automation session lease and screen-awake behavior

Sessions are in-memory leases, not long-lived tokens:

- `ui.session.begin {ttlSeconds?}` returns
  `{sessionId, expiresAt, lastActivityAt, ttlSeconds, screenPower:{applied,error}}`.
  Optional `ttlSeconds` defaults to **60** and is bounded **10...300**; invalid
  values return `-32602` (`begin` also rejects invalid TTL internally).
- Each accepted UI/app request refreshes the lease to `now + ttlSeconds`. A
  server-side timer on its own queue ends the session automatically after an
  idle TTL even if no further request arrives.
- `ui.session.end {sessionId?}` ends the matching active session (or any active
  session if omitted) and returns `{ended, session}`. Ending an already-idle
  session is a no-op success; ending with a different active `sessionId` returns
  `-32003`.
- `ui.session.status` returns `{active, sessionId?, expiresAt?, lastActivityAt?,
  remainingSeconds, ttlSeconds, minTtlSeconds, maxTtlSeconds, defaultTtlSeconds,
  screenPower:{applied, prefsApplied, fallback, fallbackActive, fallbackPending,
  fallbackSpringBoardPid, restorePending, error, fallbackError, keys}}`; the RPC
  also adds `overlay` status. `/v1/status` and `daemon.status` include the
  current `uiSession` snapshot. `sessionId` may also be passed as the `session`
  alias (shown as `sessionAlias:true` in the method manifest).
- Any holder of the auth token can read the active `sessionId` from status and
  use/end the session; the session ID is not a separate secret/capability.

### Serialization and disable/end races

- Session transitions (`begin`, `end`/`endAll`, `setAutomationEnabled`,
  expiry, timer expiry, validation/touch) serialize on `transitionLock` and
  mutate state under `stateQueue`. Disabling UI automation atomically persists
  the pref, invalidates the session, increments `operationEpoch`, cancels the
  timer, and clears the marker under the same transition lock.
- Each action validates/renews the session through `beginOperation`, which
  increments an in-flight operation count and returns the current
  `operationEpoch` token; the action must finish with `endOperation`. A
  pre-action check (`isOperationValid`) also requires the session to still be
  active, the toggle enabled, and the epoch unchanged, so an action cannot
  start after invalidation. Ending/disabling increments the epoch immediately
  and restores screen preferences only after waiting for in-flight operations
  (`waitForOperations`) so a running tap/clipboard/screenshot cannot overlap
  preference restore.
- **What remains best-effort:** invalidation/end/expiry signals active input
  automation to cancel promptly (releasing held touches/keys and restoring the
  pasteboard, `typeText`/gestures return an error) while other already-admitted
  actions finish normally. On the main thread, `end`/`disable` schedules the
  operation barrier + preference restore on a background queue and returns
  before that restore completes; while waiting it pumps the main run loop so a
  running action that needs `dispatch_sync(main)` (geometry/clipboard) can
  finish instead of deadlocking until timeout. Off-main callers wait in the
  barrier before returning. Expiry observed from a status/read query likewise
  invalidates immediately and schedules restore asynchronously rather than
  writing VFS preferences on the status path. If the process is killed, the
  persisted journal is the recovery path.

While a session is active, lara tries to write SpringBoard preferences
`SBDisableIdleSleep = true` **and** `SBDisableAutoDim = true` in the
`com.apple.springboard` domain, leaving `SBDontDimOrLockOnAC` untouched. If the
fixed-size VFS preference write cannot grow a no-padding SpringBoard plist (common
on stripped-entitlement sideloaded builds), lara asynchronously attempts to set
SpringBoard's own `UIApplication.sharedApplication.idleTimerDisabled = true`
through a SpringBoard RemoteCall session. The fallback runs outside session
locks (never blocking main/state queues on RemoteCall init) and persists an
ownership marker (including the SpringBoard pid) before setting the override;
the marker is retained until SpringBoard confirms `idleTimerDisabled=false` (or a
different SpringBoard pid proves the old process died). `screenPower.fallback`
reports `none`, `pending`, or `active`; `screenPower.applied` is true when either
the plist keys or the SpringBoard idle-timer override are active. If both paths
fail, `screenPower.error` reports the preference and fallback failure and
`screenPower.applied` stays false. Repeated UI operations do not re-run the
preference write while the fallback is active.

- **Crash-consistent originals:** before touching SpringBoard preferences, lara
  reads the existing keys and records whether each key (idle/auto-dim) and the
  internal `laraPrefsPadding` key were present, plus the original idle/auto-dim
  values, in an atomic binary plist journal
  `Documents/lara_ui_screenpower_journal.plist` (fsynced file and directory). If
  the journal cannot be persisted, lara refuses to edit SpringBoard preferences
  and reports the error in `screenPower.error`. The same originals are also
  mirrored to UserDefaults as a legacy fallback; recovery prefers the journal.
- **Absent-key exact restore:** on explicit end, expiry, UI automation disable,
  daemon stop, or app termination, lara restores original values and removes
  keys that were originally **absent** (verified by read-back), clears the
  journal/marker only after a successful verified restore, flushes cfprefsd via
  `PreferenceStore`, and clears `restorePending`. On next launch,
  `recoverLeftoverIfNeeded` restores any leftover journal/saved originals and
  clears the stale marker.
- **VFS-only padding limitation:** `PreferenceStore.write` prefers SBX, which
  can resize the plist normally; when only VFS is ready it must keep the
  original file size and uses a binary plist padded with a reserved
  `laraPrefsPadding` string. `fitBinaryPlist` searches the full feasible padding
  range (including shrink needed for growing keys), not just a ±256-byte window.
  If VFS-only still cannot fit, the write fails and the asynchronous SpringBoard
  idle-timer fallback is attempted. On restore, `laraPrefsPadding` is stripped if
  it was not originally present, but under VFS-only fallback the fixed-size
  constraint may retain/add that padding key; exact key removal for idle/auto-dim
  still works, while the padding artifact is a known limitation of the VFS-only
  path.
- `screenPower.applied: true` means either both plist keys were verified as
  `true` (`prefsApplied:true`) or the SpringBoard idle-timer fallback is active
  (`fallback:"active"`); it does **not** prove SpringBoard has reloaded plist
  keys. **Caveat:** SpringBoard caches preferences; the screen-sleep/auto-dim
  change may require a respring or otherwise not take effect immediately.
- **Fallback restore / crash consistency:** the persisted journal carries the
  fallback ownership marker and SpringBoard pid. On session end/expiry/disable/
  background/daemon teardown, release runs off the session locks; if SpringBoard
  confirms `idleTimerDisabled=false` (or the SpringBoard pid changed) the marker
  and journal are cleared. If the RelateCall session is unavailable, the marker
  remains (`screenPower.restorePending:true`, `fallbackActive:true`,
  `screenPower.error` explains the pending release) and is retried on foreground/
  readiness or next launch. A clean background teardown ends the session and
  attempts restore synchronously before the SpringBoard session is destroyed.
  A force-kill/crash leaves the marker on disk; next launch/foreground recovery
  releases SpringBoard's override when a live SpringBoard RemoteCall session is
  available (restore never auto-initializes RemoteCall while holding session
  locks), otherwise the marker stays pending until a session exists.
- **Idle timer:** `UIApplication.shared.isIdleTimerDisabled` updates go through
  a lock-protected generation counter; only the latest generation applies on
  the main thread (immediate if already on main, async dispatch otherwise), so
  a stale async `true`/`false` cannot reorder past a newer state. SpringBoard's
  `isIdleTimerDisabled` release is only attempted when lara owns the fallback
  marker, never unconditionally for another session.
- `handleWillTerminate` hides the overlay immediately and leaves persistent
  screen-power state on disk for next-launch recovery instead of blocking
  termination on RemoteCall/VFS. Journal/UserDefaults recovery itself still
  requires the app to launch again, so a reboot/uninstall without relaunch can
  leave SpringBoard preferences/override as written until the next lara launch.

## Methods

All UI methods are available in the JSON-RPC method manifest (`/v1/capabilities`).
`requiresSession` methods accept `sessionId` or the `session` alias; the manifest
marks this with `sessionAlias:true`. When lara's own HID/screen-capture/
entitlement path is unavailable (for example an iLoader or SideStore signed build
without `com.apple.private.hid.client.event-dispatch`), the server transparently
uses a SpringBoard RemoteCall fallback. Auto-initializing that fallback requires
**Allow Dangerous Writes** and a ready exploit (`dsready`); an existing
SpringBoard session (for example from `/cmd rcinit_springboard`) can still be
used. Results include a `provider` field: `lara_hid`/`lara_automation` for the
direct path and `springboard_rc` for the fallback. `ui.screenshot` uses
`strategy:"springboard_rc_screenshot"` when the fallback captured it.
`ui.capabilities.springBoardFallback` reports `available`, `sessionActive`,
`autoInitReady`, `requiresDangerousWrites`, `requiresExploitInit`, `provider`,
`covers`, sanitized `lastError`, and `note`; `ui.capabilities.providers`,
`buttons`, `keys`, `gestures`, `limits` and `overlay` provide diagnostics.

Read-only / state (sessions noted per method):

- `system.status`, `system.capabilities`, `system.logs {lines?}`
- `device.state` — lara-local model/name/OS/screen geometry/scale/brightness,
  **lara's own** app state, interface orientation (when a scene exists), and
  battery state. Use `ui.state` for system foreground/lock state.
- `daemon.status` (includes `uiSession`, `state`, `failedClosed`, keepalive and
  server fields)
- `ui.capabilities` — truthful direct HID/entitlement/client/geometry/capability
  status plus `springBoardFallback`, `providers`, `buttons`, `keys`, `gestures`,
  `limits`, `overlay`, `enabled`, `sessionRequired:true`, `coordinateSpace`,
  `screenshotAvailable`, `screenshot`, and `session`; accepts no session.
- `ui.state {sessionId}` — **requires session**; returns SpringBoard-sourced
  lock/display/foreground state:
  `{provider:"springboard_rc", screen:{on, locked, lockScreenVisible,
  lockScreenActive, inScreenOffMode, lockState?, blanked?, displayStatus?},
  foreground:{available, bundleId, displayName, state:"foreground"|"home"|"unknown",
  method, pid?, runningCount}, idleTimerDisabled?, orientation, display:{width,
  height, scale, points}, availability:{screenOn, lockState, idleTimer,
  foreground}}`. Fields unavailable on a build are omitted and flagged in
  `availability`; the query never guesses foreground from lara's own state.
- `ui.session.status` — includes screenPower fallback state and overlay status via
  RPC wrapper.
- `ui.getClipboard {overlay?, sessionId}` — **requires Allow UI Automation RPC +
  active session** (privacy-sensitive). Reads lara's pasteboard first; falls back
  to SpringBoard's pasteboard when lara's read is unavailable, non-text/too-large
  handling permits, or lara is backgrounded and returns an empty read. Returns
  `{text, available, provider, reason?}`; over the 262,144-byte cap returns
  `-32002`. Failures include provider/detail where applicable.
- `ui.screenshot {format?, quality?, maxWidth?, includeOverlay?, sessionId}` —
  **requires Allow UI Automation RPC + active session** (privacy-sensitive; works
  over the HTTP listener without USB). `includeOverlay` defaults to `false`:
  the overlay window is hidden during capture and restored afterwards; pass
  `true` to include the top bar/marker in the capture (a `SCREENSHOT` marker is
  drawn before capture when included). See Screenshots below.
- `ui.waitFor {conditions, requireAll?, timeoutMs?, pollMs?, sessionId}` —
  **requires session**; polls `ui.state` without holding `rcOpLock`.
  `conditions` may include `foregroundBundleId` (exact bundle id), `screenOn`
  (bool), `locked` (bool); at least one is required. `requireAll` defaults true;
  `timeoutMs` 100...30000 default 10000; `pollMs` 50...2000 default 200.
  Returns `{matched, timedOut, elapsedMs, requireAll, conditions, state,
  provider, lastError?}`. The accepted wait refreshes the lease once at start;
  each poll checks session validity without taking the transition lock (so
  background teardown can drain the in-flight wait) and stops with `-32003` if
  the session is ended/expired mid-wait. Keep `timeoutMs` below the remaining
  lease if you need the wait to complete under a short TTL.
- `app.list {filter?, includeSystem?, limit?, sessionId}` — **requires session**;
  lists installed apps via SpringBoard `LSApplicationWorkspace/allApplications`.
  `filter` is a case-insensitive substring on bundle id/display name; `limit`
  1...1000 default 500; `includeSystem` default false. Returns
  `{apps:[{bundleId, displayName, type, system}], count, truncated,
  totalAvailable, filter, includeSystem, limit, provider:"springboard_rc"}`.
- `app.waitForForeground {bundleId, timeoutMs?, pollMs?, sessionId}` —
  **requires session**; polls `ui.state.foreground.bundleId` until it matches or
  times out. `timeoutMs` 100...30000 default 10000; `pollMs` 50...2000 default
  200. Returns `{matched, timedOut, bundleId, foregroundBundleId, elapsedMs,
  provider, state?, lastError?}`.

Mutating / lifecycle:

- `daemon.enable`, `daemon.disable` — require Allow Dangerous Writes
- `ui.session.begin {ttlSeconds?, overlay?}` — requires Allow UI Automation RPC
  and rejects starting while lara is backgrounded without a healthy daemon
  keepalive. `overlay` defaults to the Show UI Automation Overlay setting; false
  suppresses overlay/top bar for this session. Returns `sessionId`, expiry/lease
  times, `screenPower` (with fallback fields), and `overlay` status.
- `ui.session.end {sessionId?}` — ends the session, hides the overlay/top bar
  and restores screen power (best-effort async); returns `{ended, session,
  overlay}`.
- `ui.state` / `ui.wake` / `ui.waitFor` are described above and below.
- `ui.wake {onlyIfNeeded?, overlay?, sessionId}` — idempotent wake-only support:
  reads `ui.state`; if the screen is already on it returns `woke:false,
  changed:false, alreadyOn:true` without pressing power. If off, presses the
  lock/power consumer button once, polls up to ~2.5 s, and returns `{woke,
  changed, alreadyOn, onlyIfNeeded, screenOn, locked, requiresUnlock, provider,
  verified:false}`. It never enters a passcode or biometric unlock; when locked
  it stops and reports `requiresUnlock:true`. Fails `-32002` if screen state is
  unavailable.
- `ui.tap {x, y, overlay?, sessionId}` → `{dispatched:true, verified:false,
  provider}`.
- `ui.doubleTap {x, y, intervalMs?, overlay?, sessionId}` — two taps at `(x,y)`;
  `intervalMs` 50...500 default 120 → same result shape.
- `ui.longPress {x, y, duration?, overlay?, sessionId}` (`duration` 0.15...5.0 s,
  default 0.8) → `{dispatched:true, verified:false, provider}`.
- `ui.swipe {x1, y1, x2, y2, duration?, overlay?, sessionId}` (`duration`
  0.05...8.0 s, default 0.35) → `{dispatched:true, verified:false, provider}`.
- `ui.typeText {text, overlay?, sessionId}` — rejects empty/NUL-containing
  text, max 65,536 UTF-8 bytes. Direct path uses verified clipboard write + Cmd+V + previous-
  clipboard restore; SpringBoard fallback does main-thread changeCount/read-back
  verification, Cmd+V with key-up cleanup, and restores previous clipboard items
  after ~150 ms if changeCount still matches. Returns `{dispatched:true,
  verified:false, provider}`. Secure fields may still reject paste; use
  `ui.pressKey` for Return/Delete/etc. or key-by-key entry into fields that reject paste.
- `ui.pressHome {overlay?, sessionId}` — presses the consumer Home/Menu button;
  returns `{dispatched:true, verified:false, provider}`.
- `ui.pressButton {name, duration?, overlay?, sessionId}` — named hardware/
  consumer button: `home`, `lock` (alias `power`, **toggles** sleep/wake),
  `volumeUp`, `volumeDown`, `mute`, `siri` (default duration 0.05 s, `siri`
  1.0 s; explicit `duration` validated 0.01...5.0 s). Prefer `ui.wake` for
  idempotent wake. Returns `{dispatched:true, verified:false, provider,
  button}`.
- `ui.pressKey {key?|usage?, page?, modifiers?, durationMs?, overlay?, sessionId}`
  — arbitrary keyboard-page key event with optional modifiers. Provide `key`
  or raw `usage` (not both). Supported `key` names: `return`/`enter`, `escape`/
  `esc`, `delete`/`backspace`, `tab`, `space`, `capslock`, `insert`, `home`,
  `end`, `pageUp`, `pageDown`, `forwardDelete`, arrows (`left`/`right`/`up`/
  `down`), letters `a`...`z`, digits `0`...`9`. `modifiers` accepts up to 4 of
  `cmd`/`command`/`gui`, `shift`, `alt`/`option`, `ctrl`/`control` (aliases
  normalized). `page` 1...255 default 7; `durationMs` 10...2000 default 50.
  Sends modifier-downs, key-down, hold, key-up, modifier-ups with cleanup on
  failure/cancellation. Returns `{dispatched:true, verified:false, provider,
  key, usage, page, modifiers, durationMs}`.
- `ui.setClipboard {text, overlay?, sessionId}` — max 262,144 UTF-8 bytes;
  direct path verifies changeCount/read-back; SpringBoard fallback runs on
  SpringBoard's main thread, requires changeCount advancement + read-back, and
  sets `provider:"springboard_rc"`. Does not restore previous clipboard;
  returns `{ok:true, provider}`.
- `ui.getClipboard` — described above.
- `ui.screenshot` — described above and in Screenshots.
- `app.launch {bundleId, overlay?, sessionId}` → `{launched:true, provider}`
  (direct `LSApplicationWorkspace` in lara first; falls back to SpringBoard's
  workspace even if lara lacks the class, which is required while backgrounded).
- `app.openURL {url, overlay?, sessionId}` (valid non-file URL with scheme; no
  whitespace; max 4,096 bytes) → `{opened:true, provider}` (lara first, then
  SpringBoard `LSApplicationWorkspace openURL:withOptions:`/`openURL:`).
- `app.terminate {bundleId, overlay?, sessionId}` — **requires session**;
  requests termination of a running app via SpringBoard `SBApplicationController
  killApplication:` (or app terminate/exit fallback selectors). Protected bundle
  ids are rejected with `-32602`: SpringBoard/PineBoard, AccessibilityUIServer,
  InCallService, CarPlayTemplateUIHost, mobile SMS compose, Passcode, and lara's
  own bundle id. Returns `{bundleId, wasRunning, terminated, method?, reason?,
  provider}`; `terminated` means the exit request was dispatched, `verified` is
  best-effort (re-query `app.list`/`ui.state` if needed).
- `ui.waitFor` / `app.waitForForeground` / `app.list` — described above.

Every input/app action accepts optional `overlay:false` to skip the visual
overlay for that call; omitted/true follows the session/master overlay setting.
All UI/app methods require Allow UI Automation RPC plus a valid non-expired
lease (except `ui.capabilities` and read-only system/daemon/device methods), and
each accepted call refreshes the lease.

Example flow:

```bash
# POST /v1/rpc with X-Lara-Token
{"jsonrpc":"2.0","id":1,"method":"ui.session.begin","params":{"ttlSeconds":60}}
# -> result.sessionId = "<id>", expiresAt, screenPower

{"jsonrpc":"2.0","id":2,"method":"ui.tap",
 "params":{"x":196,"y":420,"sessionId":"<id>"}}
# -> result: {"dispatched": true, "verified": false, "provider": "springboard_rc"}

{"jsonrpc":"2.0","id":3,"method":"ui.screenshot",
 "params":{"format":"png","maxWidth":1170,"sessionId":"<id>"}}
# -> result: {format, mimeType, width, height, bytes, sha256, base64,
#              strategy, orientation, rotationApplied, colorSpace[, quality]}

{"jsonrpc":"2.0","id":4,"method":"ui.session.end","params":{"sessionId":"<id>"}}
```

### Automation overlay and top bar

While a UI automation session is active (and **Show UI Automation Overlay** is
on, and the session/action did not opt out), lara draws a visual overlay on the
phone using a non-interactive SpringBoard `UIWindow` at window level `1000001`:

- A persistent top-center pill under the safe/status area reading
  **`UI AUTOMATION ACTIVE`** with an orange/red indicator, present for the whole
  session (including while lara is backgrounded in daemon mode).
- Transient action feedback (about 1.9 s, auto-cleared; replaced by the next
  action): tap/double-tap ripple rings, long-press rings, swipe path with
  direction arrow, button badge near the top (`HOME`, `LOCK`, `VOLUMEUP`, ...),
  and a compact bottom HUD line showing the action and provider (for example
  `TAP (196, 420) · springboard_rc`, `SWIPE (100,500) -> (300,500) ·
  lara_hid`). `typeText` shows only the character count (never text contents);
  clipboard events show lengths/labels (never clipboard contents); URL opens
  show only scheme/host; screenshots show format only.
- Screenshots hide the entire overlay window by default (`includeOverlay:false`)
  and restore it after capture; `includeOverlay:true` keeps the overlay (and
  draws a `SCREENSHOT` marker before capture) so the capture shows what the
  automation did.
- The overlay window is non-interactive (`userInteractionEnabled = false`) so it
  never steals touches. It is hidden on session end/expiry/disable, before
  SpringBoard RemoteCall teardown/destroy, and in `handleWillTerminate`.
- `ui.capabilities.overlay` / `ui.session.status.overlay` report fields:
  `masterEnabled`, `sessionActive`, `sessionEnabled`, `effectiveEnabled`,
  `windowVisible`, `topBarVisible`, `actionVisible`, `capturedHidden`,
  `provider:"springboard_rc"`, `windowLevel:1000001`, `lastError`, `note`.
- Rendering happens in lara (transparent PNGs written into SpringBoard's `/tmp`
  view through RemoteCall); SpringBoard only hosts two `UIImageView`s and
  updates them on its main thread. The overlay therefore requires a SpringBoard
  RemoteCall session (auto-init gated by Allow Dangerous Writes). If it cannot
  be created, actions still run and `overlay.lastError` explains the failure.

### Coordinates and geometry

Coordinates are screen points in lara's current scene/interface orientation,
bounded by that coordinate space. Internally lara converts them to the
fixed-portrait digitizer coordinate space using `scene.coordinateSpace` ->
`UIScreen.fixedCoordinateSpace`, then normalizes to `0...1`. Non-finite values
and coordinates outside the current bounds are rejected with `-32602`;
unavailable geometry is rejected with `-32002` (there is no hard-coded fallback
resolution). `ui.capabilities.geometry` reports `valid`, `orientation`,
`screenWidth`/`screenHeight`, `fixedWidth`/`fixedHeight`, and `source`
(`foregroundScene` or `screenFallback`).

Geometry prefers lara's foreground-active `UIWindowScene` (then
foreground-inactive); if no such scene exists (for example while lara is
backgrounded behind another app), it falls back to `UIScreen.coordinateSpace`
with `UIScreen.fixedCoordinateSpace`, derives orientation from the coordinate
transform, and finally falls back to `UIDevice.orientation` / a deterministic
dimension-based landscape-right/portrait guess. This is best-effort: a stale or
unknown scene/screen orientation, multi-scene iPad selection, or a foreground
app in a different orientation can still map coordinates to the wrong target;
verify geometry/orientation before driving sensitive UI, and prefer checking
`geometry.source`/`orientation` after rotation.

### HID injection limitation

Touch/keyboard injection uses private IOKit HID symbols resolved at runtime
(`dlopen`/`dlsym`, with bounded retry/caching, preferring
`IOHIDEventSystemClientCreateSimpleClient` and falling back to the general
client constructor). Availability does **not** claim success from symbols or
client creation alone: lara checks the process entitlement
`com.apple.private.hid.client.event-dispatch` at runtime (via `SecTask`), and
the status object reports `symbolsLoaded` (`loaded`), `touchLoaded`,
`keyboardLoaded`, `clientCreated`, `entitlementChecked`, `entitled`,
`authorized`, `available`, `keyboardAvailable`, `symbolLoadAttempts`,
`symbolLoadComplete`, `clientConstructor`, geometry,
`appControlAvailable`/`appControlNote`, `openURLSupported`/`openURLProvider`,
`clipboardSupported`/`clipboardReadSupported`, `entitlementKey`,
`availableMeaning: "local_preconditions_only"`, `authorizationNote`,
`dispatchVerified:false`, `dispatchVerification:"unverified"`,
`dispatchAttempted`, `dispatchAttemptCount`, `dispatchResultCaveat`,
`lastOperation`, and `lastError`. `available`/`keyboardAvailable` mean local
preconditions only (entitlement + symbols + client), not that IOKit or
SpringBoard accepted an event.

The entitlement is included in `Config/lara.entitlements` and
`lara/other/lara.entitlements`, but only a build signed with it (for example the
`ldid` flow in `scripts/build_ipa.sh`) will pass the runtime check; without it
status reports `entitled:false`/`authorized:false` for lara's direct provider.
Normal Apple-ID/free sideloading (iLoader/SideStore) strips private
entitlements; see [`BUILD.md`](BUILD.md).

**SpringBoard RemoteCall fallback:** when the direct provider is unavailable,
the server uses (and, if allowed, auto-initializes) a SpringBoard RemoteCall
session. Auto-init requires a ready exploit (`Exploit + Initialize System`) and
**Allow Dangerous Writes**; it is allowed from background only when lara's
daemon keepalive is healthy (`laramgr.rcinit(allowBackground:)`), and concurrent
callers coalesce onto one in-flight initialization (bounded by
`USBDebugLimits.rcInitTimeout`, 60 s). It creates touch/button/key events inside
SpringBoard using SpringBoard's own
`com.apple.private.hid.client.event-dispatch` entitlement and a small runtime
arm64 call trampoline for the double-valued IOHID constructors; keyboard and
consumer buttons do not require the RWX stub (only touch digitizer events do).
Touch/pointer keys, clipboard, screen capture, app launch/openURL, app
list/terminate, UI state queries and the idle-timer fallback use SpringBoard
APIs when lara's own path fails or is entitlement-gated. Touch coordinates are
normalized from the reported geometry/orientation exactly like the direct path.
If the fallback cannot be created (exploit not ready, Dangerous Writes off,
init fails/times out), the RPC returns `-32002` with a sanitized fallback error;
when the direct provider reported available but failed, the error includes both
direct and fallback details. Fallback results report
`provider:"springboard_rc"`; screenshot uses
`strategy:"springboard_rc_screenshot"`. Target resources (HID client, call stub,
argument buffers, symbol/selector caches) are keyed by SpringBoard pid and
reused across same-process session rebuilds; stale pids are not freed in a dead
process. Target strings/images are released where ownership is +1.
The fallback is experimental: it relies on SpringBoard's private APIs/
entitlements and runs synthetic RemoteCall code in SpringBoard (a force-kill of
lara while that session is active can orphan a parked SpringBoard worker until
respring). `springBoardFallback.available` reports session/auto-init readiness
conditions, not guaranteed acceptance. Prefer a properly entitled build for
long-lived unattended automation and stop the UI session / lara cleanly when
done.

Even when the direct entitlement bit is present, actual dispatch acceptance is
unverified because `IOHIDEventSystemClientDispatchEvent` returns `void`;
therefore gesture/keyboard RPC successes report
`{"dispatched":true,"verified":false}` and never guarantee an app acted on the
input. The raw private HID field IDs/masks/sender ID and the ABI are compiled
without private headers and must be validated on-device; wrong field IDs fail
silently. The consumer Home usage is also unverified on iOS 27. Keyboard/consumer
events do not use the touch digitizer sender ID. Partial failures send
best-effort key-up / touch-up cleanup (both direct and SpringBoard fallback,
including swipe move failures and Cmd+V modifier release); gesture sleeps are
interruptible (`EINTR`-safe) deadline loops, and lifecycle teardown/session
invalidation signals active direct and SpringBoard-fallback gestures/typing to
release input (and restore the pasteboard) and exit promptly instead of holding
`rcOpLock` across a long sleep.

Gesture calls serialize on a gesture lock separate from HID state and clipboard
serialization, fetch/convert geometry on the main thread before taking the
gesture lock, and never call `dispatch_sync(main)` while holding the gesture
lock. Clipboard operations use a mutex (try-lock on the main thread, so a main
caller reports busy instead of deadlocking against a background caller that is
dispatching to main). `ui.typeText` checks HID/entitlement preconditions before
touching the pasteboard, rejects NULL/invalid UTF-8/empty text, verifies the
pasteboard write via changeCount + read-back, re-verifies before Cmd+V, then
restores the previous pasteboard items after a short delay (~150 ms) only if
the clipboard changeCount still matches its own write (another app's change is
not clobbered). Subsequent secure text fields still reject programmatic paste;
`ui.typeText` is not per-key typing. If restore fails or another writer changes
the clipboard, the injected text may remain on the general pasteboard (the
failure is recorded in automation status `lastError`); background restriction
can also fail verification, which returns `-32002` rather than claiming
success.

### Pasteboard background behavior

`ui.setClipboard` / `ui.getClipboard` / `ui.typeText` are serialized by a shared
RPC clipboard operation lock and never hold it across login/UI waits. On iOS,
pasteboard access from the background is restricted for lara's own process:
background writes may be rejected or not advance `changeCount` and background
reads may return empty/unavailable. When that happens the server runs the
fallback inside SpringBoard on its main thread (`provider:"springboard_rc"`),
verifies changeCount advancement and read-back (including non-empty text and
empty text), and for `ui.typeText` keeps the previous pasteboard items and
restores them after Cmd+V (~150 ms) only if changeCount still matches (a failed
restore is logged; it never blindly clobbers another writer). `ui.getClipboard`
also tries the SpringBoard pasteboard when lara's own read is empty while lara is
backgrounded; if the fallback fails it returns the direct result with a warning,
or `available:false`/`reason:"unavailable"` with provider and detail. A failed
direct write is reported only if the SpringBoard fallback also fails; all
results include a `provider` field.

### Screenshots

`ui.screenshot` works over the HTTP listener with no USB connection. It does
not require HID injection. It is gated like `ui.getClipboard`: Allow UI
Automation RPC plus an active UI session, and it refreshes the session lease.
The server first tries the SpringBoard RemoteCall capture path
(`_UICreateScreenUIImage` + `UIImagePNGRepresentation` executed in SpringBoard).
The PNG bytes are copied directly from SpringBoard memory (no temp screenshot
file), then encoded by the same native `LaraScreenshot` pipeline used for direct
captures (`lara_screenshot_encode_captured_data`): orientation rotation,
maxWidth on the upright size, 8-bit standard-range sRGB output, dimension/
pixel/encoded-size caps and PNG/JPEG format/quality all match the native path.
The result has `strategy:"springboard_rc_screenshot"`, `colorSpace:"sRGB"`,
`verified:false`, and honors `format`/`quality`/`maxWidth`; if the SpringBoard
path fails/unavailable, lara's own native capture tiers run (below). Native
capture is serialized in the native layer. By default the overlay is hidden for
the capture (`includeOverlay:false`) and restored afterwards; `includeOverlay:true`
keeps it visible and draws a `SCREENSHOT` marker before capture.

Tiers (first usable result wins once the SpringBoard fallback is unavailable): `uikit_screen_image`
(`_UICreateScreenUIImage`), `uikit_screen_image_with_rotation`
(`_UICreateScreenUIImageWithRotation(NO)`), `render_server_capture_display`
(`CARenderServerCaptureDisplay`), `screen_iosurface` (`UIWindow
+createScreenIOSurface` + `UICreateCGImageFromIOSurface`), and
`render_server_display` (`CARenderServerRenderDisplay` into an IOSurface; main
display only). Private symbols are resolved at runtime with `dlsym`; missing
symbols are reported unavailable and skipped. `render_server_display` clears the
surface before rendering and rejects an all-zero result (no pixels written), but
a genuinely black screen can also fail that tier and the other tiers are
best-effort; partial/stale content detection is not implemented.

Optional parameters:

- `format`: `png` (default) or `jpeg` (`jpg` accepted as an alias; whitespace/
  case normalized; non-string/empty/invalid => `-32602`).
- `quality`: JPEG quality `0...1` (default `0.8`); non-finite/non-number/null
  is rejected by parameter validation. For PNG any finite number is accepted
  and ignored (native PNG encoding uses no quality); values are only
  range-checked for JPEG.
- `maxWidth`: integer `16...8192` maximum output pixel width; wider captures are
  downscaled proportionally. Omitted keeps native resolution (the native C API
  uses 0 as its "no downscale" sentinel, but the RPC rejects 0); non-integer,
  negative, >8192, or non-number/null => `-32602`.
- `includeOverlay`: boolean, default `false`. When false, the automation overlay
  window is hidden during capture and restored after; when true it stays in the
  capture (and a `SCREENSHOT` marker is shown). Invalid non-boolean values return
  `-32602`.

The result is
`{format, mimeType, width, height, bytes, sha256, base64, strategy, orientation,
rotationApplied, colorSpace[, quality]}` where `width`/`height` are encoded
pixel dimensions, `strategy` names the capture tier used, `orientation` is the
interface orientation metadata used while redrawing, `rotationApplied` reports
whether an orientation rotation was applied (already-upright/pre-rotated
landscape captures may skip rotation to avoid double-rotation), `colorSpace` is
`sRGB`, and `quality` is present only for JPEG. `data` is replaced by
`bytes`/`sha256`/`base64`. Captures are redrawn to an 8-bit standard-range sRGB
bitmap before encoding (avoiding 16-bit/wide-gamut encoding failures) and
downscaled to `maxWidth` before applying the output pixel budget.

Output/processing caps: each dimension <=16384, pixel budget <=64 Mi pixels,
encoded bytes <=32 MiB (`LaraScreenshot.m`); JPEG/PNG failures or exceeding the
cap return `-32002` with `error.data.screenshot` (status snapshot) and
`error.data.attempts` (failure messages; always present, possibly empty on the
early unavailable check). Capture lock behavior: a non-main caller waits up to
12 s for another capture, then fails with attempts; a main-thread caller
try-locks and reports busy rather than deadlocking, and a background capture
dispatches to main with a 10 s timeout (a hung private capture can still stall
the main thread itself; there is no cancellation of an already-entered private
call). Capture/encode memory can be significant at the 32 MiB encoded cap
(~43 MiB base64 plus JSON copies), and the HTTP server can handle concurrent
requests, so avoid parallel full-resolution captures.

Private symbols are resolved at runtime with `dlsym`; `ui.capabilities.screenshot`
(and `/v1/status.screenshotStatus`) reports `available`/`supported` (true when
at least one strategy's symbols exist; **symbol-only**, `runtimeVerified:false`),
`availabilityBasis:"symbols_only"`, `availabilityNote`, `symbolsAvailable`,
`formats`, `defaultFormat`, `supportsQuality`, `supportsMaxWidth`,
`maxWidthRange`, `maxDimension`, `maxPixels`, `maxEncodedBytes`, `colorSpace`,
`bitsPerComponent`, `captureTimeoutSeconds`, `lockTimeoutSeconds`, `strategies`,
`uikitScreenImageAvailable`,
`uikitScreenImageWithRotationAvailable`,
`renderServerCaptureDisplayAvailable`, `screenIOSurfaceAvailable`,
`renderServerDisplayAvailable`, `displayScope:"active_foreground_screen"`,
`renderServerDisplayMainDisplayOnly:true`, `lastError`, `lastStrategy`, and
`lastCaptureSucceeded` (null before any attempt). `available:true` therefore
does not guarantee a capture will succeed; if all tiers fail or encoding fails,
the RPC returns `-32002` with attempted strategies in `error.data.attempts`
rather than fake success.

Caveats:

- These are private system APIs; symbol availability or behavior may change
  across iOS versions (for example `UIGetScreenImage` is not used and is not
  present on newer iOS). A missing symbol reports unavailable.
- A locked/off screen can yield a locked-screen image or a capture failure;
  background execution or another foreground app may deny or blank the capture
  depending on iOS. Failures are surfaced as `-32002` with details.
- Orientation/target selection is best-effort like geometry: it prefers a
  foreground-active/inactive scene, falls back to screen coordinate spaces and
  device orientation in the background, and supports only the main display for
  the render-server-display tier; multi-scene/external display behavior is
  unverified.
- `ui.screenshot` captures the screen as the system sees it, including
  notifications or sensitive content on screen. Treat it as a sensitive read and
  keep the listener loopback/trusted-only.

### App launch / URL opening

`app.launch` first tries `LSApplicationWorkspace` `openApplicationWithBundleID:`
inside lara (loading private MobileCoreServices/CoreServices if needed). If that
fails (commonly because lara is backgrounded or lacks
`com.apple.springboard.launchapplications`), it falls back to the same
`LSApplicationWorkspace` call inside SpringBoard via RemoteCall on SpringBoard's
main thread and returns `provider:"springboard_rc"`; it works OTA even while lara
is in the background and even if lara lacks the class (no early capability guard
blocks the fallback). `app.openURL` tries lara's
`LSApplicationWorkspace openURL:withOptions:` then `UIApplication
openURL:options:completionHandler:`, and finally SpringBoard's
`LSApplicationWorkspace openURL:withOptions:` / `openURL:` with selector guards;
results include `provider` and combined direct/fallback errors on failure.
`app.list` and `app.terminate` use SpringBoard `LSApplicationWorkspace` /
`SBApplicationController` on main; termination protects SpringBoard and lara
itself and only requests exit (no force-kill guarantee). Use
`app.waitForForeground`/`ui.waitFor` instead of blind sleeps after launch/URL
actions. `ui.capabilities.appControlAvailable` reports lara's API/selector
presence only; `openURLSupported`/`openURLProvider` describe the direct path
(`workspace`, `uiapplication`, or `none`). All of these require a valid session
and refresh it.

### High-level UI helpers (find/snapshot/wait/tap/text)

The UI tree RPCs (`ui.accessibilityTree`, `ui.find`, `ui.snapshot`,
`ui.waitForLabel`, `ui.waitForTreeChange`, `ui.tapLabel`, `ui.scrollToLabel`,
`ui.setText`) share the enriched flat AXElement tree. Nodes include `index`,
`inScreen`, `clipped`, `fullyOnScreen`, `scrollable`, `tappable`, `hittable`,
`actions`, `textEntry`, `secure`, and (when AXRuntime exposes it) `placeholder`.
The tree signature covers role, label, value, identifier, placeholder,
secure/textEntry flags, rounded frame, selected/visible/enabled/focused flags,
firstResponder, and application name. `firstResponder`/`firstResponderIndex`
identify the one focused text-entry node. Keyboard detection combines AX keyboard-role nodes, a
label/key-shape heuristic in the lower screen region, and reports
`keyboardDetection` (`"ax_keyboard_role"` or `"heuristic_keyboard_keys"`),
`keyboardKeyCount` and `keyboardConfidence`. If lara geometry is unavailable the
tree does not invent a screen size: `screen.valid` is false and screen bounds
are inferred from observed node frames (`screen.source:"inferred_from_tree"`).

Label waits/taps/scrolling match only **visible, enabled, on-screen** nodes;
`scrollToLabel` re-checks the session lease and a captured cancellation token on
every iteration and re-reads current status/geometry before each swipe.
`waitForLabel` accepts optional `maxDepth` (1...10) and `maxNodes` (1...1000).
`ui.setText` requires at least one matcher (`label`/`role`/`value`/`identifier`/
`contains`), rejects non-text targets and positive-frame violations, re-reads
status after tapping, verifies that the target field was cleared before typing
(aborting if an observable clear failed), and reports `verified:true` only when
the same target field's value exactly equals `text` (placeholder values exposed
by AXRuntime are treated as empty). `ui.clearText` verifies the focused/target
field's own value and reports `verificationObservable`; it surfaces key-provider
failures/cancellation and uses the target field's length for bounded fallback
deletes. `ui.hideKeyboard` sends no keys when the keyboard is not confirmed
visible (truncated/low-confidence detection reports `alreadyHidden:false`,
`verified:false`); it sends Escape and only optionally sends Return
(`allowReturn:true`) when a focused/single-line text field is present (still
avoid on forms you do not want submitted).

`ui.typeText` supports `mode` `auto`/`paste`/`keys`. `auto` never retries a
successful paste with keys when verification is unavailable (no duplicate
typing); `keys` tries direct lara HID keys first (with shift for uppercase and
symbols) and falls back to SpringBoard keys only if no characters were already
sent. Verification checks the target field value (exact or suffix after typing)
and reports `verified`/`verificationObservable`; secure fields are reported as
unverified. `clipboardRestored` reflects the actual restore result and
`clipboardRestoreError` is included when restoration failed.

`app.launchAndWait`/`app.openURLAndWait` support `expectApplication`,
`expectLabel`, `expectRole` (and `expectBundleId` for URLs), always initialize
expectation state as unsatisfied when expectations are supplied, evaluate
expectations independently of foreground change (so same-app URL openings can
match), and return an error rather than `opened:true` when both URL providers
fail. `app.relaunch` shares the protected-bundle list with `app.terminate`,
requires confirmation when the app was running, and verifies a different
foreground pid after relaunch (or a foreground launch when it was not running).

`ui.screenshot` prefers native capture, falls back to SpringBoard RC only on
failure, drains SpringBoard autoreleased intermediates with an explicit pool,
releases SpringBoard UIImage objects on its main thread, and includes
`screenState` plus a `stateWarning` when the screen appears locked/off.
SpringBoard clipboard replace mode returns an opaque snapshot token stored
server-side with pid/generation validation instead of passing a raw target
pointer across calls; expired tokens are refused without messaging stale
memory. `ui.getClipboard` adds `empty:true` for an empty pasteboard and while
lara is backgrounded consults SpringBoard's pasteboard first instead of
returning a stale lara-side view.

### Capabilities truthfulness

`GET /v1/status.capabilities` reports raw booleans from runtime checks:
`touchInjection` (= automation status `available`),
`keyboardInjection` (= `keyboardAvailable`), `hidLoaded` (= `symbolsLoaded`),
`hidAuthorized` (= `authorized`), `appControl` (= `appControlAvailable`),
`appOpenURL` (= `openURLSupported`), `clipboard` (= `clipboardSupported`),
`clipboardRead` (= `clipboardReadSupported`), `screenshot` (screenshot
`available`, independent of HID), and `uiSession:true`, plus the full
`uiAutomation` and `screenshotStatus` objects. `ui.capabilities` remains the
detailed source for symbol/entitlement/client/geometry fields and session
policy, and includes `enabled`, `sessionRequired`, `coordinateSpace`,
`screenshotAvailable` (direct OR fallback readiness), `screenshot`, `session`,
`overlay`, `providers` (per-capability active/direct/fallback readiness),
`buttons`, `keys`, `gestures`, `limits`, and `springBoardFallback`
(sessionActive/autoInitReady/requiresDangerousWrites/sanitized lastError/covers/
note).

## RemoteCall and HTTP lifecycle guarantees

- **RemoteCall serialization / use-after-destroy:** server RC operations take
  `rcOpLock` and look up a live session (`isTargetAlive && !isBroken`) under the
  session lock, re-validate identity/liveness inside the lock (SpringBoard
  fallback and idle-timer operations too), so a destroy cannot run underneath an
  active RC call; calls are serialized with external teardown
  (`withRCOperationLock`) from `laramgr.suspendForBackground`/lifecycle teardown
  and are bounded by the 10 s per-call `doStable` timeout
  (`rcCallTimeoutMillis`). `rcInitProcessInternal` rejects concurrent init for
  the same process (`409`/error), destroys a stale/broken stored session before
  replacing it, retries up to `rcInitMaxAttempts` (5) within `rcInitMaxSeconds`
  (70 s), and uses a ~0.7 s one-shot wake during init. SpringBoard init is
  coalesced across `rcInitSpringBoard` and UI fallback/state/overlay callers
  (concurrent callers share one waiter list; callers fail fast on main to avoid
  blocking on a main-queued completion), bounded by 60 s, and errors are
  sanitized to remove pointers.
- **Generation / lifecycle gates:** `USBDebugServer` tracks `rcGeneration` and
  `rcClosedForBackground`. Background/stop destruction advances `rcGeneration`,
  clears the session tables, and (for background) closes the init gate;
  `rcInitProcessInternal` re-checks generation + `laramgr` lifecycle generation
  after init and destroys a session that raced a teardown or foreground change
  instead of storing it. `laramgr` bumps `lifecycleGeneration` on teardown,
  clears `sbProc`/`ytProc`/ready flags under its state lock, and destroys the
  SpringBoard/lazy YouTube RemoteCalls on its cleanup queue under
  `withRCOperationLock`. Lifecycle/respring teardown waits up to 3 s for the
  cleanup queue and termination waits up to 2 s; background suspension dispatches
  cleanup asynchronously and relies on the background task/completion rather than
  a fixed wait. A stale session is never written through after target
  death/lifecycle change. `destroyDaemonSessionsNow` runs asynchronously on
  `rcDestroyQueue`,
  clears the daemon/extra table, advances `rcGeneration`, destroys under
  `rcOpLock`, and calls its completion only after destruction; background
  teardown awaits it before ending the background task.
- **Script session preservation:** `/script` snapshots daemon session
  identities before execution and, unless `keeprc=1`, destroys only sessions
  created during that script; preexisting daemon/extra sessions survive.
  `lara.rc.destroy()` inside a script (and `/cmd rcdestroy`) explicitly tears
  down daemon sessions and the SpringBoard session. Script runs are serialized
  by `scriptLock`; RC script helpers also serialize on `rcOpLock`.
- **HTTP listener stability:** listener start/stop is asynchronous and
  ownership-based (`user` and `daemon` tokens); stale old-listener callbacks
  are ignored by identity checks. `waiting` state reports `running:false` with
  `lastError`; failed listeners retry up to 3 times at 1 s intervals while an
  owner exists; stopping closes active connections.
  Start/stop status is snapshot-based (`running`, `starting`, `lastError`,
  `daemonOwned`), so status can transiently show `starting` rather than a
  blocking start result.
- **Path/script protections:** paths reject NUL/control chars and `..`, and
  `/script?path=` bytes are read once and reused (no TOCTOU re-read). Failure
  modes are surfaced as HTTP errors/`ok:false`; nothing here is a guarantee
  against a target process dying mid-RC-call, which may leave a broken session
  that is destroyed/replaced on the next init. The RemoteCall shared-memory page
  cache is bounded (100 pages) with rotating eviction and port/mapping cleanup;
  per-RemoteCall cache access and the page memcpy are synchronized with
  `@synchronized(self)` so eviction cannot unmap a mapping another thread is
  copying through, and `destroyRemoteCall` clears the cache on both Terminus and
  legacy paths.
- **UI fallback initialization:** `laramgr.rcinit(... allowBackground: true)` is
  used only by the SpringBoard UI fallback; it is permitted when backgrounded
  only with a healthy daemon keepalive, and completion re-checks lifecycle
  generation/teardown/suspend plus that policy. Normal lifecycle/background
  suppression still enforces the foreground policy. The SpringBoard fallback's
  stub, HID client and argument buffers are cached per live SpringBoard pid and
  reused across same-process session rebuilds; a different pid drops stale
  pointers. Lifecycle cleanup hides the overlay and releases an owned
  SpringBoard idle-timer override before destroying the SpringBoard session.

## Security

The RPC endpoint uses the same token as the USB debug bridge. HTTP mutating
endpoints require authentication plus Allow Dangerous Writes and execute
immediately once that toggle is enabled (there is no preview or second-step
token); `/v1/rpc` instead enforces the RPC-specific gates above. `X-Lara-Danger`
headers are attached to regular HTTP mutation/sensitive-read endpoint responses;
`/v1/rpc` responses are JSON-RPC and do not add that HTTP header (their gates
are the RPC-specific ones above). UI/app automation is intended for trusted
USB/local or private trusted-overlay access only; do not expose the listener
publicly. `ui.screenshot` and `ui.getClipboard` return privacy-sensitive
screen/clipboard contents and therefore require both Allow UI Automation RPC and
a valid active UI session, alongside the API token. The active `sessionId` is
visible in status to any token holder and the token remains full control. The
HID entitlement is compiled into the binary regardless of the UI automation
toggle; the toggle gates RPC exposure, not native code in lara (scripts already
have in-process native access behind their own Dangerous Writes gate).
