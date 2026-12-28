# Daemon mode and UI automation RPC (experimental)

The debug HTTP bridge now has an opt-in **in-process daemon mode** and a
versioned JSON-RPC surface for app/UI automation. This is experimental; it
reuses lara's existing Keep Alive silent-audio session and skips the normal
background RemoteCall/carrier teardown while enabled.

## Enable

Settings → USB / Remote Debug:

- **Persistent Background Daemon** (`lara.daemon.enabled`)
  Starts the HTTP bridge if needed, enables the silent-audio Keep Alive loop,
  and keeps the exploit/RemoteCall state alive on scene `.inactive` /
  `.background`.
- **Allow UI Automation RPC** (`lara.daemon.uiAutomation`)
  Separate opt-in for mutating `ui.*` and `app.*` RPC methods.

The app can also be launched with `-daemon` to force daemon mode on at startup.
It is still an app process: iOS can kill it, and a force-quit while a kernel
carrier is active can wedge SpringBoard/kernel state. Stop the daemon before
closing lara.

## Transport and auth

All endpoints use the existing `X-Lara-Token` header.

- `GET /v1/status` — exploit/daemon/device/capability summary
- `GET /v1/capabilities` — method manifest
- `POST /v1/rpc` — JSON-RPC 2.0 style request:

```json
{"jsonrpc":"2.0","id":1,"method":"ui.tap","params":{"x":196,"y":420}}
```

Result/error envelope follows JSON-RPC 2.0. Domain errors currently use:

- `-32001` permission denied (UI automation toggle off)
- `-32002` provider unavailable / action failed
- `-32601` method not found
- `-32602` invalid params

## Methods

Read-only:
- `system.status`, `system.capabilities`, `system.logs`
- `device.state`
- `daemon.status`
- `ui.capabilities`, `ui.getClipboard`

Mutating:
- `daemon.enable`, `daemon.disable`
- `ui.tap {x,y}`, `ui.longPress {x,y,duration}`
- `ui.swipe {x1,y1,x2,y2,duration}`
- `ui.typeText {text}` (clipboard + HID Cmd+V)
- `ui.pressHome`
- `ui.setClipboard {text}`
- `app.launch {bundleId}`, `app.openURL {url}`

Coordinates are screen points in the current display bounds. Touch events are
normalized internally to the fixed-portrait digitizer space, so orientation
mapping is still pending. HID dispatch uses private IOKit symbols resolved at
runtime; `ui.capabilities` and the `/v1/status` capability flag report whether
the current process can initialize the client. On builds/processes without HID
authorization these methods return `-32002` instead of crashing.

## Security

The RPC endpoint uses the same token as the USB debug bridge. Mutating UI/app
methods are separately gated by the UI Automation toggle and are intended for
trusted tailnet/local access only. Do not expose the listener publicly.
