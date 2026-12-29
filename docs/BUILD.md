# Build, sign, install, and run

> Reference device: `iPhone17,5` (iPhone 16e), iOS 27.0 RC `24A435`. Supported range:
> iOS **27.0 – 27.2.1** across the signed profile DB (41+ devices / 701+ builds). There are
> no machine/build string gates; the signed profile for the exact `hw.machine` +
> `kern.osversion` selects offsets, carrier fields, VA layout, slide pin/leak and ANE
> template data. Unknown builds fail closed.

## Requirements

* macOS with Xcode and the iOS SDK (the app targets arm64e; deployment target 16.0; links
  `IOKit`).
* `ldid` for the private-entitlement IPA flow (`scripts/build_ipa.sh`; CI installs the
  Procursus release and the script exits with an error if `ldid` is missing). Homebrew:
  `brew install ldid`.
* A signing team and bundle identifier you can provision for on-device installs (substitute
  your own; do not rely on the upstream `DEVELOPMENT_TEAM` value in the Xcode project).
* Network access on first launch so the app can fetch and cache the signed profile from
  `https://lara-f2.pages.dev` (or pre-seed `Library/Caches/offsets_profiles/`).

## 1. Build and package an IPA

### A. `scripts/build_ipa.sh` (CI/release flow, ldid with private entitlements)

This is the script CI runs. It builds an arm64e **Debug** archive with code signing disabled
but passes `CODE_SIGN_ENTITLEMENTS=Config/lara.entitlements` to `xcodebuild`, copies the app
to `build/Payload/`, forces `UIFileSharingEnabled=YES`, signs the main binary with
`ldid -SConfig/lara.entitlements`, and produces `build/lara.ipa`. Full `xcodebuild` output is
written (and teed) to **`build/xcodebuild.log`**; on failure the script prints `error:`/
`BUILD FAILED` lines from that log and exits non-zero.

```bash
# requires Xcode + ldid (xcpretty optional)
./scripts/build_ipa.sh
# outputs:
#   build/lara.ipa
#   build/xcodebuild.log
```

CI uploads `build/lara.ipa` and `build/xcodebuild.log` as the PR artifact `lara-ipa` with
`if: always()` (so failure logs are available), and uploads `build/lara.ipa` as
`release-ipa` on non-PR runs. `Config/lara.entitlements` includes
`com.apple.private.hid.client.event-dispatch` plus the other private entitlements lara relies
on; without applying it, the direct HID provider reports `entitled:false`, but the UI RPC
still works via the SpringBoard RemoteCall fallback (auto-created after Exploit + Initialize
System when **Allow Dangerous Writes** is enabled; concurrent callers coalesce onto one
init; results report `provider:"springboard_rc"` and screenshot
`strategy:"springboard_rc_screenshot"`).

### B. `scripts/ipabuild.sh` (upstream unsigned flow, for iLoader/external signing)

`ipabuild.sh` builds an unsigned **Release** IPA (or `--debug` with `--debug`) with
`CODE_SIGN_ENTITLEMENTS=""`, strips `_CodeSignature`/`embedded.mobileprovision`, and writes
`lara.ipa` (or `lara.debug.ipa`) in the repository root. It is intended for external signing
flows such as iLoader; it does **not** embed entitlements. If your external signer supports
private entitlements, apply `Config/lara.entitlements` to the `lara` binary yourself (for
example `ldid -SConfig/lara.entitlements Payload/lara.app/lara`) before installing.

### C. Manual unsigned verification build

```bash
xcodebuild -project lara.xcodeproj -scheme lara -configuration Release -sdk iphoneos \
  -derivedDataPath /tmp/lara_dd build CODE_SIGNING_ALLOWED=NO

rm -rf /tmp/lara_pkg && mkdir -p /tmp/lara_pkg/Payload
cp -R /tmp/lara_dd/Build/Products/Release-iphoneos/lara.app /tmp/lara_pkg/Payload/
(cd /tmp/lara_pkg && zip -qry /tmp/lara-f2.ipa Payload)
shasum -a 256 /tmp/lara-f2.ipa > /tmp/lara-f2.ipa.sha256
```

To carry the private/HID entitlements through this manual path, sign the binary with
`ldid -SConfig/lara.entitlements /tmp/lara_pkg/Payload/lara.app/lara` before packaging (with
`CODE_SIGNING_ALLOWED=NO`, passing `CODE_SIGN_ENTITLEMENTS` to `xcodebuild` alone does not
embed them). An unsigned or Apple-ID-re-signed package will not have the HID entitlement.

## 2. Verify the built bundle

```bash
APP=/tmp/lara_dd/Build/Products/Release-iphoneos/lara.app
plutil -p "$APP/Info.plist" | grep -E 'CFBundleShortVersionString|CFBundleVersion'  # 1.1.3 / 47
ls "$APP"/{en,zh-Hans,zh-Hant}.lproj/Localizable.strings
plutil -lint "$APP"/{en,zh-Hans,zh-Hant}.lproj/Localizable.strings
strings -a "$APP/lara" | grep -c 'Language Changed'    # 1
strings -a "$APP/lara" | grep -c 'PROFILE SELECTED'    # 1
```

Localization resources are UTF-8 `Localizable.strings` files compiled by Xcode to binary
plists in the app bundle. Verify no literal backslash-n issues by converting to JSON with
`plutil -convert json -o -` and checking values contain no `\\n` text. Verify the signed
binary's entitlements (for the `ldid` flow) with `ldid -e "$APP/lara"` or `codesign -d
--entitlements :- "$APP"` and confirm `com.apple.private.hid.client.event-dispatch` is
present if UI automation HID input is required.

## 3. Signed device build (Apple developer signing)

```bash
xcodebuild -project lara.xcodeproj -scheme lara -configuration Release -sdk iphoneos \
  -derivedDataPath /tmp/lara_dd_signed -allowProvisioningUpdates build \
  DEVELOPMENT_TEAM=<YOUR_TEAM_ID> PRODUCT_BUNDLE_IDENTIFIER=<your.bundle.id> \
  CODE_SIGN_STYLE=Automatic \
  CODE_SIGN_ENTITLEMENTS=Config/lara.entitlements
```

The Xcode project itself does not set `CODE_SIGN_ENTITLEMENTS`. Passing
`CODE_SIGN_ENTITLEMENTS=Config/lara.entitlements` asks Xcode to sign with lara's private
entitlements, which a normal Apple developer provisioning profile will usually reject or
strip (the app can otherwise be signed without them). Install and launch:

```bash
UDID=<your-device-udid>
APP=/tmp/lara_dd_signed/Build/Products/Release-iphoneos/lara.app
BUNDLE=<your.bundle.id>

xcrun devicectl device install app --device "$UDID" "$APP"
xcrun devicectl device process launch --device "$UDID" "$BUNDLE"
```

### Entitlements and UI automation expectations

* `Config/lara.entitlements` (used by `scripts/build_ipa.sh` and `ldid -S`) and the alternate
  `lara/other/lara.entitlements` include `platform-application`, `no-sandbox`, TCC/security
  exceptions, and `com.apple.private.hid.client.event-dispatch`.
* Normal Apple-ID/free-developer sideloaders and automatic provisioning profiles typically
  strip or reject private entitlements. The direct HID provider then reports
  `ui.capabilities` / `/v1/status.uiAutomation` as `entitlementChecked:true`,
  `entitled:false`, `authorized:false`, `available:false`, `keyboardAvailable:false` (or
  `entitlementChecked:false` if the check itself fails). The UI RPC is still usable:
  touch/keyboard/keys/buttons (`ui.tap`, `ui.doubleTap`, `ui.longPress`, `ui.swipe`,
  `ui.typeText`, `ui.pressHome`, `ui.pressKey`, `ui.pressButton`), state/wake/waits
  (`ui.state`, `ui.wake`, `ui.waitFor`, `app.waitForForeground`), clipboard, screenshots,
  app launch/URL/list/terminate and the session idle-timer keep-awake automatically fall back
  to a SpringBoard RemoteCall session, initialized on demand while the exploit is ready
  (background init additionally requires a healthy daemon keepalive). Fallback auto-init
  requires **Allow Dangerous Writes**; an existing SpringBoard session can still be used
  without it. Fallback results include `provider:"springboard_rc"`; the overlay/top bar also
  uses the SpringBoard session and is enabled by default via **Show UI Automation Overlay**.
  `ui.capabilities.springBoardFallback` reports `available`, `sessionActive`,
  `autoInitReady`, `requiresDangerousWrites`, sanitized `lastError` and coverage. The fallback
  runs synthetic RemoteCall code inside SpringBoard (its private HID/screen-capture
  entitlements); treat it as experimental and stop lara/session cleanly to avoid orphaning a
  SpringBoard worker on force-kill. Screenshot fallback copies PNG bytes directly from
  SpringBoard memory (no temp file) and runs through the native sRGB/orientation/caps
  pipeline; gesture cleanup and lifecycle cancellation are built in.
* An ldid-signed build carrying the entitlement uses the direct provider and reports
  `entitled:true`, `authorized:true` with local-preconditions-only availability; actual IOHID
  dispatch acceptance remains unverified (`dispatchVerified:false`) and must be tested
  on-device. Screenshots/clipboard/app launch still work without the HID entitlement; all
  require the UI automation toggle plus an active UI session where applicable.
* `lara/other/lara.entitlements` is an alternate copy for upstream tooling; keep it in sync
  with `Config/lara.entitlements` if you change private entitlements.

## 4. CLI test modes (pass after `--`)

```bash
# Full data-only smoke: libkrw init + selftest, APFS chown/mode, VFS overwrite,
# root namecache listdir, decrypt self + synthetic Mach-O, SBX Option B escape,
# post-SBX kread/container write, OTA/ScreenTime roundtrip (needs readable plist).
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -primtest

# ANE model-count cap proof: 150 loads after raising D+0x7c
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -captest

# Remote signed profile fetch/verify/cache (Worker)
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -profilenet -profilenetonly

# Local profile signature/validation selftest
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -profiletest

# Lifecycle: background teardown + foreground reinit + RemoteCall
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -lifetest

# Double Initialize idempotence (exploit → vfs+sbx → fini → run → vfs+sbx)
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -doubleinit

# Sequential sysinit smoke (vfs_init then sbx_escape)
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -sysinit

# Read-only RC/offset probes
xcrun devicectl device process launch --console --terminate-existing \
  --device "$UDID" -- "$BUNDLE" -rcdump3
```

`-primtest` is the recommended data-only smoke. `-autorun` is the older aggressive path
(toggles real OTA/ScreenTime state and attempts RemoteCall); use it with care.
`-profiletest`, `-profilenet`, `-profilenetbad`, `-profilenetoffline`, `-profileclear` cover
the signed-profile pipeline. Diagnostic/autorun flags (`-lifetest`, `-sysinit`,
`-sigtermtest`, `-primtest`, `-autorun`, `-rcprobe`, `-rctest`, `-rcdump2`, `-rcdump3`,
`-doubleinit`, `-holdrc`, `-holdtest`) suppress automatic persistent-daemon startup so they
exercise normal lifecycle teardown; if a device has the daemon toggle left on, clear it or
pass `-daemon` explicitly when you want daemon behavior during a test.

## 5. What is in the built app

* `f2leak_tpl.hwx` (21-op read template, 294,912 B) and `leak23.hwx` (23-op write template,
  294,912 B) are copied into the app bundle and patched in memory per load using the signed
  profile `ane_template` and `ane_hwx_cpu_subtype`.
* `en.lproj`, `zh-Hans.lproj`, `zh-Hant.lproj` contain `Localizable.strings` (English,
  Simplified Chinese, Traditional Chinese; about 932 entries each). English remains the
  default. Settings → Language can override the app language (stored in `AppleLanguages`;
  restart lara to apply; removing the override restores system default). The newest
  experimental Screen Time/daemon debug screens are not fully localized and fall back to
  English.
* No offsets profiles are bundled; the app fetches and caches signed profiles at runtime.
* `libxpf.dylib`, `libgrabkernel2.dylib` and `lara/lib/choma` sources are retained from
  upstream for provenance; the F2 path does not depend on them at runtime.
* The USB/remote debug bridge (`USBDebugServer`, `USBDebugConfig`, script prelude/toolkit,
  daemon/UI session/automation/screenshot classes and settings screen) is compiled into the
  app; it is off by default and loopback-only unless LAN binding is enabled. The signed
  bundle includes `USBDebugToolkit.js` so `/script` auto-loads `lara.x`.
* `UIFileSharingEnabled = true` is set in `Info.plist` / by `scripts/build_ipa.sh` for the
  `Documents/` AFC fallback.
* The Xcode project is a synchronized root group: added `.m`/`.h`/`.swift`/`.lproj`/resource
  files in `lara/` are picked up without `project.pbxproj` edits.

## 6. Device safety checklist

1. Record the panic baseline before each session:
   ```bash
   xcrun devicectl device info files --device "$UDID" \
     --domain-type systemCrashLogs | grep -c 'panic-'
   ```
2. Run one device agent / one app instance at a time.
3. Start with a lightweight launch; then `-primtest` when you want the SBX/VFS/OTA smoke.
4. If `krw_init` fails with `-7`, wait ~30 s and relaunch; if it still fails, reboot. The
   ANE state can stay dirty after a cancelled or failed run.
5. Reboot between full sweeps if you are exercising many model loads; the epoch cap is
   app-side and persists across app restarts.
6. Any new panic: capture the `.ips`, note the boot slide and `aned` pid, and stop.
7. OTA/ScreenTime plist edits require a reboot to take effect. Run the SBX escape first so
   the `"/"` read-write extension is active, and verify the plist read/write roundtrip.
8. If testing daemon mode, stop the daemon before closing lara; force-quitting with an active
   carrier/RemoteCall session can wedge SpringBoard/kernel state.

## 7. Known build/runtime notes

* `scripts/build_ipa.sh` is the CI/release packaging script (Debug arm64e archive + `ldid`
  with `Config/lara.entitlements`; writes `build/lara.ipa` and `build/xcodebuild.log`).
  `scripts/ipabuild.sh` is the upstream unsigned Release/`--debug` packager for
  iLoader/external signing; it does not apply entitlements. The manual Release build above
  remains useful for unsigned verification.
* Upstream's `DEVELOPMENT_TEAM` value in the Xcode project is not usable for your device;
  pass `DEVELOPMENT_TEAM` and `PRODUCT_BUNDLE_IDENTIFIER` on the command line.
* `*.ipa`, `*.ipa.zip`, `build/`, `__pycache__/` and `.DS_Store` are ignored by `.gitignore`
  and are not committed.
* Profiles are signed per machine/build; never reuse another build's profile.
* CI PR artifacts include `build/xcodebuild.log` even on failure; if a local build fails,
  inspect that log for raw compiler errors (xcpretty output is formatted).
