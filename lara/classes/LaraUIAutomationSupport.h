//
//  LaraUIAutomationSupport.h
//  lara-f2
//
//  SpringBoard RemoteCall helpers for UI automation state, foreground app,
//  installed-app enumeration and app termination. The caller must ensure a
//  live SpringBoard RemoteCall session (and bind the CHRemote session) before
//  calling; each function returns a JSON string and never throws.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// JSON object describing lock/screen state, SpringBoard idle timer state and
/// the current foreground application. Includes an `availability` object so
/// callers can distinguish "home screen" from "query unsupported".
NSString *lara_ui_state_json(void);

/// JSON object with installed applications from LSApplicationWorkspace.
/// filter is an optional case-insensitive substring match on bundle id/name;
/// includeSystem controls whether system apps are included; limit is clamped
/// to 1...1000.
NSString *lara_ui_app_list_json(NSString * _Nullable filter,
                                BOOL includeSystem,
                                NSInteger limit);

/// JSON object describing the result of requesting termination of bundleId.
/// Returns {terminated, wasRunning, reason?, method?, provider} or {error}.
NSString *lara_ui_app_terminate_json(NSString *bundleId);

/// SpringBoard pasteboard helpers executed on SpringBoard's main thread.
/// Set verifies changeCount advancement and read-back. Get returns
/// {available, text|NSNull, reason?, provider} or {error}. The replace pair is
/// used by ui.typeText to atomically write+verify, keep the previous items,
/// and restore them after Cmd+V when the pasteboard has not changed again.
NSString *lara_sb_clipboard_set_json(NSString *text);
NSString *lara_sb_clipboard_get_json(NSInteger maxBytes);
NSString *lara_sb_clipboard_replace_begin_json(NSString *text);
NSString *lara_sb_clipboard_replace_restore_json(uint64_t snapshotToken,
                                                 int64_t expectedChangeCount);
/// Release a snapshot returned by replace_begin without restoring it (used
/// when type dispatch was aborted before restoration). Safe to call once.
NSString *lara_sb_clipboard_replace_abort_json(uint64_t snapshotToken);

/// SpringBoard LSApplicationWorkspace app launch/open URL helpers.
NSString *lara_sb_open_app_json(NSString *bundleId);
NSString *lara_sb_open_url_json(NSString *url);

/// Set/read back UIApplication.sharedApplication.idleTimerDisabled on
/// SpringBoard's main thread. Returns {ok, requested, readBack, error?}.
NSString *lara_sb_set_idle_timer_json(BOOL disabled, BOOL allowDraining);

/// SpringBoard HID injection helpers. These create and dispatch HID events
/// inside SpringBoard's process (which has the HID dispatch entitlement) using
/// the existing RemoteCall session; they never allocate executable memory.
/// Values are normalized fixed-portrait digitizer coordinates (0...1).
/// touch phase: 0 = down, 1 = move, 2 = up.
NSString *lara_sb_hid_touch_phase_json(double nx, double ny, NSInteger phase);
/// Dispatch a keyboard/consumer key event (usage page 0x07/0x0C, etc.).
/// senderID 0 leaves the sender ID unset; pass 0x8000000817319372 to tag it.
NSString *lara_sb_hid_key_event_json(uint32_t page, uint32_t usage, BOOL down,
                                     uint64_t senderID);

/// Accessibility tree of the current foreground application, queried inside
/// SpringBoard via AXRuntime's AXUIElement APIs. Returns
/// {available, provider, pid, nodes:[...], truncated, ...} or {error}.
NSString *lara_ui_accessibility_tree_json(NSInteger maxDepth, NSInteger maxNodes,
                                          BOOL includeInvisible);
/// Returns {available, provider, reason?} without walking the tree.
NSString *lara_ui_accessibility_probe_json(void);

NS_ASSUME_NONNULL_END
