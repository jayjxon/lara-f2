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
NSString *lara_sb_clipboard_replace_restore_json(uint64_t previousItems,
                                                 int64_t expectedChangeCount);

/// SpringBoard LSApplicationWorkspace app launch/open URL helpers.
NSString *lara_sb_open_app_json(NSString *bundleId);
NSString *lara_sb_open_url_json(NSString *url);

NS_ASSUME_NONNULL_END
