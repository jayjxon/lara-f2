//
//  LaraAutomation.h
//  lara-f2
//
//  Experimental UI automation primitives used by the daemon JSON-RPC bridge.
//  Private IOKit HID APIs are resolved dynamically so the app still links
//  cleanly against the public SDK. HID dispatch requires the calling process
//  to carry the com.apple.private.hid.client.event-dispatch entitlement; the
//  implementation reports availability/authorization honestly instead of
//  crashing when unavailable.
//
//  IMPORTANT semantics: `IOHIDEventSystemClientDispatchEvent` returns void, so
//  a YES return from the gesture/keyboard entry points means the local
//  preconditions were verified (entitlement present, symbols resolved, client
//  created), the events were constructed, and the dispatch call was made. It
//  does NOT prove that IOKit/SpringBoard/the foreground app accepted the event.
//  Inspect the status JSON `dispatchVerified`/`dispatchResultCaveat` fields.
//  Clipboard writes and `ui.typeText` additionally verify the pasteboard write
//  by read-back and changeCount before reporting success.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, LaraClipboardReadResult) {
    /// Pasteboard unavailable, clipboard operation busy/failed, or content exceeded the read cap.
    LaraClipboardReadUnavailable = 0,
    /// Pasteboard text was read successfully (may be the empty string for an empty clipboard).
    LaraClipboardReadText = 1,
    /// Clipboard contains items but no string representation (image, URL, custom data, ...).
    LaraClipboardReadNonText = 2,
    /// Clipboard string exceeds the maximum read size and was not returned.
    LaraClipboardReadTooLarge = 3,
};

BOOL lara_automation_is_loaded(void);
BOOL lara_automation_is_authorized(void);
BOOL lara_automation_is_available(void);
BOOL lara_automation_is_app_control_available(void);

/// JSON snapshot with symbol/entitlement/client/geometry/capability fields.
/// Existing keys are preserved; extra keys describe dispatch verification
/// caveats, client constructor, symbol-load attempts, diagnostics and clipboard
/// API presence. `available`/`keyboardAvailable` mean preconditions only.
NSString *lara_automation_status_json(void);

/// Last operation error (nil after a successful operation). Useful for
/// distinguishing clipboard/HID/geometry failures without changing existing
/// BOOL return signatures.
NSString * _Nullable lara_automation_last_error(void);

BOOL lara_automation_tap(double x, double y);
BOOL lara_automation_long_press(double x, double y, double duration);
BOOL lara_automation_swipe(double x1, double y1, double x2, double y2, double duration);
BOOL lara_automation_press_home(void);

/// Press a hardware/consumer button by name: home, lock (or power),
/// volumeUp, volumeDown, mute, siri. Non-positive/NaN holdSeconds defaults to
/// 0.05s; other values are clamped to 0.01...5.0.
BOOL lara_automation_press_button(const char * _Nullable name, double holdSeconds);

/// Press an arbitrary HID key/usage with optional modifier usages.
/// `modifiers` is an array of keyboard-page usages (ctrl 0xE0, shift 0xE1,
/// alt/option 0xE2, cmd/GUI 0xE3). `holdSeconds` is clamped to 0.01...5.0.
BOOL lara_automation_press_key(uint32_t page, uint32_t usage,
                               const uint32_t * _Nullable modifiers,
                               uint32_t modifierCount, double holdSeconds);

/// Signal in-flight direct HID gestures/typing to stop promptly (background
/// teardown, lifecycle reset, session invalidation). Cancelled operations release
/// any held touches/keys, restore the previous pasteboard where they wrote it,
/// and return NO instead of holding a down event across teardown.
void lara_automation_cancel_active_gestures(void);

/// Paste text via a verified general-pasteboard write followed by HID Cmd+V.
/// Rejects NULL/invalid/empty text, verifies the write via changeCount and
/// read-back before dispatching Cmd+V, and restores the previous clipboard
/// items after a short delay when the clipboard has not been changed by
/// another writer. Secure text fields still reject programmatic paste; this is
/// not a per-key typing replacement. Returns YES only when local HID
/// preconditions were met, the pasteboard write verified, and key dispatch was
/// called (dispatch acceptance itself is unverified, see the caveat above).
BOOL lara_automation_type_text(const char * _Nullable text);
/// Whether the previous lara_automation_type_text() call restored the prior
/// clipboard successfully (false when the restore failed or was skipped).
BOOL lara_automation_last_text_clipboard_restored(void);

/// Set the general pasteboard to UTF-8 text and verify the write via
/// changeCount/read-back. Returns NO on invalid UTF-8 or verification failure.
BOOL lara_automation_set_clipboard(const char * _Nullable text);

/// Legacy accessor: returns text, or nil when unavailable/non-text/too large.
/// Use lara_automation_read_clipboard() to distinguish those failure cases.
NSString * _Nullable lara_automation_get_clipboard(void);

/// Checked clipboard read. Returns a result enum and, for LaraClipboardReadText,
/// sets `outText` (which may be @"" for an empty clipboard).
LaraClipboardReadResult lara_automation_read_clipboard(NSString * _Nullable * _Nullable outText);

BOOL lara_automation_open_app(const char * _Nullable bundleIdentifier);
BOOL lara_automation_open_url(const char * _Nullable urlString);

NS_ASSUME_NONNULL_END
