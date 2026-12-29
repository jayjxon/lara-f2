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

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

BOOL lara_automation_is_loaded(void);
BOOL lara_automation_is_authorized(void);
BOOL lara_automation_is_available(void);
BOOL lara_automation_is_app_control_available(void);

/// JSON snapshot with symbol/entitlement/client/geometry/capability fields.
NSString *lara_automation_status_json(void);

BOOL lara_automation_tap(double x, double y);
BOOL lara_automation_long_press(double x, double y, double duration);
BOOL lara_automation_swipe(double x1, double y1, double x2, double y2, double duration);
BOOL lara_automation_press_home(void);
BOOL lara_automation_type_text(const char * _Nullable text);
BOOL lara_automation_set_clipboard(const char * _Nullable text);
NSString * _Nullable lara_automation_get_clipboard(void);
BOOL lara_automation_open_app(const char * _Nullable bundleIdentifier);
BOOL lara_automation_open_url(const char * _Nullable urlString);

NS_ASSUME_NONNULL_END
