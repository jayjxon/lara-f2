//
//  LaraUIAutomationSupport.m
//  lara-f2
//
//  Uses the shared CHRemote main-thread/RemoteCall bridge (the same one used
//  by the status overlays) to query SpringBoard state and app metadata.
//

#import "LaraUIAutomationSupport.h"
#import "cyanide_status/CYRemoteCompat.h"
#import "cyanide_status/CYRemoteCompatBridge.h"
#import <Foundation/Foundation.h>
#import <notify.h>
#import <string.h>
#import <unistd.h>

static NSString * const kLaraUISupportProvider = @"springboard_rc";

static NSString *lara_support_json(NSDictionary *obj)
{
    if (!obj) return @"{}";
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (!data) {
        return @"{\"error\":\"json encode failed\"}";
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"{}";
}

static NSString *lara_support_error(NSString *message)
{
    return lara_support_json(@{ @"error": message ?: @"unknown error" });
}

static bool lara_support_has_session(void)
{
    RemoteCall *p = ch_remote_get_session();
    if (!p) return false;
    return p.isTargetAlive && !p.isBroken;
}

static bool lara_support_read_cstr(uint64_t ptr, char *out, size_t outLen)
{
    if (!out || outLen == 0) return false;
    out[0] = '\0';
    if (!ptr) return false;
    size_t i = 0;
    while (i + 1 < outLen) {
        char chunk[64];
        size_t want = outLen - 1 - i;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        if (!ch_remote_read(ptr + i, chunk, want)) {
            // Try byte-wise so a page boundary or transient short read does
            // not discard the whole string.
            want = 1;
            if (!ch_remote_read(ptr + i, chunk, 1)) return false;
        }
        for (size_t k = 0; k < want; k++) {
            out[i + k] = chunk[k];
            if (chunk[k] == '\0') return true;
        }
        i += want;
    }
    out[outLen - 1] = '\0';
    return true;
}

static NSString * _Nullable lara_support_nsstring_value(uint64_t nsstr, size_t maxLen)
{
    if (!r_is_objc_ptr(nsstr)) return nil;
    uint64_t cstr = r_msg2(nsstr, "UTF8String", 0, 0, 0, 0);
    if (!cstr) return nil;
    char buf[512];
    size_t cap = maxLen > 0 ? maxLen : sizeof(buf);
    if (cap > sizeof(buf)) cap = sizeof(buf);
    if (!lara_support_read_cstr(cstr, buf, cap)) return nil;
    return [NSString stringWithUTF8String:buf];
}

static NSString * _Nullable lara_support_bundle_id(uint64_t app)
{
    if (!r_is_objc_ptr(app) || !r_responds(app, "bundleIdentifier")) return nil;
    uint64_t bid = r_msg2(app, "bundleIdentifier", 0, 0, 0, 0);
    return lara_support_nsstring_value(bid, 256);
}

static NSString * _Nullable lara_support_display_name(uint64_t app)
{
    if (!r_is_objc_ptr(app)) return nil;
    const char *sels[] = { "displayName", "localizedName", "name", NULL };
    for (int i = 0; sels[i]; i++) {
        if (!r_responds(app, sels[i])) continue;
        uint64_t value = r_msg2(app, sels[i], 0, 0, 0, 0);
        NSString *s = lara_support_nsstring_value(value, 256);
        if (s && s.length) return s;
    }
    return nil;
}

static uint64_t lara_support_shared_instance(const char *className)
{
    uint64_t cls = r_class(className);
    if (!r_is_objc_ptr(cls)) return 0;
    if (!r_responds(cls, "sharedInstance")) return 0;
    return r_msg2_main(cls, "sharedInstance", 0, 0, 0, 0);
}

static bool lara_support_bool_main(uint64_t obj, const char *sel, bool *available, bool *value)
{
    if (available) *available = false;
    if (value) *value = false;
    if (!r_is_objc_ptr(obj) || !r_responds(obj, sel)) return false;
    uint64_t v = r_msg2_main(obj, sel, 0, 0, 0, 0);
    if (available) *available = r_last_main_ok();
    if (value) *value = (v != 0);
    return *available;
}

static bool lara_support_notify_state(const char *name, int *token, int64_t *outState)
{
    if (!name || !token || !outState) return false;
    if (*token == -1) {
        int t = 0;
        if (notify_register_check(name, &t) != NOTIFY_STATUS_OK) {
            *token = -2;
            return false;
        }
        *token = t;
    }
    if (*token < 0) return false;
    uint64_t state = 0;
    if (notify_get_state(*token, &state) != NOTIFY_STATUS_OK) return false;
    *outState = (int64_t)state;
    return true;
}

static NSDictionary *lara_support_state_locked(void)
{
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSMutableDictionary *availability = [NSMutableDictionary dictionary];
    NSMutableDictionary *screen = [NSMutableDictionary dictionary];
    NSMutableDictionary *foreground = [NSMutableDictionary dictionary];

    // Darwin notify state is system-wide and readable from lara.
    static int lockToken = -1, blankToken = -1, displayToken = -1;
    int64_t lockState = 0, blankState = 0, displayState = 0;
    bool haveLockNotify = lara_support_notify_state("com.apple.springboard.lockstate", &lockToken, &lockState);
    bool haveBlankNotify = lara_support_notify_state("com.apple.springboard.hasBlankedScreen", &blankToken, &blankState);
    bool haveDisplayNotify = lara_support_notify_state("com.apple.iokit.hid.displayStatus", &displayToken, &displayState);
    if (haveLockNotify) screen[@"lockState"] = @(lockState != 0);
    if (haveBlankNotify) screen[@"blanked"] = @(blankState != 0);
    if (haveDisplayNotify) screen[@"displayStatus"] = @(displayState != 0);

    // SpringBoard's lock screen manager.
    uint64_t lsm = lara_support_shared_instance("SBLockScreenManager");
    bool haveLocked = false, locked = false;
    bool haveVisible = false, visible = false;
    bool haveActive = false, active = false;
    bool haveScreenOff = false, screenOff = false;
    if (r_is_objc_ptr(lsm)) {
        lara_support_bool_main(lsm, "isUILocked", &haveLocked, &locked);
        lara_support_bool_main(lsm, "isLockScreenVisible", &haveVisible, &visible);
        lara_support_bool_main(lsm, "isLockScreenActive", &haveActive, &active);
        if (r_responds(lsm, "lockScreenEnvironment")) {
            uint64_t env = r_msg2_main(lsm, "lockScreenEnvironment", 0, 0, 0, 0);
            if (r_is_objc_ptr(env)) {
                lara_support_bool_main(env, "isInScreenOffMode", &haveScreenOff, &screenOff);
            }
        }
    }
    if (haveLocked) screen[@"locked"] = @(locked);
    else if (haveLockNotify) screen[@"locked"] = @(lockState != 0);
    if (haveVisible) screen[@"lockScreenVisible"] = @(visible);
    if (haveActive) screen[@"lockScreenActive"] = @(active);
    if (haveScreenOff) screen[@"inScreenOffMode"] = @(screenOff);

    bool haveScreenOn = false;
    bool screenOn = false;
    if (haveDisplayNotify) { screenOn = (displayState != 0); haveScreenOn = true; }
    if (haveBlankNotify) {
        bool on = (blankState == 0);
        screenOn = haveScreenOn ? (screenOn && on) : on;
        haveScreenOn = true;
    }
    if (haveScreenOff) {
        bool on = !screenOff;
        screenOn = haveScreenOn ? (screenOn && on) : on;
        haveScreenOn = true;
    }
    if (haveScreenOn) screen[@"on"] = @(screenOn);

    // SpringBoard's own UIApplication idle-timer override.
    bool haveIdle = false, idleDisabled = false;
    uint64_t appCls = r_class("UIApplication");
    uint64_t app = r_is_objc_ptr(appCls) ? r_msg2_main(appCls, "sharedApplication", 0, 0, 0, 0) : 0;
    if (r_is_objc_ptr(app)) {
        lara_support_bool_main(app, "isIdleTimerDisabled", &haveIdle, &idleDisabled);
    }
    if (haveIdle) out[@"idleTimerDisabled"] = @(idleDisabled);

    // Foreground app: prefer workspace queries, then SBApplication flags.
    bool fgAvailable = false;
    NSString *fgMethod = nil;
    uint64_t fgApp = 0;

    const char *wsClasses[] = { "SBWorkspace", "SBMainWorkspace", "SpringBoard", NULL };
    const char *wsGet[] = { "sharedInstance", "sharedWorkspace", NULL };
    const char *wsSels[] = { "frontmostApplication", "_frontmostApplication", "foregroundApplication", "activeApplication", NULL };
    for (int ci = 0; wsClasses[ci] && !fgApp; ci++) {
        uint64_t cls = r_class(wsClasses[ci]);
        if (!r_is_objc_ptr(cls)) continue;
        for (int gi = 0; wsGet[gi] && !fgApp; gi++) {
            if (!r_responds(cls, wsGet[gi])) continue;
            uint64_t inst = r_msg2_main(cls, wsGet[gi], 0, 0, 0, 0);
            if (!r_is_objc_ptr(inst)) continue;
            for (int si = 0; wsSels[si]; si++) {
                if (!r_responds(inst, wsSels[si])) continue;
                fgAvailable = true;
                uint64_t candidate = r_msg2_main(inst, wsSels[si], 0, 0, 0, 0);
                if (r_is_objc_ptr(candidate)) {
                    fgApp = candidate;
                    fgMethod = [NSString stringWithUTF8String:wsSels[si]];
                    break;
                }
            }
        }
    }

    uint64_t ctrl = lara_support_shared_instance("SBApplicationController");
    uint64_t running = 0;
    uint64_t runningCount = 0;
    if (r_is_objc_ptr(ctrl) && r_responds(ctrl, "runningApplications")) {
        running = r_msg2_main(ctrl, "runningApplications", 0, 0, 0, 0);
        if (r_is_objc_ptr(running)) {
            if (r_responds(running, "allObjects")) {
                running = r_msg2_main(running, "allObjects", 0, 0, 0, 0);
            }
            if (r_is_objc_ptr(running) && r_responds(running, "count")) {
                uint64_t c = r_msg2(running, "count", 0, 0, 0, 0);
                runningCount = c < 512 ? c : 512;
            }
        }
    }

    if (!fgApp && r_is_objc_ptr(running) && runningCount > 0) {
        const char *appSels[] = { "isFrontmost", "isForeground", "isActive", NULL };
        for (uint64_t i = 0; i < runningCount && !fgApp; i++) {
            uint64_t a = r_msg2(running, "objectAtIndex:", i, 0, 0, 0);
            if (!r_is_objc_ptr(a)) continue;
            for (int si = 0; appSels[si]; si++) {
                if (!r_responds(a, appSels[si])) continue;
                fgAvailable = true;
                uint64_t v = r_msg2(a, appSels[si], 0, 0, 0, 0);
                if (v != 0) {
                    fgApp = a;
                    fgMethod = [NSString stringWithUTF8String:appSels[si]];
                    break;
                }
            }
        }
    }

    if (fgAvailable) {
        foreground[@"available"] = @YES;
        foreground[@"method"] = fgMethod ?: [NSNull null];
        if (fgApp) {
            NSString *bid = lara_support_bundle_id(fgApp);
            NSString *name = lara_support_display_name(fgApp);
            foreground[@"bundleId"] = bid ?: [NSNull null];
            foreground[@"displayName"] = name ?: [NSNull null];
            foreground[@"state"] = @"foreground";
            if (r_responds(fgApp, "pid")) {
                uint64_t pid = r_msg2(fgApp, "pid", 0, 0, 0, 0);
                if (pid > 0 && pid < 1000000) foreground[@"pid"] = @(pid);
            }
        } else {
            foreground[@"bundleId"] = [NSNull null];
            foreground[@"displayName"] = [NSNull null];
            foreground[@"state"] = @"home";
        }
    } else {
        foreground[@"available"] = @NO;
        foreground[@"bundleId"] = [NSNull null];
        foreground[@"state"] = @"unknown";
    }
    foreground[@"runningCount"] = @(runningCount);

    out[@"provider"] = kLaraUISupportProvider;
    out[@"screen"] = screen;
    out[@"foreground"] = foreground;
    availability[@"screenOn"] = @(haveScreenOn);
    availability[@"lockState"] = @(haveLocked || haveLockNotify);
    availability[@"idleTimer"] = @(haveIdle);
    availability[@"foreground"] = @(fgAvailable);
    out[@"availability"] = availability;
    return out;
}

NSString *lara_ui_state_json(void)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSDictionary *state = lara_support_state_locked();
    ch_remote_end_operation();
    return lara_support_json(state);
}

static uint64_t lara_support_apps_array(void)
{
    uint64_t wsCls = r_class("LSApplicationWorkspace");
    if (!r_is_objc_ptr(wsCls) || !r_responds(wsCls, "defaultWorkspace")) return 0;
    uint64_t ws = r_msg2_main(wsCls, "defaultWorkspace", 0, 0, 0, 0);
    if (!r_is_objc_ptr(ws) || !r_responds(ws, "allApplications")) return 0;
    uint64_t apps = r_msg2_main(ws, "allApplications", 0, 0, 0, 0);
    return r_is_objc_ptr(apps) ? apps : 0;
}

NSString *lara_ui_app_list_json(NSString * _Nullable filter, BOOL includeSystem, NSInteger limit)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    uint64_t apps = lara_support_apps_array();
    if (!apps) {
        out[@"error"] = @"LSApplicationWorkspace/allApplications unavailable in SpringBoard";
        out[@"apps"] = @[];
        out[@"count"] = @0;
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t total = r_msg2(apps, "count", 0, 0, 0, 0);
    if (total > 4096) total = 4096;
    NSInteger cap = limit;
    if (cap < 1) cap = 1;
    if (cap > 1000) cap = 1000;
    NSString *needle = filter.length ? filter.lowercaseString : nil;
    NSMutableArray *rows = [NSMutableArray array];
    bool truncated = false;
    for (uint64_t i = 0; i < total; i++) {
        uint64_t proxy = r_msg2(apps, "objectAtIndex:", i, 0, 0, 0);
        if (!r_is_objc_ptr(proxy)) continue;
        NSString *bid = lara_support_bundle_id(proxy);
        if (!bid.length) continue;
        NSString *name = lara_support_display_name(proxy);
        if (!name.length) name = bid;
        NSString *type = @"user";
        bool system = [bid hasPrefix:@"com.apple."];
        if (r_responds(proxy, "applicationType")) {
            uint64_t typeObj = r_msg2(proxy, "applicationType", 0, 0, 0, 0);
            NSString *ts = lara_support_nsstring_value(typeObj, 64);
            if (ts.length) {
                type = ts.lowercaseString;
                system = [ts caseInsensitiveCompare:@"System"] == NSOrderedSame;
            }
        }
        if (!includeSystem && system) continue;
        if (needle.length) {
            if ([bid.lowercaseString rangeOfString:needle].location == NSNotFound &&
                [name.lowercaseString rangeOfString:needle].location == NSNotFound) {
                continue;
            }
        }
        if ((NSInteger)rows.count >= cap) { truncated = true; break; }
        [rows addObject:@{
            @"bundleId": bid,
            @"displayName": name,
            @"type": type,
            @"system": @(system),
        }];
    }
    [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSComparisonResult r = [a[@"displayName"] localizedCaseInsensitiveCompare:b[@"displayName"]];
        if (r != NSOrderedSame) return r;
        return [a[@"bundleId"] localizedCaseInsensitiveCompare:b[@"bundleId"]];
    }];
    out[@"apps"] = rows;
    out[@"count"] = @(rows.count);
    out[@"truncated"] = @(truncated);
    out[@"totalAvailable"] = @(total);
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_ui_app_terminate_json(NSString *bundleId)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!bundleId.length) return lara_support_error(@"bundleId is empty");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    out[@"bundleId"] = bundleId;

    uint64_t ctrl = lara_support_shared_instance("SBApplicationController");
    if (!r_is_objc_ptr(ctrl)) {
        out[@"error"] = @"SBApplicationController unavailable in SpringBoard";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t app = 0;
    if (r_responds(ctrl, "applicationWithBundleIdentifier:")) {
        uint64_t ns = r_nsstr_retained(bundleId.UTF8String);
        if (r_is_objc_ptr(ns)) {
            app = r_msg2_main(ctrl, "applicationWithBundleIdentifier:", ns, 0, 0, 0);
            r_release(ns);
        }
    }
    if (!r_is_objc_ptr(app) && r_responds(ctrl, "runningApplications")) {
        uint64_t running = r_msg2_main(ctrl, "runningApplications", 0, 0, 0, 0);
        if (r_is_objc_ptr(running) && r_responds(running, "allObjects")) {
            running = r_msg2_main(running, "allObjects", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(running) && r_responds(running, "count")) {
            uint64_t n = r_msg2(running, "count", 0, 0, 0, 0);
            if (n > 512) n = 512;
            for (uint64_t i = 0; i < n && !r_is_objc_ptr(app); i++) {
                uint64_t candidate = r_msg2(running, "objectAtIndex:", i, 0, 0, 0);
                if (!r_is_objc_ptr(candidate)) continue;
                NSString *bid = lara_support_bundle_id(candidate);
                if (bid && [bid isEqualToString:bundleId]) app = candidate;
            }
        }
    }
    if (!r_is_objc_ptr(app)) {
        out[@"wasRunning"] = @NO;
        out[@"terminated"] = @NO;
        out[@"reason"] = @"not-running";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    bool sent = false;
    NSString *method = nil;
    if (r_responds(ctrl, "killApplication:")) {
        r_msg2_main(ctrl, "killApplication:", app, 0, 0, 0);
        sent = r_last_main_ok();
        method = @"SBApplicationController.killApplication:";
    } else if (r_responds(app, "terminateWithContext:")) {
        r_msg2_main(app, "terminateWithContext:", 0, 0, 0, 0);
        sent = r_last_main_ok();
        method = @"SBApplication.terminateWithContext:";
    } else if (r_responds(app, "exitWithReason:")) {
        r_msg2_main(app, "exitWithReason:", 5, 0, 0, 0);
        sent = r_last_main_ok();
        method = @"SBApplication.exitWithReason:";
    } else if (r_responds(app, "_terminate")) {
        r_msg2_main(app, "_terminate", 0, 0, 0, 0);
        sent = r_last_main_ok();
        method = @"SBApplication._terminate";
    }
    out[@"wasRunning"] = @YES;
    out[@"terminated"] = @(sent);
    out[@"method"] = method ?: [NSNull null];
    if (!sent) out[@"reason"] = @"no-termination-selector-or-dispatch-failed";
    ch_remote_end_operation();
    return lara_support_json(out);
}

// ---------------------------------------------------------------------------
// Main-thread pasteboard / LSApplicationWorkspace helpers
// ---------------------------------------------------------------------------

static bool lara_support_read_string_equals(uint64_t remoteString, NSString *expected)
{
    if (expected.length == 0) {
        if (!r_is_objc_ptr(remoteString)) return true;
        uint64_t cstr = r_msg2(remoteString, "UTF8String", 0, 0, 0, 0);
        if (!cstr) return true;
        char first = 0;
        return lara_support_read_cstr(cstr, &first, 1) && first == '\0';
    }
    if (!r_is_objc_ptr(remoteString)) return false;
    NSString *s = lara_support_nsstring_value(remoteString, 2048);
    return s && [s isEqualToString:expected];
}

static NSDictionary *lara_support_pasteboard_state(NSString *text, NSInteger *outBefore)
{
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    uint64_t cls = r_class("UIPasteboard");
    if (!r_is_objc_ptr(cls) || !r_responds(cls, "generalPasteboard")) {
        out[@"error"] = @"UIPasteboard unavailable in SpringBoard";
        return out;
    }
    uint64_t pb = r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0);
    if (!r_is_objc_ptr(pb)) {
        out[@"error"] = @"SpringBoard generalPasteboard returned nil";
        return out;
    }
    if (!r_responds(pb, "setString:") || !r_responds(pb, "string") || !r_responds(pb, "changeCount")) {
        out[@"error"] = @"SpringBoard pasteboard selectors unavailable";
        return out;
    }
    int64_t before = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    if (outBefore) *outBefore = before;
    uint64_t ns = r_nsstr_retained(text.UTF8String);
    if (!r_is_objc_ptr(ns)) {
        out[@"error"] = @"could not create pasteboard string";
        return out;
    }
    r_msg2_main(pb, "setString:", ns, 0, 0, 0);
    if (!r_last_main_ok()) {
        r_release(ns);
        out[@"error"] = @"setString: dispatch failed";
        return out;
    }
    int64_t after = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    uint64_t readBack = r_msg2_main(pb, "string", 0, 0, 0, 0);
    bool matches = false;
    if (text.length == 0) {
        matches = !r_is_objc_ptr(readBack) || lara_support_read_string_equals(readBack, text);
    } else if (r_is_objc_ptr(readBack) && r_responds(readBack, "isEqualToString:")) {
        uint64_t eq = r_msg2_main(readBack, "isEqualToString:", ns, 0, 0, 0);
        matches = (eq != 0 && r_last_main_ok());
    }
    r_release(ns);
    if (after == before) {
        out[@"error"] = @"pasteboard write did not advance changeCount";
        return out;
    }
    if (!matches) {
        out[@"error"] = @"pasteboard read-back did not match written text";
        return out;
    }
    out[@"ok"] = @YES;
    out[@"changeCount"] = @(after);
    return out;
}

NSString *lara_sb_clipboard_set_json(NSString *text)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSDictionary *state = lara_support_pasteboard_state(text, NULL);
    ch_remote_end_operation();
    NSMutableDictionary *out = [state mutableCopy];
    out[@"provider"] = kLaraUISupportProvider;
    return lara_support_json(out);
}

NSString *lara_sb_clipboard_get_json(NSInteger maxBytes)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    uint64_t cls = r_class("UIPasteboard");
    uint64_t pb = (r_is_objc_ptr(cls) && r_responds(cls, "generalPasteboard"))
        ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(pb) || !r_responds(pb, "string")) {
        out[@"error"] = @"SpringBoard UIPasteboard unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t ns = r_msg2_main(pb, "string", 0, 0, 0, 0);
    if (!r_is_objc_ptr(ns)) {
        uint64_t items = r_responds(pb, "numberOfItems") ? r_msg2_main(pb, "numberOfItems", 0, 0, 0, 0) : 0;
        out[@"available"] = @YES;
        out[@"text"] = [NSNull null];
        if (items > 0) out[@"reason"] = @"non-text";
        else { out[@"available"] = @YES; out[@"text"] = @""; }
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t cstr = r_msg2(ns, "UTF8String", 0, 0, 0, 0);
    if (!cstr) {
        out[@"available"] = @YES;
        out[@"text"] = [NSNull null];
        out[@"reason"] = @"non-text";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t len = r_dlsym_call(R_TIMEOUT, "strlen", cstr, 0, 0, 0, 0, 0, 0, 0);
    if (len > (uint64_t)(maxBytes > 0 ? maxBytes : 262144)) {
        out[@"available"] = @NO;
        out[@"text"] = [NSNull null];
        out[@"reason"] = @"too-large";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)len];
    bool ok = true;
    if (len > 0) {
        ok = ch_remote_read(cstr, data.mutableBytes, len);
    }
    ch_remote_end_operation();
    if (!ok) {
        out[@"available"] = @NO;
        out[@"text"] = [NSNull null];
        out[@"reason"] = @"unavailable";
        out[@"error"] = @"could not read pasteboard string from SpringBoard";
        return lara_support_json(out);
    }
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    out[@"available"] = @YES;
    out[@"text"] = text ?: @"";
    return lara_support_json(out);
}

NSString *lara_sb_clipboard_replace_begin_json(NSString *text)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    uint64_t cls = r_class("UIPasteboard");
    uint64_t pb = (r_is_objc_ptr(cls) && r_responds(cls, "generalPasteboard"))
        ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(pb) || !r_responds(pb, "items") || !r_responds(pb, "setString:")) {
        out[@"error"] = @"SpringBoard UIPasteboard unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    int64_t before = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    uint64_t previous = r_msg2_main_retained(pb, "items");
    NSInteger ignored = 0;
    NSDictionary *setState = lara_support_pasteboard_state(text, &ignored);
    if (![setState[@"ok"] boolValue]) {
        if (r_is_objc_ptr(previous)) r_release(previous);
        out[@"error"] = setState[@"error"] ?: @"pasteboard write failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    out[@"ok"] = @YES;
    out[@"previousItems"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)previous];
    out[@"expectedChangeCount"] = @((int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0));
    out[@"previousChangeCount"] = @(before);
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_clipboard_replace_restore_json(uint64_t previousItems,
                                                 int64_t expectedChangeCount)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    uint64_t cls = r_class("UIPasteboard");
    uint64_t pb = (r_is_objc_ptr(cls) && r_responds(cls, "generalPasteboard"))
        ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
    int64_t current = r_is_objc_ptr(pb) ? (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0) : 0;
    bool restored = false;
    NSString *error = nil;
    if (!r_is_objc_ptr(pb) || !r_responds(pb, "setItems:")) {
        error = @"SpringBoard UIPasteboard setItems: unavailable";
    } else if (expectedChangeCount != 0 && current != expectedChangeCount) {
        error = @"clipboard changed by another writer; previous clipboard not restored";
    } else if (!r_is_objc_ptr(previousItems)) {
        error = @"previous clipboard snapshot unavailable";
    } else {
        r_msg2_main(pb, "setItems:", previousItems, 0, 0, 0);
        restored = r_last_main_ok();
        if (!restored) error = @"setItems: dispatch failed";
    }
    if (r_is_objc_ptr(previousItems)) r_release(previousItems);
    out[@"ok"] = @(restored);
    out[@"restored"] = @(restored);
    if (error) out[@"error"] = error;
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSDictionary *lara_support_workspace(void)
{
    uint64_t cls = r_class("LSApplicationWorkspace");
    if (!r_is_objc_ptr(cls) || !r_responds(cls, "defaultWorkspace")) {
        return @{ @"error": @"LSApplicationWorkspace unavailable in SpringBoard" };
    }
    uint64_t ws = r_msg2_main(cls, "defaultWorkspace", 0, 0, 0, 0);
    if (!r_is_objc_ptr(ws)) return @{ @"error": @"LSApplicationWorkspace defaultWorkspace returned nil" };
    return @{ @"ws": @(ws) };
}

NSString *lara_sb_open_app_json(NSString *bundleId)
{
    if (!bundleId.length) return lara_support_error(@"bundleId is empty");
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSDictionary *wsInfo = lara_support_workspace();
    uint64_t ws = [wsInfo[@"ws"] unsignedLongLongValue];
    if (!ws) {
        out[@"error"] = wsInfo[@"error"] ?: @"LSApplicationWorkspace unavailable";
    } else if (!r_responds(ws, "openApplicationWithBundleID:")) {
        out[@"error"] = @"LSApplicationWorkspace openApplicationWithBundleID: unavailable";
    } else {
        uint64_t ns = r_nsstr_retained(bundleId.UTF8String);
        if (!r_is_objc_ptr(ns)) out[@"error"] = @"could not create bundle string";
        else {
            uint64_t ok = r_msg2_main(ws, "openApplicationWithBundleID:", ns, 0, 0, 0);
            r_release(ns);
            if (ok != 0 && r_last_main_ok()) out[@"ok"] = @YES;
            else out[@"error"] = @"Could not launch app (openApplicationWithBundleID returned NO)";
        }
    }
    out[@"provider"] = kLaraUISupportProvider;
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_open_url_json(NSString *url)
{
    if (!url.length) return lara_support_error(@"url is empty");
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSDictionary *wsInfo = lara_support_workspace();
    uint64_t ws = [wsInfo[@"ws"] unsignedLongLongValue];
    if (!ws) {
        out[@"error"] = wsInfo[@"error"] ?: @"LSApplicationWorkspace unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t ns = r_nsstr_retained(url.UTF8String);
    uint64_t urlCls = r_class("NSURL");
    uint64_t nsURL = 0;
    if (!r_is_objc_ptr(ns) || !r_is_objc_ptr(urlCls) || !r_responds(urlCls, "URLWithString:")) {
        out[@"error"] = @"NSURL URLWithString unavailable";
    } else {
        nsURL = r_msg2_main(urlCls, "URLWithString:", ns, 0, 0, 0);
        if (!r_is_objc_ptr(nsURL)) out[@"error"] = @"NSURL URLWithString returned nil";
    }
    if (r_is_objc_ptr(ns)) r_release(ns);
    if (!out[@"error"]) {
        bool opened = false;
        if (r_responds(ws, "openURL:withOptions:")) {
            uint64_t dictCls = r_class("NSDictionary");
            uint64_t options = (r_is_objc_ptr(dictCls) && r_responds(dictCls, "dictionary"))
                ? r_msg2_main(dictCls, "dictionary", 0, 0, 0, 0) : 0;
            uint64_t ok = r_msg2_main(ws, "openURL:withOptions:", nsURL, options, 0, 0);
            opened = (ok != 0 && r_last_main_ok());
        }
        if (!opened && r_responds(ws, "openURL:")) {
            uint64_t ok2 = r_msg2_main(ws, "openURL:", nsURL, 0, 0, 0);
            opened = (ok2 != 0 && r_last_main_ok());
        }
        if (opened) out[@"ok"] = @YES;
        else out[@"error"] = @"SpringBoard openURL returned NO or is unavailable";
    }
    out[@"provider"] = kLaraUISupportProvider;
    ch_remote_end_operation();
    return lara_support_json(out);
}
