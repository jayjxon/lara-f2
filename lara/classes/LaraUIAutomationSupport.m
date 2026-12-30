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
#import <objc/runtime.h>
#import <dlfcn.h>
#import <math.h>
#import <pthread.h>
#import <stdlib.h>
#import <mach/mach_time.h>

#define LARA_SB_TIMEOUT 5
#define LARA_SB_HID_DIGITIZER_SENDER_ID 0x8000000817319372ULL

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

// Retain a remote object only when the retain call is known to have completed.
// On an unknown/lost reply returning 0 (and not sending a compensating release)
// is safer than risking an over-release; the caller treats it as unavailable.
static uint64_t lara_support_retain_checked(uint64_t obj)
{
    if (!r_is_objc_ptr(obj)) return 0;
    uint64_t sel = r_sel("retain");
    if (!sel) return 0;
    // In accessibility queries retain must stay off the RemoteCall synthetic
    // worker just like the AX property calls themselves.
    if (r_side_dispatch_active()) {
        uint64_t retained = r_msg_main(obj, sel, 0, 0, 0, 0);
        if (!r_last_main_ok() || !r_is_objc_ptr(retained)) return 0;
        return retained;
    }
    uint64_t retained = r_msg(obj, sel, 0, 0, 0, 0);
    if (!r_last_call_ok() || !r_is_objc_ptr(retained)) return 0;
    return retained;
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
    // Retain for the duration of the UTF8String read: the remote string may be
    // autoreleased by SpringBoard's main run loop between the two calls.
    uint64_t kept = lara_support_retain_checked(nsstr);
    if (!kept) return nil;
    uint64_t cstr = r_msg2_main(kept, "UTF8String", 0, 0, 0, 0);
    bool readOK = r_last_main_ok();
    NSString *out = nil;
    if (cstr && readOK) {
        size_t cap = maxLen > 0 ? maxLen : 512;
        if (cap > 65536) cap = 65536;
        char *buf = calloc(1, cap + 1);
        if (buf) {
            if (lara_support_read_cstr(cstr, buf, cap + 1)) {
                out = [NSString stringWithUTF8String:buf];
            }
            free(buf);
        }
    }
    r_release(kept);
    return out;
}

static uint64_t lara_support_retained_attr(uint64_t app, const char *sel)
{
    if (!r_is_objc_ptr(app) || !sel || !r_responds_main(app, sel)) return 0;
    // Keep the returned autoreleased property alive across later main-thread
    // dispatches; gInvKeep only covers cached-invocation returns.
    return r_msg2_main_retained(app, sel);
}

static NSString * _Nullable lara_support_bundle_id(uint64_t app)
{
    uint64_t bid = lara_support_retained_attr(app, "bundleIdentifier");
    if (!bid) return nil;
    NSString *s = lara_support_nsstring_value(bid, 256);
    r_release(bid);
    return s;
}

static NSString * _Nullable lara_support_display_name(uint64_t app)
{
    const char *sels[] = { "displayName", "localizedName", "name", NULL };
    for (int i = 0; sels[i]; i++) {
        uint64_t value = lara_support_retained_attr(app, sels[i]);
        if (!value) continue;
        NSString *s = lara_support_nsstring_value(value, 256);
        r_release(value);
        if (s && s.length) return s;
    }
    return nil;
}

static uint64_t lara_support_shared_instance(const char *className)
{
    uint64_t cls = r_class(className);
    if (!r_is_objc_ptr(cls)) return 0;
    if (!r_responds_main(cls, "sharedInstance") || !r_last_main_ok()) return 0;
    uint64_t value = r_msg2_main_retained(cls, "sharedInstance");
    if (!r_last_main_ok() || !r_is_objc_ptr(value)) return 0;
    return value;   // +1 retained
}

static bool lara_support_bool_main(uint64_t obj, const char *sel, bool *available, bool *value)
{
    if (available) *available = false;
    if (value) *value = false;
    if (!r_is_objc_ptr(obj) || !r_responds_main(obj, sel)) return false;
    uint64_t v = r_msg2_main(obj, sel, 0, 0, 0, 0);
    bool ok = r_last_main_ok();
    if (available) *available = ok;
    if (value) *value = ok && (v != 0);
    return ok;
}

static pthread_mutex_t gLaraNotifyTokenLock = PTHREAD_MUTEX_INITIALIZER;
static bool lara_support_notify_state(const char *name, int *token, int64_t *outState)
{
    if (!name || !token || !outState) return false;
    pthread_mutex_lock(&gLaraNotifyTokenLock);
    if (*token == -1) {
        int t = 0;
        if (notify_register_check(name, &t) != NOTIFY_STATUS_OK) {
            *token = -2;
            pthread_mutex_unlock(&gLaraNotifyTokenLock);
            return false;
        }
        *token = t;
    }
    int tok = *token;
    pthread_mutex_unlock(&gLaraNotifyTokenLock);
    if (tok < 0) return false;
    uint64_t state = 0;
    if (notify_get_state(tok, &state) != NOTIFY_STATUS_OK) return false;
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

    // SpringBoard's lock screen manager. Retain every remote object before
    // starting another RemoteCall round trip so cache eviction cannot stale it.
    uint64_t lsm = lara_support_shared_instance("SBLockScreenManager");
    bool haveLocked = false, locked = false;
    bool haveVisible = false, visible = false;
    bool haveActive = false, active = false;
    bool haveScreenOff = false, screenOff = false;
    if (lsm) {
        lara_support_bool_main(lsm, "isUILocked", &haveLocked, &locked);
        lara_support_bool_main(lsm, "isLockScreenVisible", &haveVisible, &visible);
        lara_support_bool_main(lsm, "isLockScreenActive", &haveActive, &active);
        if (r_responds_main(lsm, "lockScreenEnvironment") && r_last_main_ok()) {
            uint64_t env = r_msg2_main_retained(lsm, "lockScreenEnvironment");
            if (r_is_objc_ptr(env)) {
                lara_support_bool_main(env, "isInScreenOffMode", &haveScreenOff, &screenOff);
                r_release(env);
            }
        }
        r_release(lsm);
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
    uint64_t app = r_is_objc_ptr(appCls) ? r_msg2_main_retained(appCls, "sharedApplication") : 0;
    if (r_is_objc_ptr(app)) {
        lara_support_bool_main(app, "isIdleTimerDisabled", &haveIdle, &idleDisabled);
    }
    if (haveIdle) out[@"idleTimerDisabled"] = @(idleDisabled);

    // Foreground app: prefer the modern switcher/layout chain, then
    // SpringBoard's legacy helper and workspace/SBApplication probes.
    // fgApp is always a +1 retained reference once assigned.
    bool fgAvailable = false;
    bool fgCoordinatorProbed = false;
    NSString *fgMethod = nil;
    uint64_t fgApp = 0;

    // iOS 27+ documented replacement chain:
    // SBMainSwitcherControllerCoordinator._shim_activeSwitcherController ->
    // SBSwitcherController.layoutStatePrimaryElement ->
    // SBLayoutElement.workspaceEntity ->
    // SBWorkspaceEntity.applicationSceneEntity -> SBApplicationSceneEntity.application.
    if (!fgApp) {
        uint64_t coordCls = r_class("SBMainSwitcherControllerCoordinator");
        if (r_is_objc_ptr(coordCls) && r_responds_main(coordCls, "_shim_activeSwitcherController") &&
            r_last_main_ok()) {
            uint64_t switcher = r_msg2_main_retained(coordCls, "_shim_activeSwitcherController");
            bool switcherOK = r_last_main_ok();
            if (r_is_objc_ptr(switcher)) {
                uint64_t element = 0;
                bool elementQueryOK = false;
                if (r_responds_main(switcher, "layoutStatePrimaryElement") && r_last_main_ok()) {
                    element = r_msg2_main_retained(switcher, "layoutStatePrimaryElement");
                    elementQueryOK = r_last_main_ok();
                } else if (r_responds_main(switcher, "primaryElement") && r_last_main_ok()) {
                    element = r_msg2_main_retained(switcher, "primaryElement");
                    elementQueryOK = r_last_main_ok();
                }
                if (r_is_objc_ptr(element)) {
                    uint64_t entity = 0;
                    bool entityQueryOK = false;
                    if (r_responds_main(element, "workspaceEntity") && r_last_main_ok()) {
                        entity = r_msg2_main_retained(element, "workspaceEntity");
                        entityQueryOK = r_last_main_ok();
                    }
                    if (r_is_objc_ptr(entity)) {
                        uint64_t sceneEntity = 0;
                        bool sceneQueryOK = false;
                        if (r_responds_main(entity, "applicationSceneEntity") && r_last_main_ok()) {
                            sceneEntity = r_msg2_main_retained(entity, "applicationSceneEntity");
                            sceneQueryOK = r_last_main_ok();
                        }
                        uint64_t candidateApp = 0;
                        bool candidateQueryOK = false;
                        if (r_is_objc_ptr(sceneEntity) && r_responds_main(sceneEntity, "application") &&
                            r_last_main_ok()) {
                            candidateApp = r_msg2_main_retained(sceneEntity, "application");
                            candidateQueryOK = r_last_main_ok();
                        }
                        if (!r_is_objc_ptr(candidateApp) && r_responds_main(entity, "application") &&
                            r_last_main_ok()) {
                            candidateApp = r_msg2_main_retained(entity, "application");
                            candidateQueryOK = r_last_main_ok();
                        }
                        if (r_is_objc_ptr(candidateApp)) {
                            fgApp = candidateApp;
                            fgMethod = @"SBMainSwitcherControllerCoordinator._shim_activeSwitcherController";
                            fgAvailable = true;
                        } else if (candidateQueryOK || (sceneQueryOK && !r_is_objc_ptr(sceneEntity))) {
                            fgCoordinatorProbed = true;
                        }
                        if (r_is_objc_ptr(sceneEntity)) r_release(sceneEntity);
                    } else if (entityQueryOK) {
                        fgCoordinatorProbed = true;
                    }
                    if (r_is_objc_ptr(entity)) r_release(entity);
                    r_release(element);
                } else if (elementQueryOK) {
                    fgCoordinatorProbed = true;
                }
                r_release(switcher);
            } else if (switcherOK) {
                fgCoordinatorProbed = true;
            }
        }
    }

    // The switcher coordinator completed a query chain and confirmed no
    // application occupies the primary layout element: Home screen.
    if (!fgApp && fgCoordinatorProbed) {
        fgAvailable = true;
        fgMethod = @"SBMainSwitcherControllerCoordinator._shim_activeSwitcherController(home)";
    }

    // Legacy (deprecated in iOS 27, may still exist): SpringBoard app's
    // _accessibilityFrontMostApplication. This is an AX IPC call that can
    // block while the foreground app is launching, so run it on the side
    // dispatch worker rather than SpringBoard's main thread.
    if (!fgApp && r_is_objc_ptr(app) && r_responds_main(app, "_accessibilityFrontMostApplication")) {
        // Nested side dispatch selects the second lane, so this probe does
        // not queue behind a long AX tree query on lane 0.
        r_begin_side_dispatch();
        r_begin_side_dispatch();
        uint64_t candidate = r_msg2_main(app, "_accessibilityFrontMostApplication", 0, 0, 0, 0);
        bool candidateOK = r_last_main_ok();
        r_end_side_dispatch();
        r_end_side_dispatch();
        if (r_is_objc_ptr(candidate)) {
            uint64_t kept = lara_support_retain_checked(candidate);
            if (kept) {
                fgApp = kept;
                fgMethod = @"UIApplication._accessibilityFrontMostApplication";
                fgAvailable = true;
            }
        } else if (candidateOK) {
            fgAvailable = true;
            fgMethod = @"UIApplication._accessibilityFrontMostApplication";
        }
    }
    if (r_is_objc_ptr(app)) { r_release(app); app = 0; }

    const char *wsClasses[] = { "SBWorkspace", "SBMainWorkspace", "SpringBoard", NULL };
    const char *wsGet[] = { "sharedInstance", "sharedWorkspace", NULL };
    const char *wsSels[] = { "frontmostApplication", "_frontmostApplication", "foregroundApplication", "activeApplication", NULL };
    for (int ci = 0; wsClasses[ci] && !fgApp; ci++) {
        uint64_t cls = r_class(wsClasses[ci]);
        if (!r_is_objc_ptr(cls)) continue;
        for (int gi = 0; wsGet[gi] && !fgApp; gi++) {
            if (!r_responds_main(cls, wsGet[gi])) continue;
            uint64_t inst = r_msg2_main_retained(cls, wsGet[gi]);
            if (!r_is_objc_ptr(inst)) continue;
            for (int si = 0; wsSels[si]; si++) {
                if (!r_responds_main(inst, wsSels[si]) || !r_last_main_ok()) continue;
                uint64_t candidate = r_msg2_main_retained(inst, wsSels[si]);
                if (!r_last_main_ok()) continue;
                fgAvailable = true;
                if (r_is_objc_ptr(candidate)) {
                    fgApp = candidate;
                    fgMethod = [NSString stringWithUTF8String:wsSels[si]];
                    break;
                }
            }
            r_release(inst);
        }
    }

    uint64_t ctrl = lara_support_shared_instance("SBApplicationController");
    uint64_t running = 0;
    uint64_t runningCount = 0;
    if (ctrl && r_responds_main(ctrl, "runningApplications") && r_last_main_ok()) {
        uint64_t set = r_msg2_main_retained(ctrl, "runningApplications");
        if (r_is_objc_ptr(set)) {
            if (r_responds_main(set, "allObjects") && r_last_main_ok()) {
                running = r_msg2_main_retained(set, "allObjects");
                r_release(set);
            } else if (!r_last_main_ok()) {
                r_release(set);
                running = 0;
            } else {
                running = set;
            }
            if (r_is_objc_ptr(running) && r_responds_main(running, "count") &&
                r_responds_main(running, "objectAtIndex:")) {
                uint64_t c = r_msg2_main(running, "count", 0, 0, 0, 0);
                if (r_last_main_ok()) runningCount = c < 512 ? c : 512;
            }
        }
    }
    if (ctrl) r_release(ctrl);

    if (!fgApp && r_is_objc_ptr(running) && runningCount > 0) {
        const char *appSels[] = { "isFrontmost", "isForeground", "isActive", NULL };
        for (uint64_t i = 0; i < runningCount && !fgApp; i++) {
            uint64_t aRaw = r_msg2_main(running, "objectAtIndex:", i, 0, 0, 0);
            if (!r_is_objc_ptr(aRaw)) continue;
            uint64_t a = lara_support_retain_checked(aRaw);
            if (!a) continue;
            bool chosen = false;
            for (int si = 0; appSels[si]; si++) {
                if (!r_responds_main(a, appSels[si]) || !r_last_main_ok()) continue;
                uint64_t v = r_msg2_main(a, appSels[si], 0, 0, 0, 0);
                if (!r_last_main_ok()) continue;
                fgAvailable = true;
                if (v != 0) {
                    fgApp = a;   // transfer retained reference
                    fgMethod = [NSString stringWithUTF8String:appSels[si]];
                    chosen = true;
                    break;
                }
            }
            if (!chosen) r_release(a);
        }
    }

    if (fgAvailable) {
        foreground[@"available"] = @YES;
        foreground[@"method"] = fgMethod ?: [NSNull null];
        if (r_is_objc_ptr(fgApp)) {
            NSString *bid = lara_support_bundle_id(fgApp);
            NSString *name = lara_support_display_name(fgApp);
            foreground[@"bundleId"] = bid ?: [NSNull null];
            foreground[@"displayName"] = name ?: [NSNull null];
            foreground[@"state"] = @"foreground";
            uint64_t pid = 0;
            if (r_responds_main(fgApp, "pid")) {
                pid = r_msg2_main(fgApp, "pid", 0, 0, 0, 0);
            }
            if ((pid == 0 || pid > 1000000) && r_responds_main(fgApp, "processState")) {
                uint64_t ps = r_msg2_main_retained(fgApp, "processState");
                if (r_is_objc_ptr(ps)) {
                    if (r_responds_main(ps, "pid")) {
                        pid = r_msg2_main(ps, "pid", 0, 0, 0, 0);
                    }
                    r_release(ps);
                }
            }
            if (pid > 0 && pid < 1000000) foreground[@"pid"] = @(pid);
            r_release(fgApp);
            fgApp = 0;
        } else {
            foreground[@"bundleId"] = [NSNull null];
            foreground[@"displayName"] = [NSNull null];
            foreground[@"state"] = @"home";
        }
    } else {
        if (r_is_objc_ptr(fgApp)) r_release(fgApp);
        fgApp = 0;
        foreground[@"available"] = @NO;
        foreground[@"bundleId"] = [NSNull null];
        foreground[@"state"] = @"unknown";
    }
    foreground[@"runningCount"] = @(runningCount);
    if (r_is_objc_ptr(running)) r_release(running);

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
    if (!r_is_objc_ptr(wsCls) || !r_responds_main(wsCls, "defaultWorkspace")) return 0;
    uint64_t ws = r_msg2_main(wsCls, "defaultWorkspace", 0, 0, 0, 0);
    if (!r_is_objc_ptr(ws)) return 0;
    uint64_t wsKept = lara_support_retain_checked(ws);
    if (!wsKept) return 0;
    uint64_t apps = 0;
    if (r_responds_main(wsKept, "allApplications")) {
        apps = r_msg2_main_retained(wsKept, "allApplications");
    }
    r_release(wsKept);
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
    uint64_t total = r_msg2_main(apps, "count", 0, 0, 0, 0);
    if (!r_last_main_ok()) {
        r_release(apps);
        out[@"error"] = @"LSApplicationWorkspace allApplications count query failed in SpringBoard";
        out[@"apps"] = @[];
        out[@"count"] = @0;
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (total > 4096) total = 4096;
    NSInteger cap = limit;
    if (cap < 1) cap = 1;
    if (cap > 1000) cap = 1000;
    NSString *needle = filter.length ? filter.lowercaseString : nil;
    NSMutableArray *rows = [NSMutableArray array];
    bool truncated = false;
    for (uint64_t i = 0; i < total; i++) {
        uint64_t proxy = r_msg2_main(apps, "objectAtIndex:", i, 0, 0, 0);
        if (!r_is_objc_ptr(proxy)) continue;
        NSString *bid = lara_support_bundle_id(proxy);
        if (!bid.length) continue;
        NSString *name = lara_support_display_name(proxy);
        if (!name.length) name = bid;
        NSString *type = @"user";
        bool system = [bid hasPrefix:@"com.apple."];
        uint64_t typeObj = lara_support_retained_attr(proxy, "applicationType");
        if (typeObj) {
            NSString *ts = lara_support_nsstring_value(typeObj, 64);
            r_release(typeObj);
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
    r_release(apps);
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
    uint64_t running = 0;
    uint64_t app = 0;
    if (!r_responds_main(ctrl, "runningApplications") || !r_last_main_ok()) {
        r_release(ctrl);
        out[@"error"] = @"SBApplicationController runningApplications unavailable in SpringBoard";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    running = r_msg2_main_retained(ctrl, "runningApplications");
    if (!r_is_objc_ptr(running)) {
        r_release(ctrl);
        out[@"error"] = @"SBApplicationController runningApplications returned nil";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (r_responds_main(running, "allObjects")) {
        uint64_t all = r_msg2_main_retained(running, "allObjects");
        r_release(running);
        running = all;
        if (!r_is_objc_ptr(running)) {
            r_release(ctrl);
            out[@"error"] = @"runningApplications allObjects returned nil";
            ch_remote_end_operation();
            return lara_support_json(out);
        }
    } else if (!r_last_main_ok()) {
        r_release(running);
        r_release(ctrl);
        out[@"error"] = @"runningApplications allObjects selector query failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (!r_responds_main(running, "count") || !r_responds_main(running, "objectAtIndex:")) {
        r_release(running);
        r_release(ctrl);
        out[@"error"] = @"runningApplications collection lacks count/objectAtIndex: selectors";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t n = r_msg2_main(running, "count", 0, 0, 0, 0);
    if (!r_last_main_ok()) {
        r_release(running);
        r_release(ctrl);
        out[@"error"] = @"runningApplications count query failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (n > 512) n = 512;
    for (uint64_t i = 0; i < n && !r_is_objc_ptr(app); i++) {
        uint64_t candidate = r_msg2_main(running, "objectAtIndex:", i, 0, 0, 0);
        if (!r_is_objc_ptr(candidate)) continue;
        uint64_t kept = lara_support_retain_checked(candidate);
        if (kept) candidate = kept; else continue;
        NSString *bid = lara_support_bundle_id(candidate);
        if (bid && [bid isEqualToString:bundleId]) {
            app = candidate;   // transfer the retained reference
        } else {
            r_release(candidate);
        }
    }
    if (!r_is_objc_ptr(app)) {
        if (r_is_objc_ptr(running)) r_release(running);
        r_release(ctrl);
        out[@"wasRunning"] = @NO;
        out[@"terminated"] = @NO;
        out[@"reason"] = @"not-running";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t pid = 0;
    if (r_responds_main(app, "pid")) {
        pid = r_msg2_main(app, "pid", 0, 0, 0, 0);
    }
    if ((pid == 0 || pid > 1000000) && r_responds_main(app, "processState")) {
        uint64_t ps = r_msg2_main_retained(app, "processState");
        if (r_is_objc_ptr(ps) && r_responds_main(ps, "pid")) {
            pid = r_msg2_main(ps, "pid", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(ps)) r_release(ps);
    }
    if (pid > 0 && pid < 1000000) out[@"pid"] = @(pid);

    bool sent = false;
    bool ambiguous = false;
    bool attempted = false;
    NSString *method = nil;
    const char *selNames[] = { "killApplication:", "terminateWithContext:", "exitWithReason:", "_terminate", NULL };
    uint64_t targets[] = { ctrl, app, app, app };
    uint64_t arg0s[] = { app, 0, 5, 0 };
    for (int i = 0; selNames[i]; i++) {
        if (!r_responds_main(targets[i], selNames[i])) continue;
        attempted = true;
        r_msg2_main(targets[i], selNames[i], arg0s[i], 0, 0, 0);
        bool ok = r_last_main_ok();
        bool maybeSent = r_last_main_sent();
        method = (i == 0) ? @"SBApplicationController.killApplication:"
                 : (i == 1) ? @"SBApplication.terminateWithContext:"
                 : (i == 2) ? @"SBApplication.exitWithReason:"
                            : @"SBApplication._terminate";
        if (ok) { sent = true; break; }
        if (maybeSent) {
            // The termination request may already have reached the target.
            // Do not amplify it with another selector or SIGKILL.
            ambiguous = true;
            break;
        }
        // Nothing was sent for this selector; try the next fallback.
    }
    if (!sent && !ambiguous) {
        if (pid > 0 && pid < 1000000) {
            int64_t kr = (int64_t)r_dlsym_call(R_TIMEOUT, "kill", pid, 9, 0, 0, 0, 0, 0, 0);
            if (kr == 0) {
                sent = true;
                method = @"posix.kill(SIGKILL)";
            } else {
                out[@"killError"] = @(kr);
                uint64_t errPtr = r_dlsym_call(R_TIMEOUT, "__error", 0, 0, 0, 0, 0, 0, 0, 0);
                int32_t errNo = 0;
                if (errPtr && ch_remote_read(errPtr, &errNo, sizeof(errNo))) {
                    out[@"killErrno"] = @(errNo);
                }
            }
        }
    }
    if (app) r_release(app);
    if (r_is_objc_ptr(running)) r_release(running);
    r_release(ctrl);
    out[@"wasRunning"] = @YES;
    out[@"terminated"] = @(sent);
    if (ambiguous && !sent) out[@"ambiguous"] = @YES;
    if (attempted && !sent && !ambiguous && !method) out[@"reason"] = @"dispatch-failed";
    out[@"method"] = method ?: [NSNull null];
    if (!sent && !ambiguous) out[@"reason"] = @"no-termination-selector-or-dispatch-failed";
    if (ambiguous) out[@"reason"] = @"termination-dispatch-ambiguous";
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
        uint64_t cstr = r_msg2_main(remoteString, "UTF8String", 0, 0, 0, 0);
        if (!r_last_main_ok() || !cstr) return false;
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
    if (!r_is_objc_ptr(cls) || !r_responds_main(cls, "generalPasteboard")) {
        out[@"error"] = @"UIPasteboard unavailable in SpringBoard";
        return out;
    }
    uint64_t pb = r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0);
    if (!r_is_objc_ptr(pb)) {
        out[@"error"] = @"SpringBoard generalPasteboard returned nil";
        return out;
    }
    if (!r_responds_main(pb, "setString:") || !r_responds_main(pb, "string") || !r_responds_main(pb, "changeCount")) {
        out[@"error"] = @"SpringBoard pasteboard selectors unavailable";
        return out;
    }
    int64_t before = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    if (!r_last_main_ok()) {
        out[@"error"] = @"pasteboard changeCount query failed";
        return out;
    }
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
    if (!r_last_main_ok()) {
        r_release(ns);
        out[@"error"] = @"pasteboard changeCount read-back failed";
        return out;
    }
    uint64_t readBack = r_msg2_main_retained(pb, "string");
    bool readBackOK = r_last_main_ok();
    if (!readBackOK) {
        if (r_is_objc_ptr(readBack)) r_release(readBack);
        r_release(ns);
        out[@"error"] = @"pasteboard string read-back failed";
        return out;
    }
    bool matches = false;
    if (text.length == 0) {
        matches = !r_is_objc_ptr(readBack) || lara_support_read_string_equals(readBack, text);
    } else if (r_is_objc_ptr(readBack) && r_responds_main(readBack, "isEqualToString:") &&
               r_last_main_ok()) {
        uint64_t eq = r_msg2_main(readBack, "isEqualToString:", ns, 0, 0, 0);
        matches = (eq != 0 && r_last_main_ok());
    }
    if (r_is_objc_ptr(readBack)) r_release(readBack);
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
    uint64_t pb = (r_is_objc_ptr(cls) && r_responds_main(cls, "generalPasteboard"))
        ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(pb) || !r_responds_main(pb, "string")) {
        out[@"error"] = @"SpringBoard UIPasteboard unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t ns = r_msg2_main_retained(pb, "string");
    if (!r_is_objc_ptr(ns)) {
        if (!r_last_main_ok()) {
            out[@"available"] = @NO;
            out[@"text"] = [NSNull null];
            out[@"error"] = @"SpringBoard pasteboard string query failed";
            ch_remote_end_operation();
            return lara_support_json(out);
        }
        uint64_t items = (r_responds_main(pb, "numberOfItems") && r_last_main_ok())
            ? r_msg2_main(pb, "numberOfItems", 0, 0, 0, 0) : 0;
        out[@"available"] = @YES;
        out[@"text"] = [NSNull null];
        if (items > 0) {
            out[@"reason"] = @"non-text";
        } else {
            out[@"text"] = @"";
            out[@"empty"] = @YES;
        }
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t cstr = r_msg2_main(ns, "UTF8String", 0, 0, 0, 0);
    if (!r_last_main_ok()) {
        r_release(ns);
        out[@"available"] = @NO;
        out[@"text"] = [NSNull null];
        out[@"error"] = @"SpringBoard pasteboard UTF8String query failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (!cstr) {
        r_release(ns);
        out[@"available"] = @YES;
        out[@"text"] = [NSNull null];
        out[@"reason"] = @"non-text";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t len = r_dlsym_call(R_TIMEOUT, "strlen", cstr, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok()) {
        r_release(ns);
        out[@"available"] = @NO;
        out[@"text"] = [NSNull null];
        out[@"error"] = @"SpringBoard pasteboard strlen query failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    if (len > (uint64_t)(maxBytes > 0 ? maxBytes : 262144)) {
        r_release(ns);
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
    r_release(ns);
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
    if ((text ?: @"").length == 0) out[@"empty"] = @YES;
    return lara_support_json(out);
}

#define LARA_CLIPBOARD_SNAPSHOT_CAP 16
typedef struct {
    uint64_t token;
    int pid;
    uint64_t gen;
    uint64_t items;
    int64_t expectedChangeCount;
    bool active;
} LaraClipboardSnapshot;

static pthread_mutex_t gLaraClipboardSnapLock = PTHREAD_MUTEX_INITIALIZER;
static LaraClipboardSnapshot gLaraClipboardSnaps[LARA_CLIPBOARD_SNAPSHOT_CAP];
static uint64_t gLaraClipboardNextToken = 1;

static uint64_t lara_clipboard_store_snapshot(uint64_t items, int64_t expectedChangeCount)
{
    int pid = remote_call_current_pid();
    uint64_t gen = ch_remote_call_current_process_generation();
    uint64_t token = 0;
    for (;;) {
        int slot = -1;
        uint64_t stale = 0;
        pthread_mutex_lock(&gLaraClipboardSnapLock);
        for (int i = 0; i < LARA_CLIPBOARD_SNAPSHOT_CAP; i++) {
            if (!gLaraClipboardSnaps[i].active) { slot = i; break; }
        }
        if (slot < 0) {
            // Reuse slot 0. Release its retained pointer only when it still
            // belongs to the current live process generation; stale pointers
            // from a dead process must never be messaged.
            LaraClipboardSnapshot *old = &gLaraClipboardSnaps[0];
            if (old->items && old->pid == pid && old->gen == gen) {
                stale = old->items;
            }
            memset(old, 0, sizeof(*old));
            slot = 0;
            pthread_mutex_unlock(&gLaraClipboardSnapLock);
            if (stale) r_release(stale);
            pthread_mutex_lock(&gLaraClipboardSnapLock);
            // Another thread may have taken slot 0 while we released; retry.
            if (gLaraClipboardSnaps[slot].active) {
                pthread_mutex_unlock(&gLaraClipboardSnapLock);
                continue;
            }
        }
        token = gLaraClipboardNextToken++;
        if (token == 0) token = gLaraClipboardNextToken++;
        gLaraClipboardSnaps[slot].token = token;
        gLaraClipboardSnaps[slot].pid = pid;
        gLaraClipboardSnaps[slot].gen = gen;
        gLaraClipboardSnaps[slot].items = items;
        gLaraClipboardSnaps[slot].expectedChangeCount = expectedChangeCount;
        gLaraClipboardSnaps[slot].active = true;
        pthread_mutex_unlock(&gLaraClipboardSnapLock);
        return token;
    }
}

static bool lara_clipboard_take_snapshot(uint64_t token, LaraClipboardSnapshot *out,
                                         NSString **error)
{
    if (error) *error = nil;
    if (token == 0) {
        if (error) *error = @"clipboard snapshot token is missing";
        return false;
    }
    int pid = remote_call_current_pid();
    uint64_t gen = ch_remote_call_current_process_generation();
    pthread_mutex_lock(&gLaraClipboardSnapLock);
    for (int i = 0; i < LARA_CLIPBOARD_SNAPSHOT_CAP; i++) {
        LaraClipboardSnapshot *snap = &gLaraClipboardSnaps[i];
        if (!snap->active || snap->token != token) continue;
        LaraClipboardSnapshot copy = *snap;
        memset(snap, 0, sizeof(*snap));
        pthread_mutex_unlock(&gLaraClipboardSnapLock);
        if (copy.pid != pid || copy.gen != gen) {
            // The session/process changed; the retained pointer belongs to a
            // dead process and must not be messaged. Drop it without release.
            if (error) *error = @"clipboard snapshot belongs to an expired SpringBoard session";
            return false;
        }
        if (out) *out = copy;
        return true;
    }
    pthread_mutex_unlock(&gLaraClipboardSnapLock);
    if (error) *error = @"clipboard snapshot token unknown or already consumed";
    return false;
}

NSString *lara_sb_clipboard_replace_begin_json(NSString *text)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    uint64_t cls = r_class("UIPasteboard");
    uint64_t pb = (r_is_objc_ptr(cls) && r_responds_main(cls, "generalPasteboard"))
        ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(pb) || !r_responds_main(pb, "items") || !r_responds_main(pb, "setString:")) {
        out[@"error"] = @"SpringBoard UIPasteboard unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    int64_t before = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    if (!r_last_main_ok()) {
        out[@"error"] = @"pasteboard initial changeCount query failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t previous = r_msg2_main_retained(pb, "items");
    if (!r_last_main_ok() || !r_is_objc_ptr(previous)) {
        if (r_is_objc_ptr(previous)) r_release(previous);
        out[@"error"] = @"SpringBoard clipboard items snapshot unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    NSInteger ignored = 0;
    NSDictionary *setState = lara_support_pasteboard_state(text, &ignored);
    if (![setState[@"ok"] boolValue]) {
        if (r_is_objc_ptr(previous)) r_release(previous);
        out[@"error"] = setState[@"error"] ?: @"pasteboard write failed";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    int64_t expected = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
    if (!r_last_main_ok() || expected <= 0) {
        if (r_is_objc_ptr(previous)) r_release(previous);
        out[@"error"] = @"pasteboard changeCount query failed after write";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t token = lara_clipboard_store_snapshot(previous, expected);
    if (token == 0) {
        if (r_is_objc_ptr(previous)) r_release(previous);
        out[@"error"] = @"could not store clipboard snapshot";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    out[@"ok"] = @YES;
    out[@"snapshotToken"] = [NSString stringWithFormat:@"%llu", (unsigned long long)token];
    out[@"expectedChangeCount"] = @(expected);
    out[@"previousChangeCount"] = @(before);
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_clipboard_replace_restore_json(uint64_t snapshotToken,
                                                 int64_t expectedChangeCount)
{
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSString *tokenError = nil;
    LaraClipboardSnapshot snap;
    memset(&snap, 0, sizeof(snap));
    bool haveSnap = lara_clipboard_take_snapshot(snapshotToken, &snap, &tokenError);
    uint64_t previousItems = haveSnap ? snap.items : 0;
    bool restored = false;
    NSString *error = tokenError;
    if (haveSnap) {
        uint64_t cls = r_class("UIPasteboard");
        uint64_t pb = (r_is_objc_ptr(cls) && r_responds_main(cls, "generalPasteboard"))
            ? r_msg2_main(cls, "generalPasteboard", 0, 0, 0, 0) : 0;
        int64_t current = 0;
        bool currentOK = false;
        if (r_is_objc_ptr(pb)) {
            current = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
            currentOK = r_last_main_ok();
        }
        int64_t expected = expectedChangeCount != 0 ? expectedChangeCount : snap.expectedChangeCount;
        if (!r_is_objc_ptr(pb) || !r_responds_main(pb, "setItems:") || !r_last_main_ok()) {
            error = @"SpringBoard UIPasteboard setItems: unavailable";
        } else if (!currentOK || expected <= 0) {
            error = @"clipboard state could not be verified before restore";
        } else if (current != expected) {
            error = @"clipboard changed by another writer; previous clipboard not restored";
        } else if (!r_is_objc_ptr(previousItems)) {
            error = @"previous clipboard snapshot unavailable";
        } else {
            r_msg2_main(pb, "setItems:", previousItems, 0, 0, 0);
            restored = r_last_main_ok();
            if (!restored) {
                error = @"setItems: dispatch failed";
            } else {
                int64_t afterRestore = (int64_t)r_msg2_main(pb, "changeCount", 0, 0, 0, 0);
                if (!r_last_main_ok() || afterRestore == current) {
                    restored = false;
                    error = @"clipboard restore could not be verified";
                }
            }
        }
        if (r_is_objc_ptr(previousItems)) r_release(previousItems);
    } else if (!error) {
        error = @"clipboard snapshot unavailable";
    }
    out[@"ok"] = @(restored);
    out[@"restored"] = @(restored);
    if (error) out[@"error"] = error;
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_clipboard_replace_abort_json(uint64_t snapshotToken)
{
    NSString *tokenError = nil;
    LaraClipboardSnapshot snap;
    memset(&snap, 0, sizeof(snap));
    bool haveSnap = lara_clipboard_take_snapshot(snapshotToken, &snap, &tokenError);
    if (haveSnap && snap.items) {
        if (!ch_remote_is_quiesced() && !ch_remote_session_is_broken()) {
            r_release(snap.items);
        }
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"ok"] = @(haveSnap);
    if (tokenError) out[@"error"] = tokenError;
    return lara_support_json(out);
}

NSDictionary *lara_support_workspace(void)
{
    uint64_t cls = r_class("LSApplicationWorkspace");
    if (!r_is_objc_ptr(cls) || !r_responds_main(cls, "defaultWorkspace")) {
        return @{ @"error": @"LSApplicationWorkspace unavailable in SpringBoard" };
    }
    uint64_t ws = r_msg2_main_retained(cls, "defaultWorkspace");
    if (!r_is_objc_ptr(ws)) {
        return @{ @"error": r_last_main_ok() ? @"LSApplicationWorkspace defaultWorkspace returned nil"
                                             : @"LSApplicationWorkspace defaultWorkspace query failed" };
    }
    return @{ @"ws": @(ws) };   // +1 retained; caller releases
}

NSString *lara_sb_open_app_json(NSString *bundleId)
{
    if (!bundleId.length) return lara_support_error(@"bundleId is empty");
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    NSDictionary *wsInfo = lara_support_workspace();
    uint64_t wsRaw = [wsInfo[@"ws"] unsignedLongLongValue];
    uint64_t ws = r_is_objc_ptr(wsRaw) ? wsRaw : 0;
    if (!ws) {
        out[@"error"] = wsInfo[@"error"] ?: @"LSApplicationWorkspace unavailable";
    } else if (!r_responds_main(ws, "openApplicationWithBundleID:")) {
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
    if (ws) r_release(ws);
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
    out[@"provider"] = kLaraUISupportProvider;
    NSDictionary *wsInfo = lara_support_workspace();
    uint64_t wsRaw = [wsInfo[@"ws"] unsignedLongLongValue];
    uint64_t ws = r_is_objc_ptr(wsRaw) ? wsRaw : 0;
    if (!ws) {
        out[@"error"] = wsInfo[@"error"] ?: @"LSApplicationWorkspace unavailable";
        ch_remote_end_operation();
        return lara_support_json(out);
    }
    uint64_t ns = r_nsstr_retained(url.UTF8String);
    uint64_t urlCls = r_class("NSURL");
    uint64_t nsURL = 0;
    if (!r_is_objc_ptr(ns) || !r_is_objc_ptr(urlCls) || !r_responds_main(urlCls, "URLWithString:")) {
        out[@"error"] = @"NSURL URLWithString unavailable";
    } else {
        uint64_t rawURL = r_msg2_main(urlCls, "URLWithString:", ns, 0, 0, 0);
        if (r_is_objc_ptr(rawURL)) {
            nsURL = lara_support_retain_checked(rawURL);
            if (!r_is_objc_ptr(nsURL)) {
                out[@"error"] = @"NSURL URLWithString result could not be retained safely";
            }
        } else {
            out[@"error"] = r_last_main_ok() ? @"NSURL URLWithString returned nil"
                                             : @"NSURL URLWithString dispatch failed";
        }
    }
    if (r_is_objc_ptr(ns)) r_release(ns);
    if (!out[@"error"]) {
        bool opened = false;
        if (r_responds_main(ws, "openURL:withOptions:")) {
            uint64_t dictCls = r_class("NSDictionary");
            uint64_t options = (r_is_objc_ptr(dictCls) && r_responds_main(dictCls, "dictionary"))
                ? r_msg2_main_retained(dictCls, "dictionary") : 0;
            uint64_t ok = r_msg2_main(ws, "openURL:withOptions:", nsURL, options, 0, 0);
            opened = (ok != 0 && r_last_main_ok());
            if (r_is_objc_ptr(options)) r_release(options);
        }
        if (!opened && r_responds_main(ws, "openURL:")) {
            uint64_t ok2 = r_msg2_main(ws, "openURL:", nsURL, 0, 0, 0);
            opened = (ok2 != 0 && r_last_main_ok());
        }
        if (opened) out[@"ok"] = @YES;
        else out[@"error"] = @"SpringBoard openURL returned NO or is unavailable";
    }
    if (r_is_objc_ptr(nsURL)) r_release(nsURL);
    if (ws) r_release(ws);
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_set_idle_timer_json(BOOL disabled, BOOL allowDraining)
{
    if (disabled && allowDraining) {
        // Only the teardown restore path may call this while draining.
        return lara_support_error(@"invalid idle-timer drain override");
    }
    bool gated = false;
    if (disabled || !allowDraining) {
        if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
        gated = true;
    }
    if (!lara_support_has_session() || ch_remote_is_quiesced()) {
        if (gated) ch_remote_end_operation();
        return lara_support_error(@"no live SpringBoard RemoteCall session");
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = kLaraUISupportProvider;
    out[@"requested"] = @(disabled != NO);
    uint64_t cls = r_class("UIApplication");
    uint64_t app = r_is_objc_ptr(cls) ? r_msg2_main(cls, "sharedApplication", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(app) || !r_responds_main(app, "setIdleTimerDisabled:") ||
        !r_responds_main(app, "isIdleTimerDisabled")) {
        out[@"ok"] = @NO;
        out[@"error"] = @"UIApplication idleTimer selectors unavailable in SpringBoard";
        if (gated) ch_remote_end_operation();
        return lara_support_json(out);
    }
    bool ok = false;
    bool readBack = false;
    for (int attempt = 0; attempt < 3 && !ok; attempt++) {
        r_msg2_main(app, "setIdleTimerDisabled:", disabled ? 1 : 0, 0, 0, 0);
        bool setOK = r_last_main_ok();
        uint64_t value = r_msg2_main(app, "isIdleTimerDisabled", 0, 0, 0, 0);
        bool readOK = r_last_main_ok();
        readBack = readOK && (value != 0);
        ok = setOK && readOK && (readBack == (disabled != NO));
        if (!ok && attempt < 2) usleep(40 * 1000);
    }
    out[@"ok"] = @(ok);
    out[@"readBack"] = @(readBack);
    if (!ok) {
        out[@"error"] = [NSString stringWithFormat:@"SpringBoard idleTimer readback=%d requested=%d",
                         readBack ? 1 : 0, disabled ? 1 : 0];
    }
    if (gated) ch_remote_end_operation();
    return lara_support_json(out);
}

// ---------------------------------------------------------------------------
// SpringBoard HID injection (no executable memory)
//
// The former SpringBoard fallback executed a hand-written ARM64 call stub from
// an anonymous mmap page. iOS 27 refuses to execute anonymous pages in
// SpringBoard (KERN_PROTECTION_FAILURE), and MAP_JIT is denied. Instead, the
// two HID constructors that take mixed integer/double arguments are invoked
// through a normal NSInvocation: a uniquely named method is added at runtime
// to the default CFAllocator's class with the constructor as its IMP. NSInvocation
// lays out the arguments (including d0-d4 and stack slots) using the normal
// Objective-C calling convention, so no executable payload is needed. Because
// self/_cmd occupy x0/x1, the allocator is the target object and x1 is not a
// useful timestamp; IOHIDEventSetTimeStamp() fixes the timestamp afterwards.
// Keyboard/consumer events use only integer registers and are called directly.
// ---------------------------------------------------------------------------

static pthread_mutex_t gLaraSBHIDLock = PTHREAD_MUTEX_INITIALIZER;
static int gLaraHIDPid = 0;
static uint64_t gLaraHIDGen = 0;
static NSMutableDictionary<NSString *, NSNumber *> *gLaraHIDSyms = nil;
static uint64_t gLaraHIDClient = 0;
static uint64_t gLaraHIDAllocator = 0;
static uint64_t gLaraHIDScratch = 0;
static uint64_t gLaraHIDRetBuf = 0;
static uint64_t gLaraHIDInvDigitizer = 0;
static uint64_t gLaraHIDInvFinger = 0;
static BOOL gLaraHIDTouchReady = NO;
static uint64_t gLaraHIDSigDigitizer = 0;
static uint64_t gLaraHIDSigFinger = 0;
static uint64_t gLaraHIDSelSetArg = 0;
static uint64_t gLaraHIDSelInvoke = 0;
static uint64_t gLaraHIDSelGetRet = 0;
static uint64_t gLaraHIDSelSetTarget = 0;
static uint64_t gLaraHIDSelSetSelector = 0;
static uint64_t gLaraHIDSelRetain = 0;
static uint64_t gLaraHIDSelDigitizerPlaceholder = 0;
static uint64_t gLaraHIDSelFingerPlaceholder = 0;

static uint64_t lara_sb_call_addr_locked(uint64_t fn, const char *name,
                                         uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                         uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {
    if (!fn) return 0;
    return do_remote_call_stable_addr(LARA_SB_TIMEOUT, fn, name ?: "springboard",
                                      a0, a1, a2, a3, a4, a5, a6, a7);
}

static void lara_sb_reset_hid_state_locked(void) {
    int pid = remote_call_current_pid();
    uint64_t gen = ch_remote_call_current_process_generation();
    if (pid == gLaraHIDPid && gen == gLaraHIDGen && gen != 0 && gLaraHIDSyms) return;
    gLaraHIDPid = pid;
    gLaraHIDGen = gen;
    gLaraHIDSyms = [NSMutableDictionary dictionary];
    gLaraHIDClient = 0;
    gLaraHIDAllocator = 0;
    gLaraHIDScratch = 0;
    gLaraHIDRetBuf = 0;
    gLaraHIDInvDigitizer = 0;
    gLaraHIDInvFinger = 0;
    gLaraHIDTouchReady = NO;
    gLaraHIDSigDigitizer = 0;
    gLaraHIDSigFinger = 0;
    gLaraHIDSelSetArg = 0;
    gLaraHIDSelInvoke = 0;
    gLaraHIDSelGetRet = 0;
    gLaraHIDSelSetTarget = 0;
    gLaraHIDSelSetSelector = 0;
    gLaraHIDSelRetain = 0;
}

static uint64_t lara_sb_hid_sym_locked(const char *name) {
    if (!name || !name[0]) return 0;
    lara_sb_reset_hid_state_locked();
    NSString *key = [NSString stringWithUTF8String:name];
    NSNumber *cached = gLaraHIDSyms[key];
    if (cached) return cached.unsignedLongLongValue;

    RemoteCall *proc = ch_remote_get_session();
    uint64_t dlsymFn = rc_target_address_for_symbol(proc, "dlsym");
    uint64_t cstr = r_alloc_str(name);
    if (!dlsymFn || !cstr) return 0;
    uint64_t addr = lara_sb_call_addr_locked(dlsymFn, "dlsym",
                                             (uint64_t)(intptr_t)RTLD_DEFAULT, cstr,
                                             0, 0, 0, 0, 0, 0);
    r_free(cstr);
    if (!addr) {
        // IOKit HID symbols live in IOKit.framework; SpringBoard normally links
        // it, but make the dependency explicit if dlsym(RTLD_DEFAULT) missed it.
        uint64_t dlopenFn = rc_target_address_for_symbol(proc, "dlopen");
        uint64_t path = r_alloc_str("/System/Library/Frameworks/IOKit.framework/IOKit");
        if (dlopenFn && path) {
            uint64_t handle = lara_sb_call_addr_locked(dlopenFn, "dlopen", path, 2, 0, 0, 0, 0, 0, 0);
            r_free(path);
            if (handle) {
                cstr = r_alloc_str(name);
                if (cstr) {
                    addr = lara_sb_call_addr_locked(dlsymFn, "dlsym", handle, cstr, 0, 0, 0, 0, 0, 0);
                    r_free(cstr);
                }
            }
        }
    }
    gLaraHIDSyms[key] = @(addr);
    return addr;
}

static BOOL lara_sb_hid_ensure_client_locked(NSString **error) {
    lara_sb_reset_hid_state_locked();
    if (gLaraHIDClient) return YES;
    uint64_t create = lara_sb_hid_sym_locked("IOHIDEventSystemClientCreate");
    uint64_t client = create
        ? lara_sb_call_addr_locked(create, "IOHIDEventSystemClientCreate", 0, 0, 0, 0, 0, 0, 0, 0)
        : 0;
    if (!client) {
        uint64_t simple = lara_sb_hid_sym_locked("IOHIDEventSystemClientCreateSimpleClient");
        if (simple) {
            client = lara_sb_call_addr_locked(simple, "IOHIDEventSystemClientCreateSimpleClient",
                                              0, 0, 0, 0, 0, 0, 0, 0);
        }
    }
    if (!client) {
        if (error) *error = @"SpringBoard could not create an IOHID event system client";
        return NO;
    }
    gLaraHIDClient = client;
    return YES;
}

static BOOL lara_sb_hid_set_arg_locked(uint64_t inv, uint64_t slot, uint64_t index,
                                       const void *bytes, size_t size) {
    if (!gLaraHIDScratch || !inv || size > 16) return NO;
    uint8_t slotBytes[16];
    memset(slotBytes, 0, sizeof(slotBytes));
    memcpy(slotBytes, bytes, size);
    if (!ch_remote_write(gLaraHIDScratch + slot * 16, slotBytes, sizeof(slotBytes))) return NO;
    r_msg(inv, gLaraHIDSelSetArg, gLaraHIDScratch + slot * 16, index, 0, 0);
    return r_last_call_ok();
}

static BOOL lara_sb_hid_setup_invocation_locked(const char *selectorName, const char *types,
                                                uint64_t imp, uint64_t allocator,
                                                uint64_t allocatorClass,
                                                uint64_t *outSel, uint64_t *outSig, uint64_t *outInv,
                                                NSString **error) {
    uint64_t addMethod = lara_sb_hid_sym_locked("class_addMethod");
    if (!addMethod) {
        if (error) *error = @"SpringBoard class_addMethod unavailable";
        return NO;
    }
    uint64_t sel = r_sel(selectorName);
    if (!sel) {
        if (error) *error = @"SpringBoard selector registration failed";
        return NO;
    }
    uint64_t typeCStr = r_alloc_str(types);
    if (!typeCStr) {
        if (error) *error = @"SpringBoard type string allocation failed";
        return NO;
    }
    uint64_t added = lara_sb_call_addr_locked(addMethod, "class_addMethod",
                                              allocatorClass, sel, imp, typeCStr,
                                              0, 0, 0, 0);
    r_free(typeCStr);
    if (!added) {
        // A previous partially-initialized attempt in the same process may
        // already have added the method. Confirm it exists before failing.
        uint64_t getMethod = lara_sb_hid_sym_locked("class_getInstanceMethod");
        uint64_t existing = getMethod
            ? lara_sb_call_addr_locked(getMethod, "class_getInstanceMethod",
                                       allocatorClass, sel, 0, 0, 0, 0, 0, 0)
            : 0;
        if (!existing) {
            if (error) *error = [NSString stringWithFormat:@"SpringBoard class_addMethod failed for %s", selectorName];
            return NO;
        }
    }

    uint64_t sigCls = r_class("NSMethodSignature");
    uint64_t invCls = r_class("NSInvocation");
    if (!r_is_objc_ptr(sigCls) || !r_is_objc_ptr(invCls)) {
        if (error) *error = @"SpringBoard NSInvocation classes unavailable";
        return NO;
    }
    uint64_t sigTypes = r_alloc_str(types);
    if (!sigTypes) {
        if (error) *error = @"SpringBoard signature types allocation failed";
        return NO;
    }
    uint64_t sig = r_msg(sigCls, r_sel("signatureWithObjCTypes:"), sigTypes, 0, 0, 0);
    r_free(sigTypes);
    if (!r_is_objc_ptr(sig)) {
        if (error) *error = [NSString stringWithFormat:@"SpringBoard NSMethodSignature failed for %s", selectorName];
        return NO;
    }
    // Keep the signature alive for the invocation's lifetime (the synthetic
    // worker thread has no draining autorelease pool).
    sig = lara_support_retain_checked(sig);
    if (!r_is_objc_ptr(sig)) {
        if (error) *error = [NSString stringWithFormat:@"SpringBoard NSMethodSignature retain failed for %s", selectorName];
        return NO;
    }
    uint64_t inv = r_msg(invCls, r_sel("invocationWithMethodSignature:"), sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) {
        r_release(sig);
        if (error) *error = [NSString stringWithFormat:@"SpringBoard NSInvocation creation failed for %s", selectorName];
        return NO;
    }
    uint64_t keptInv = lara_support_retain_checked(inv);
    if (!r_is_objc_ptr(keptInv)) {
        r_release(sig);
        if (error) *error = @"SpringBoard NSInvocation retain failed";
        return NO;
    }
    inv = keptInv;
    r_msg(inv, gLaraHIDSelSetTarget, allocator, 0, 0, 0);
    if (!r_last_call_ok()) {
        r_release(inv);
        r_release(sig);
        if (error) *error = @"SpringBoard NSInvocation setTarget failed";
        return NO;
    }
    r_msg(inv, gLaraHIDSelSetSelector, sel, 0, 0, 0);
    if (!r_last_call_ok()) {
        r_release(inv);
        r_release(sig);
        if (error) *error = @"SpringBoard NSInvocation setSelector failed";
        return NO;
    }
    *outSel = sel;
    *outSig = sig;
    *outInv = inv;
    return YES;
}

static BOOL lara_sb_hid_ensure_touch_invocations_locked(NSString **error) {
    lara_sb_reset_hid_state_locked();
    if (gLaraHIDTouchReady && gLaraHIDInvDigitizer && gLaraHIDInvFinger &&
        gLaraHIDScratch && gLaraHIDRetBuf) return YES;
    gLaraHIDTouchReady = NO;
    if (!gLaraHIDSelSetArg) gLaraHIDSelSetArg = r_sel("setArgument:atIndex:");
    if (!gLaraHIDSelInvoke) gLaraHIDSelInvoke = r_sel("invoke");
    if (!gLaraHIDSelGetRet) gLaraHIDSelGetRet = r_sel("getReturnValue:");
    if (!gLaraHIDSelSetTarget) gLaraHIDSelSetTarget = r_sel("setTarget:");
    if (!gLaraHIDSelSetSelector) gLaraHIDSelSetSelector = r_sel("setSelector:");
    if (!gLaraHIDSelRetain) gLaraHIDSelRetain = r_sel("retain");
    if (!gLaraHIDSelSetArg || !gLaraHIDSelInvoke || !gLaraHIDSelGetRet ||
        !gLaraHIDSelSetTarget || !gLaraHIDSelSetSelector || !gLaraHIDSelRetain) {
        if (error) *error = @"SpringBoard ObjC selectors unavailable";
        return NO;
    }

    uint64_t getDefault = lara_sb_hid_sym_locked("CFAllocatorGetDefault");
    uint64_t objectGetClass = lara_sb_hid_sym_locked("object_getClass");
    if (!getDefault || !objectGetClass) {
        if (error) *error = @"SpringBoard allocator/runtime symbols unavailable";
        return NO;
    }
    uint64_t allocator = lara_sb_call_addr_locked(getDefault, "CFAllocatorGetDefault",
                                                  0, 0, 0, 0, 0, 0, 0, 0);
    if (!allocator) {
        if (error) *error = @"CFAllocatorGetDefault returned NULL";
        return NO;
    }
    uint64_t cls = lara_sb_call_addr_locked(objectGetClass, "object_getClass",
                                            allocator, 0, 0, 0, 0, 0, 0, 0);
    if (!cls) {
        if (error) *error = @"object_getClass(allocator) returned NULL";
        return NO;
    }
    gLaraHIDAllocator = allocator;

    if (!gLaraHIDScratch) {
        uint64_t callocFn = lara_sb_hid_sym_locked("calloc");
        gLaraHIDScratch = callocFn
            ? lara_sb_call_addr_locked(callocFn, "calloc", 1, 16 * 13, 0, 0, 0, 0, 0, 0)
            : 0;
    }
    if (!gLaraHIDScratch) {
        if (error) *error = @"SpringBoard HID scratch allocation failed";
        return NO;
    }
    if (!gLaraHIDRetBuf) {
        uint64_t callocFn = lara_sb_hid_sym_locked("calloc");
        gLaraHIDRetBuf = callocFn
            ? lara_sb_call_addr_locked(callocFn, "calloc", 1, 8, 0, 0, 0, 0, 0, 0)
            : 0;
    }
    if (!gLaraHIDRetBuf) {
        if (error) *error = @"SpringBoard HID return-buffer allocation failed";
        return NO;
    }

    uint64_t digitizer = lara_sb_hid_sym_locked("IOHIDEventCreateDigitizerEvent");
    uint64_t finger = lara_sb_hid_sym_locked("IOHIDEventCreateDigitizerFingerEvent");
    if (!digitizer || !finger) {
        if (error) *error = @"SpringBoard digitizer HID symbols unavailable";
        return NO;
    }

    const char *digSel = "laraHIDDigitizerEvent:index:identity:eventMask:buttonMask:x:y:z:tipPressure:twist:range:touch:options:";
    // range/touch are boolean_t (32-bit int on arm64), not C++ bool/uint8_t.
    const char *digTypes = "@@:IIIIIdddddIII";
    if (!gLaraHIDInvDigitizer &&
        !lara_sb_hid_setup_invocation_locked(digSel, digTypes, digitizer, allocator, cls,
                                             &gLaraHIDSelDigitizerPlaceholder, &gLaraHIDSigDigitizer,
                                             &gLaraHIDInvDigitizer, error)) {
        return NO;
    }
    const char *fingerSel = "laraHIDFingerEvent:identity:eventMask:x:y:z:tipPressure:twist:range:touch:options:";
    const char *fingerTypes = "@@:IIIdddddIII";
    if (!gLaraHIDInvFinger &&
        !lara_sb_hid_setup_invocation_locked(fingerSel, fingerTypes, finger, allocator, cls,
                                             &gLaraHIDSelFingerPlaceholder, &gLaraHIDSigFinger,
                                             &gLaraHIDInvFinger, error)) {
        return NO;
    }
    if (!gLaraHIDInvDigitizer || !gLaraHIDInvFinger) {
        if (error) *error = @"SpringBoard HID NSInvocation setup incomplete";
        return NO;
    }

    // Fixed digitizer arguments (everything except eventMask/range/touch).
    uint32_t u32 = 0;
    double dbl = 0.0;
    u32 = 3; // kIOHIDDigitizerTransducerTypeHand
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 0, 2, &u32, sizeof(u32))) return NO;
    u32 = 0; // index
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 1, 3, &u32, sizeof(u32))) return NO;
    u32 = 0; // identity
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 2, 4, &u32, sizeof(u32))) return NO;
    u32 = 0; // buttonMask
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 4, 6, &u32, sizeof(u32))) return NO;
    for (uint64_t slot = 5; slot <= 9; slot++) {
        if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, slot, slot + 2, &dbl, sizeof(dbl))) return NO;
    }
    u32 = 0; // options
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 12, 14, &u32, sizeof(u32))) return NO;

    // Fixed finger arguments (index=0, identity=1, z=0, twist=0, options=0).
    u32 = 0;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 0, 2, &u32, sizeof(u32))) return NO;
    u32 = 1;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 1, 3, &u32, sizeof(u32))) return NO;
    dbl = 0.0;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 5, 7, &dbl, sizeof(dbl))) return NO;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 7, 9, &dbl, sizeof(dbl))) return NO;
    u32 = 0;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 10, 12, &u32, sizeof(u32))) return NO;
    gLaraHIDTouchReady = YES;
    return YES;
}

static uint64_t lara_sb_hid_invoke_get_ptr_locked(uint64_t inv, NSString **error) {
    // Run the target-side constructor invocation on the side-dispatch queue
    // rather than inside a single blocking RemoteCall on the synthetic worker.
    r_begin_side_dispatch();
    r_msg2_main(inv, "invoke", 0, 0, 0, 0);
    bool invokeOK = r_last_main_ok();
    r_end_side_dispatch();
    if (!invokeOK) {
        // The side operation may still be running on an abandoned invocation;
        // never mutate/reuse it (or the other cached invocation) afterwards.
        if (inv == gLaraHIDInvDigitizer) gLaraHIDInvDigitizer = 0;
        if (inv == gLaraHIDInvFinger) gLaraHIDInvFinger = 0;
        gLaraHIDTouchReady = NO;
        if (error) *error = @"SpringBoard NSInvocation invoke failed";
        return 0;
    }
    uint64_t zero = 0;
    if (!ch_remote_write(gLaraHIDRetBuf, &zero, sizeof(zero))) {
        if (error) *error = @"SpringBoard return-value buffer write failed";
        return 0;
    }
    r_msg(inv, gLaraHIDSelGetRet, gLaraHIDRetBuf, 0, 0, 0);
    if (!r_last_call_ok()) {
        if (error) *error = @"SpringBoard NSInvocation getReturnValue failed";
        return 0;
    }
    uint64_t ptr = 0;
    if (!ch_remote_read(gLaraHIDRetBuf, &ptr, sizeof(ptr))) {
        if (error) *error = @"SpringBoard return-value read failed";
        return 0;
    }
    return ptr;
}

static NSDictionary *lara_sb_hid_touch_phase_locked(double nx, double ny, NSInteger phase,
                                                     NSString **error) {
    if (!lara_sb_hid_ensure_client_locked(error)) return nil;
    if (!lara_sb_hid_ensure_touch_invocations_locked(error)) return nil;

    uint64_t machTime = lara_sb_hid_sym_locked("mach_absolute_time");
    uint64_t setTimestamp = lara_sb_hid_sym_locked("IOHIDEventSetTimeStamp");
    uint64_t setInt = lara_sb_hid_sym_locked("IOHIDEventSetIntegerValue");
    uint64_t append = lara_sb_hid_sym_locked("IOHIDEventAppendEvent");
    uint64_t setSender = lara_sb_hid_sym_locked("IOHIDEventSetSenderID");
    uint64_t dispatch = lara_sb_hid_sym_locked("IOHIDEventSystemClientDispatchEvent");
    uint64_t releaseFn = lara_sb_hid_sym_locked("CFRelease");
    if (!machTime || !setTimestamp || !setInt || !append || !dispatch || !releaseFn) {
        if (error) *error = @"SpringBoard IOHID helper symbols unavailable (timestamps or dispatch)";
        return nil;
    }
    uint64_t ts = lara_sb_call_addr_locked(machTime, "mach_absolute_time", 0, 0, 0, 0, 0, 0, 0, 0);

    uint32_t childMask = (phase == 1) ? 0x4u : 0x3u;
    uint32_t parentMask = (phase == 1) ? 0x4u : 0x23u;
    uint32_t range = (phase == 2) ? 0u : 1u;
    uint32_t touch = (phase == 2) ? 0u : 1u;

    // Digitizer parent event: only eventMask/range/touch change per phase.
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 3, 5, &childMask, sizeof(childMask)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 10, 12, &range, sizeof(range)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvDigitizer, 11, 13, &touch, sizeof(touch))) {
        if (error) *error = @"SpringBoard digitizer argument setup failed";
        return nil;
    }
    uint64_t parent = lara_sb_hid_invoke_get_ptr_locked(gLaraHIDInvDigitizer, error);
    if (!parent) {
        if (error && !*error) *error = @"SpringBoard IOHIDEventCreateDigitizerEvent returned NULL";
        return nil;
    }

    double tip = touch ? 1.0 : 0.0;
    if (!lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 2, 4, &childMask, sizeof(childMask)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 3, 5, &nx, sizeof(nx)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 4, 6, &ny, sizeof(ny)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 6, 8, &tip, sizeof(tip)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 8, 10, &range, sizeof(range)) ||
        !lara_sb_hid_set_arg_locked(gLaraHIDInvFinger, 9, 11, &touch, sizeof(touch))) {
        if (error) *error = @"SpringBoard finger argument setup failed";
        lara_sb_call_addr_locked(releaseFn, "CFRelease", parent, 0, 0, 0, 0, 0, 0, 0);
        return nil;
    }
    uint64_t child = lara_sb_hid_invoke_get_ptr_locked(gLaraHIDInvFinger, error);
    if (!child) {
        if (error && !*error) *error = @"SpringBoard IOHIDEventCreateDigitizerFingerEvent returned NULL";
        lara_sb_call_addr_locked(releaseFn, "CFRelease", parent, 0, 0, 0, 0, 0, 0, 0);
        return nil;
    }

    lara_sb_call_addr_locked(setTimestamp, "IOHIDEventSetTimeStamp", parent, ts, 0, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setTimestamp, "IOHIDEventSetTimeStamp", child, ts, 0, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", parent, 0x000b0019, 1, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", parent, 4, 1, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(append, "IOHIDEventAppendEvent", parent, child, 0, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", parent, 0x000b0007, parentMask, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", parent, 0x000b0008, range ? 1 : 0, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", parent, 0x000b0009, touch ? 1 : 0, 0, 0, 0, 0, 0);
    if (setSender) {
        lara_sb_call_addr_locked(setSender, "IOHIDEventSetSenderID", parent,
                                 LARA_SB_HID_DIGITIZER_SENDER_ID, 0, 0, 0, 0, 0, 0);
    }
    lara_sb_call_addr_locked(dispatch, "IOHIDEventSystemClientDispatchEvent",
                             gLaraHIDClient, parent, 0, 0, 0, 0, 0, 0);
    bool dispatchOK = r_last_call_ok();
    lara_sb_call_addr_locked(releaseFn, "CFRelease", child, 0, 0, 0, 0, 0, 0, 0);
    lara_sb_call_addr_locked(releaseFn, "CFRelease", parent, 0, 0, 0, 0, 0, 0, 0);
    if (!dispatchOK) {
        if (error && !*error) *error = @"IOHIDEventSystemClientDispatchEvent reply lost";
        return nil;
    }

    return @{
        @"ok": @YES,
        @"provider": @"springboard_rc",
        @"phase": @(phase),
        @"timestampSet": @YES,
    };
}

NSString *lara_sb_hid_touch_phase_json(double nx, double ny, NSInteger phase) {
    if (phase < 0 || phase > 2) return lara_support_error(@"invalid touch phase");
    if (!isfinite(nx) || !isfinite(ny) || nx < 0.0 || nx > 1.0 || ny < 0.0 || ny > 1.0) {
        return lara_support_error(@"touch coordinates out of range");
    }
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    pthread_mutex_lock(&gLaraSBHIDLock);
    NSString *error = nil;
    NSDictionary *result = lara_sb_hid_touch_phase_locked(nx, ny, phase, &error);
    NSMutableDictionary *out = result ? [result mutableCopy] : [NSMutableDictionary dictionary];
    if (!result) {
        out[@"error"] = error ?: @"SpringBoard HID touch dispatch failed";
        out[@"provider"] = @"springboard_rc";
    }
    pthread_mutex_unlock(&gLaraSBHIDLock);
    ch_remote_end_operation();
    return lara_support_json(out);
}

NSString *lara_sb_hid_key_event_json(uint32_t page, uint32_t usage, BOOL down, uint64_t senderID) {
    if (page == 0 || page > 0xFF || usage == 0 || usage > 0xFFFF) {
        return lara_support_error(@"invalid key page/usage");
    }
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    pthread_mutex_lock(&gLaraSBHIDLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = @"springboard_rc";
    NSString *error = nil;
    if (!lara_sb_hid_ensure_client_locked(&error)) {
        out[@"error"] = error ?: @"SpringBoard HID client unavailable";
    } else {
        uint64_t createKey = lara_sb_hid_sym_locked("IOHIDEventCreateKeyboardEvent");
        uint64_t dispatch = lara_sb_hid_sym_locked("IOHIDEventSystemClientDispatchEvent");
        uint64_t setInt = lara_sb_hid_sym_locked("IOHIDEventSetIntegerValue");
        uint64_t setSender = lara_sb_hid_sym_locked("IOHIDEventSetSenderID");
        uint64_t releaseFn = lara_sb_hid_sym_locked("CFRelease");
        uint64_t machTime = lara_sb_hid_sym_locked("mach_absolute_time");
        if (!createKey || !dispatch) {
            out[@"error"] = @"SpringBoard keyboard HID symbols unavailable";
        } else {
            uint64_t ts = machTime
                ? lara_sb_call_addr_locked(machTime, "mach_absolute_time", 0, 0, 0, 0, 0, 0, 0, 0)
                : 0;
            uint64_t ev = lara_sb_call_addr_locked(createKey, "IOHIDEventCreateKeyboardEvent",
                                                   0, ts, page, usage, down ? 1 : 0, 0, 0, 0);
            if (!ev) {
                out[@"error"] = @"SpringBoard IOHIDEventCreateKeyboardEvent returned NULL";
            } else {
                if (setInt) {
                    lara_sb_call_addr_locked(setInt, "IOHIDEventSetIntegerValue", ev, 4, 1, 0, 0, 0, 0, 0);
                }
                if (senderID != 0 && setSender) {
                    lara_sb_call_addr_locked(setSender, "IOHIDEventSetSenderID", ev, senderID, 0, 0, 0, 0, 0, 0);
                }
                lara_sb_call_addr_locked(dispatch, "IOHIDEventSystemClientDispatchEvent",
                                         gLaraHIDClient, ev, 0, 0, 0, 0, 0, 0);
                bool dispatchOK = r_last_call_ok();
                if (releaseFn) {
                    lara_sb_call_addr_locked(releaseFn, "CFRelease", ev, 0, 0, 0, 0, 0, 0, 0);
                }
                if (!dispatchOK) {
                    out[@"error"] = @"IOHIDEventSystemClientDispatchEvent reply lost";
                } else {
                    out[@"ok"] = @YES;
                    out[@"created"] = @YES;
                    out[@"senderID"] = @(senderID);
                }
            }
        }
    }
    pthread_mutex_unlock(&gLaraSBHIDLock);
    ch_remote_end_operation();
    return lara_support_json(out);
}

// ---------------------------------------------------------------------------
// Accessibility tree (AXRuntime AXElement wrapper) inside SpringBoard
//
// Foreground application UI lives in another process. SpringBoard carries the
// accessibility entitlement, so we load AXRuntime privately inside SpringBoard
// and query its AXElement wrapper over the existing RemoteCall session. The
// wrapper exposes labels, values, identifiers, traits and frames; we expose a
// flat node list from explorerElements (falling back to visibleElements or
// nativeFocusableElements) so automation can locate controls/text without
// screenshots. Best-effort and bounded: unavailable frameworks/entitlements,
// invalid elements, a broken session, or a time budget report honest errors
// instead of hanging or crashing.
//
// Threading: Accessibility/AXUIElement APIs must be called on the application's
// main thread. Running them on the hijacked RemoteCall worker thread can block
// inside AXRuntime/AX IPC and leave that worker stuck, which wedges the whole
// SpringBoard RemoteCall session until respring. Every AXElement message below
// is dispatched to SpringBoard's main thread through r_msg2_main/r_msg_main.
// ---------------------------------------------------------------------------

static pthread_mutex_t gLaraSBAXLock = PTHREAD_MUTEX_INITIALIZER;
static int gLaraAXPid = 0;
static uint64_t gLaraAXGen = 0;
static uint64_t gLaraAXElementClass = 0;
static uint64_t gLaraAXMethodMask = 0;
static int gLaraAXMethodMaskPid = 0;
static uint64_t gLaraAXMethodMaskGen = 0;
static uint64_t gLaraAXFrameInv = 0;
static uint64_t gLaraAXFrameRetBuf = 0;
static uint64_t gLaraAXCallocFn = 0;
static BOOL gLaraAXFrameReady = NO;
static uint64_t gLaraAXFrameSel = 0;
static uint64_t gLaraAXSelSetTarget = 0;
static uint64_t gLaraAXSelInvoke = 0;
static uint64_t gLaraAXSelGetReturn = 0;
static uint64_t gLaraAXSelMethodSignature = 0;

enum {
    kLaraAXMethodLabel = 1ULL << 0,
    kLaraAXMethodValue = 1ULL << 1,
    kLaraAXMethodIdentifier = 1ULL << 2,
    kLaraAXMethodHint = 1ULL << 3,
    kLaraAXMethodTraits = 1ULL << 4,
    kLaraAXMethodVisible = 1ULL << 5,
    kLaraAXMethodFocused = 1ULL << 6,
    kLaraAXMethodFrame = 1ULL << 7,
    kLaraAXMethodAccessible = 1ULL << 8,
    kLaraAXMethodValid = 1ULL << 9,
    kLaraAXMethodPlaceholder = 1ULL << 10,
    kLaraAXMethodAccessibilityPlaceholder = 1ULL << 11,
};

static const char * const kLaraAXFrameworkPaths[] = {
    "/System/Library/PrivateFrameworks/AXRuntime.framework/AXRuntime",
    "/System/Library/PrivateFrameworks/Accessibility.framework/Accessibility",
    NULL,
};

static void lara_ax_reset_state_locked(void) {
    int pid = remote_call_current_pid();
    uint64_t gen = ch_remote_call_current_process_generation();
    if (pid == gLaraAXPid && gen == gLaraAXGen && gen != 0) return;
    gLaraAXPid = pid;
    gLaraAXGen = gen;
    gLaraAXElementClass = 0;
    gLaraAXMethodMask = 0;
    gLaraAXMethodMaskPid = 0;
    gLaraAXMethodMaskGen = 0;
    gLaraAXFrameInv = 0;
    gLaraAXFrameRetBuf = 0;
    gLaraAXCallocFn = 0;
    gLaraAXFrameReady = NO;
    gLaraAXFrameSel = 0;
    gLaraAXSelSetTarget = 0;
    gLaraAXSelInvoke = 0;
    gLaraAXSelGetReturn = 0;
    gLaraAXSelMethodSignature = 0;
}

static BOOL lara_ax_main_call_ok(void) {
    return r_last_main_ok() && !ch_remote_session_is_broken();
}

// Zero-argument Objective-C message on SpringBoard's main thread. Returns NO
// when the call did not complete (as opposed to a successful zero result).
static BOOL lara_ax_call_uint_main_locked(uint64_t obj, const char *selName, uint64_t *out) {
    if (out) *out = 0;
    if (!r_is_objc_ptr(obj) || !selName) return NO;
    uint64_t v = r_msg2_main(obj, selName, 0, 0, 0, 0);
    if (!lara_ax_main_call_ok()) return NO;
    if (out) *out = v;
    return YES;
}

static uint64_t lara_ax_obj_main_retained_locked(uint64_t obj, const char *selName, BOOL *callOK) {
    if (callOK) *callOK = NO;
    if (!r_is_objc_ptr(obj) || !selName) return 0;
    uint64_t value = r_msg2_main(obj, selName, 0, 0, 0, 0);
    if (!lara_ax_main_call_ok()) return 0;
    if (!r_is_objc_ptr(value)) {
        if (callOK) *callOK = YES;   // selector completed with nil
        return 0;
    }
    uint64_t kept = lara_support_retain_checked(value);
    if (!r_is_objc_ptr(kept)) return 0;
    if (callOK) *callOK = YES;
    return kept;
}

static BOOL lara_ax_responds_main_locked(uint64_t obj, const char *selName, BOOL *responds) {
    if (responds) *responds = NO;
    if (!r_is_objc_ptr(obj) || !selName) return NO;
    BOOL result = r_responds_main(obj, selName);
    if (!lara_ax_main_call_ok()) return NO;
    if (responds) *responds = result;
    return YES;
}

static uint64_t lara_ax_dlsym_default_locked(const char *name) {
    RemoteCall *proc = ch_remote_get_session();
    uint64_t dlsymFn = rc_target_address_for_symbol(proc, "dlsym");
    uint64_t cstr = r_alloc_str(name);
    if (!dlsymFn || !cstr) return 0;
    uint64_t p = do_remote_call_stable_addr(LARA_SB_TIMEOUT, dlsymFn, "dlsym",
                                            (uint64_t)(intptr_t)RTLD_DEFAULT, cstr,
                                            0, 0, 0, 0, 0, 0);
    r_free(cstr);
    return p;
}

static uint64_t lara_ax_dlopen_locked(const char *path) {
    RemoteCall *proc = ch_remote_get_session();
    uint64_t dlopenFn = rc_target_address_for_symbol(proc, "dlopen");
    uint64_t cstr = r_alloc_str(path);
    if (!dlopenFn || !cstr) return 0;
    uint64_t h = do_remote_call_stable_addr(LARA_SB_TIMEOUT, dlopenFn, "dlopen",
                                            cstr, 2, 0, 0, 0, 0, 0, 0);
    r_free(cstr);
    return h;
}

static uint64_t lara_ax_class_locked(const char *name) {
    if (!name || !name[0]) return 0;
    if (strcmp(name, "AXElement") == 0 && gLaraAXElementClass) {
        int pid = remote_call_current_pid();
        uint64_t gen = ch_remote_call_current_process_generation();
        if (gen != 0 && pid == gLaraAXPid && gen == gLaraAXGen) return gLaraAXElementClass;
    }
    uint64_t objcGetClass = lara_ax_dlsym_default_locked("objc_getClass");
    uint64_t cstr = r_alloc_str(name);
    if (!objcGetClass || !cstr) return 0;
    uint64_t cls = do_remote_call_stable_addr(LARA_SB_TIMEOUT, objcGetClass, "objc_getClass",
                                              cstr, 0, 0, 0, 0, 0, 0, 0);
    r_free(cstr);
    if (strcmp(name, "AXElement") == 0 && cls) {
        gLaraAXElementClass = cls;
    }
    return cls;
}

static NSString * _Nullable lara_ax_read_nsstring_main_locked(uint64_t nsstr, size_t maxLen) {
    if (!r_is_objc_ptr(nsstr)) return nil;
    const char *selName = NULL;
    BOOL responds = NO;
    if (!lara_ax_responds_main_locked(nsstr, "UTF8String", &responds)) return nil;
    if (responds) {
        selName = "UTF8String";
    } else {
        if (!lara_ax_responds_main_locked(nsstr, "stringValue", &responds)) return nil;
        if (responds) selName = "stringValue";
    }
    if (!selName) return nil;
    uint64_t sel = r_sel(selName);
    if (!sel) return nil;
    uint64_t cstr = r_msg_main(nsstr, sel, 0, 0, 0, 0);
    if (!lara_ax_main_call_ok() || !cstr) return nil;
    char buf[1024];
    size_t cap = maxLen > 0 ? maxLen : sizeof(buf);
    if (cap > sizeof(buf)) cap = sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (!lara_support_read_cstr(cstr, buf, cap)) return nil;
    return [NSString stringWithUTF8String:buf];
}

static NSString * _Nullable lara_ax_string_sel_main_locked(uint64_t obj, const char *selName,
                                                           size_t maxLen, BOOL *callOK) {
    if (callOK) *callOK = NO;
    if (!r_is_objc_ptr(obj) || !selName) return nil;
    BOOL ok = NO;
    uint64_t s = lara_ax_obj_main_retained_locked(obj, selName, &ok);
    if (!ok) return nil;
    if (!r_is_objc_ptr(s)) {
        if (callOK) *callOK = YES;   // valid nil string
        return nil;
    }
    NSString *out = lara_ax_read_nsstring_main_locked(s, maxLen);
    BOOL readOK = lara_ax_main_call_ok();
    r_release(s);
    if (!readOK) return nil;
    if (callOK) *callOK = YES;
    return out;
}

static BOOL lara_ax_method_mask_locked(uint64_t element, uint64_t *outMask) {
    if (outMask) *outMask = 0;
    if (!outMask) return NO;
    if (gLaraAXMethodMask && gLaraAXMethodMaskPid == gLaraAXPid &&
        gLaraAXMethodMaskGen == gLaraAXGen) {
        *outMask = gLaraAXMethodMask;
        return YES;
    }
    lara_ax_reset_state_locked();
    if (!r_is_objc_ptr(element)) return NO;
    const char *selectors[] = {
        "label", "value", "identifier", "hint", "traits", "isVisible",
        "isNativeFocused", "frame", "isAccessibleElement", "isValid",
        "placeholderValue", "accessibilityPlaceholderValue", NULL
    };
    uint64_t mask = 0;
    for (int i = 0; selectors[i]; i++) {
        BOOL responds = NO;
        if (!lara_ax_responds_main_locked(element, selectors[i], &responds)) return NO;
        if (responds) mask |= (1ULL << i);
    }
    gLaraAXMethodMask = mask;
    gLaraAXMethodMaskPid = gLaraAXPid;
    gLaraAXMethodMaskGen = gLaraAXGen;
    *outMask = mask;
    return YES;
}

static BOOL lara_ax_ensure_frame_invocation_locked(uint64_t element) {
    if (gLaraAXFrameReady && gLaraAXFrameInv && gLaraAXFrameRetBuf) return YES;
    if (!r_is_objc_ptr(element)) return NO;
    if (!gLaraAXSelSetTarget) gLaraAXSelSetTarget = r_sel("setTarget:");
    if (!gLaraAXSelInvoke) gLaraAXSelInvoke = r_sel("invoke");
    if (!gLaraAXSelGetReturn) gLaraAXSelGetReturn = r_sel("getReturnValue:");
    if (!gLaraAXSelMethodSignature) gLaraAXSelMethodSignature = r_sel("methodSignatureForSelector:");
    if (!gLaraAXFrameSel) gLaraAXFrameSel = r_sel("frame");
    if (!gLaraAXSelSetTarget || !gLaraAXSelInvoke || !gLaraAXSelGetReturn ||
        !gLaraAXSelMethodSignature || !gLaraAXFrameSel) {
        return NO;
    }
    if (!gLaraAXFrameRetBuf) {
        uint64_t callocFn = gLaraAXCallocFn ? gLaraAXCallocFn : lara_ax_dlsym_default_locked("calloc");
        if (!callocFn) return NO;
        gLaraAXFrameRetBuf = do_remote_call_stable_addr(LARA_SB_TIMEOUT, callocFn, "calloc",
                                                        1, 32, 0, 0, 0, 0, 0, 0);
        if (!gLaraAXFrameRetBuf) return NO;
    }
    uint64_t invCls = r_class("NSInvocation");
    if (!r_is_objc_ptr(invCls)) return NO;
    uint64_t sig = r_msg_main(element, gLaraAXSelMethodSignature, gLaraAXFrameSel, 0, 0, 0);
    if (!r_last_main_ok() || !r_is_objc_ptr(sig)) return NO;
    sig = lara_support_retain_checked(sig);
    if (!r_is_objc_ptr(sig)) return NO;
    uint64_t inv = r_msg(invCls, r_sel("invocationWithMethodSignature:"), sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) {
        r_release(sig);
        return NO;
    }
    uint64_t keptInv = lara_support_retain_checked(inv);
    if (!r_is_objc_ptr(keptInv)) {
        r_release(sig);
        return NO;
    }
    inv = keptInv;
    r_msg(inv, r_sel("setSelector:"), gLaraAXFrameSel, 0, 0, 0);
    if (!r_last_call_ok()) {
        r_release(inv);
        r_release(sig);
        return NO;
    }
    r_release(sig);
    gLaraAXFrameInv = inv;
    gLaraAXFrameReady = YES;
    return YES;
}

static BOOL lara_ax_frame_locked(uint64_t element, double rect[4]) {
    if (!rect || !r_is_objc_ptr(element)) return NO;
    if (!gLaraAXFrameReady && !lara_ax_ensure_frame_invocation_locked(element)) return NO;
    r_msg(gLaraAXFrameInv, gLaraAXSelSetTarget, element, 0, 0, 0);
    if (!r_last_call_ok()) return NO;
    if (!gLaraAXSelInvoke) return NO;
    // -invoke runs through the current side-dispatch queue together with the
    // rest of the AX work, so a slow AX call cannot block SpringBoard's main
    // thread or the RemoteCall synthetic worker.
    r_msg_main(gLaraAXFrameInv, gLaraAXSelInvoke, 0, 0, 0, 0);
    if (!r_last_main_ok() || ch_remote_session_is_broken()) {
        // The side-queue operation may still be running on this invocation.
        // The caller still holds the item here; retain it once (and leak that
        // reference) so the abandoned operation cannot message a freed target.
        r_msg(element, r_sel("retain"), 0, 0, 0, 0);
        gLaraAXFrameInv = 0;
        gLaraAXFrameReady = NO;
        return NO;
    }
    r_msg(gLaraAXFrameInv, gLaraAXSelGetReturn, gLaraAXFrameRetBuf, 0, 0, 0);
    if (!r_last_call_ok()) return NO;
    if (!ch_remote_read(gLaraAXFrameRetBuf, rect, 32)) return NO;
    for (int i = 0; i < 4; i++) {
        if (!isfinite(rect[i])) return NO;
    }
    return YES;
}

static const char *lara_ax_role_for_traits(uint64_t traits, BOOL hasTextEntry) {
    if (hasTextEntry || (traits & 0x40000ULL)) {
        if (traits & 0x1000000ULL) return "AXSecureTextField";
        if (traits & 0x400ULL) return "AXSearchField";
        if (traits & 0x800000000000ULL) return "AXTextArea";
        return "AXTextField";
    }
    if (traits & 0x1ULL) return "AXButton";
    if (traits & 0x2ULL) return "AXLink";
    if (traits & 0x40ULL) return "AXStaticText";
    if (traits & 0x4ULL) return "AXImage";
    if (traits & 0x80000ULL) return "AXPicker";
    if (traits & 0x10000ULL) return "AXHeading";
    if (traits & 0x200000ULL) return "AXTextField";
    if (traits & 0x200000000ULL) return "AXScrollArea";
    if (traits & 0x1000ULL) return "AXAdjustable";
    return "AXElement";
}

static NSDictionary * _Nullable lara_ax_node_for_element_locked(uint64_t element,
                                                                uint64_t mask,
                                                                BOOL includeInvisible,
                                                                uint64_t deadlineNs,
                                                                BOOL *timedOut,
                                                                BOOL *callFailed) {
    if (timedOut) *timedOut = NO;
    if (callFailed) *callFailed = NO;
    if (!r_is_objc_ptr(element)) return nil;
#define LARA_AX_BUDGET_EXPIRED() \
    (deadlineNs != 0 && clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) > deadlineNs)
#define LARA_AX_FAIL_CALL() do { if (callFailed) *callFailed = YES; return nil; } while (0)
    if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
    if (mask & kLaraAXMethodValid) {
        uint64_t valid = 0;
        if (!lara_ax_call_uint_main_locked(element, "isValid", &valid)) LARA_AX_FAIL_CALL();
        if (!valid) return nil;
    }
    if (mask & kLaraAXMethodAccessible) {
        uint64_t accessible = 0;
        if (!lara_ax_call_uint_main_locked(element, "isAccessibleElement", &accessible)) LARA_AX_FAIL_CALL();
        if (!accessible) return nil;
    }
    BOOL visible = YES;
    if (mask & kLaraAXMethodVisible) {
        uint64_t visibleValue = 0;
        if (!lara_ax_call_uint_main_locked(element, "isVisible", &visibleValue)) LARA_AX_FAIL_CALL();
        visible = visibleValue != 0;
    }
    if (!includeInvisible && !visible) return nil;
    if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }

    uint64_t traits = 0;
    if (mask & kLaraAXMethodTraits) {
        if (!lara_ax_call_uint_main_locked(element, "traits", &traits)) LARA_AX_FAIL_CALL();
    }
    BOOL hasTextEntry = (traits & 0x40000ULL) != 0;

    NSString *label = nil;
    if (mask & kLaraAXMethodLabel) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        label = lara_ax_string_sel_main_locked(element, "label", 512, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    NSString *value = nil;
    if (mask & kLaraAXMethodValue) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        value = lara_ax_string_sel_main_locked(element, "value", 1024, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    NSString *identifier = nil;
    if (mask & kLaraAXMethodIdentifier) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        identifier = lara_ax_string_sel_main_locked(element, "identifier", 128, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    NSString *hint = nil;
    if ((mask & kLaraAXMethodHint) && (hasTextEntry || label.length == 0)) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        hint = lara_ax_string_sel_main_locked(element, "hint", 256, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }

    NSMutableDictionary *node = [NSMutableDictionary dictionary];
    node[@"role"] = @(lara_ax_role_for_traits(traits, hasTextEntry));
    if (label.length) node[@"label"] = label;
    if (value.length) node[@"value"] = value;
    if (identifier.length) node[@"identifier"] = identifier;
    if (hint.length) node[@"hint"] = hint;
    NSString *placeholder = nil;
    if (mask & kLaraAXMethodPlaceholder) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        placeholder = lara_ax_string_sel_main_locked(element, "placeholderValue", 512, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    if (!placeholder.length && (mask & kLaraAXMethodAccessibilityPlaceholder)) {
        if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
        BOOL callOK = NO;
        placeholder = lara_ax_string_sel_main_locked(element, "accessibilityPlaceholderValue", 512, &callOK);
        if (!callOK) LARA_AX_FAIL_CALL();
    }
    if (placeholder.length) node[@"placeholder"] = placeholder;
    node[@"enabled"] = ((traits & 0x100ULL) == 0) ? @YES : @NO;
    node[@"selected"] = ((traits & 0x8ULL) != 0) ? @YES : @NO;
    node[@"visible"] = visible ? @YES : @NO;
    uint64_t focused = 0;
    if (mask & kLaraAXMethodFocused) {
        if (!lara_ax_call_uint_main_locked(element, "isNativeFocused", &focused)) LARA_AX_FAIL_CALL();
    }
    node[@"focused"] = (focused != 0) ? @YES : @NO;
    if (hasTextEntry || (traits & 0x1000000ULL)) {
        node[@"textEntry"] = @YES;
        if (traits & 0x1000000ULL) node[@"secure"] = @YES;
    }

    double rect[4] = {0, 0, 0, 0};
    if ((mask & kLaraAXMethodFrame) && !LARA_AX_BUDGET_EXPIRED()) {
        BOOL frameOK = lara_ax_frame_locked(element, rect);
        if (ch_remote_session_is_broken()) LARA_AX_FAIL_CALL();
        if (frameOK) {
            node[@"frame"] = @{
                @"x": @(rect[0]), @"y": @(rect[1]),
                @"width": @(rect[2]), @"height": @(rect[3]),
            };
        }
    }
    if (LARA_AX_BUDGET_EXPIRED()) { if (timedOut) *timedOut = YES; return nil; }
#undef LARA_AX_FAIL_CALL
#undef LARA_AX_BUDGET_EXPIRED
    return node;
}

static uint64_t lara_ax_load_framework_locked(NSString **error) {
    lara_ax_reset_state_locked();
    uint64_t cls = lara_ax_class_locked("AXElement");
    if (!cls) {
        for (int i = 0; kLaraAXFrameworkPaths[i]; i++) {
            (void)lara_ax_dlopen_locked(kLaraAXFrameworkPaths[i]);
            cls = lara_ax_class_locked("AXElement");
            if (cls) break;
        }
    }
    if (!cls) {
        if (error) *error = @"AXRuntime AXElement class unavailable in SpringBoard (dlopen failed)";
        return 0;
    }
    BOOL responds = NO;
    if (!lara_ax_responds_main_locked(cls, "primaryApp", &responds)) {
        if (error) *error = ch_remote_session_is_broken()
            ? @"SpringBoard RemoteCall session broke while checking AXElement"
            : @"AXElement selector check failed in SpringBoard";
        return 0;
    }
    if (!responds) {
        if (error) *error = @"AXElement +primaryApp unavailable";
        return 0;
    }
    return cls;
}

static NSDictionary *lara_ax_probe_locked(NSString **error) {
    uint64_t cls = lara_ax_load_framework_locked(error);
    if (!cls) return nil;
    BOOL appOK = NO;
    uint64_t app = lara_ax_obj_main_retained_locked(cls, "primaryApp", &appOK);
    if (!appOK) {
        if (error) *error = @"AXElement +primaryApp call failed in SpringBoard";
        return nil;
    }
    if (!r_is_objc_ptr(app)) {
        if (error) *error = @"AXElement +primaryApp returned nil";
        return nil;
    }
    const char *required[] = {"explorerElements", "visibleElements", "label", "value", "frame", NULL};
    for (int i = 0; required[i]; i++) {
        BOOL responds = NO;
        if (!lara_ax_responds_main_locked(app, required[i], &responds)) {
            r_release(app);
            if (error) *error = [NSString stringWithFormat:@"AXElement selector check failed for %s", required[i]];
            return nil;
        }
        if (!responds) {
            r_release(app);
            if (error) *error = [NSString stringWithFormat:@"AXElement selector %s unavailable", required[i]];
            return nil;
        }
    }
    r_release(app);
    return @{ @"available": @YES, @"provider": @"springboard_rc_ax" };
}

NSString *lara_ui_accessibility_probe_json(void) {
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    pthread_mutex_lock(&gLaraSBAXLock);
    r_begin_side_dispatch();
    NSString *error = nil;
    NSDictionary *probe = lara_ax_probe_locked(&error);
    NSMutableDictionary *out = probe ? [probe mutableCopy] : [NSMutableDictionary dictionary];
    if (!probe) {
        out[@"available"] = @NO;
        out[@"provider"] = @"springboard_rc_ax";
        out[@"error"] = error ?: @"accessibility unavailable";
        if (ch_remote_session_is_broken()) out[@"sessionBroken"] = @YES;
    }
    r_end_side_dispatch();
    pthread_mutex_unlock(&gLaraSBAXLock);
    ch_remote_end_operation();
    return lara_support_json(out);
}

static NSString *lara_ui_accessibility_tree_locked(NSInteger maxDepth, NSInteger maxNodes,
                                                   BOOL includeInvisible) {
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"provider"] = @"springboard_rc_ax";
    out[@"maxDepth"] = @(maxDepth);
    out[@"maxNodes"] = @(maxNodes);
    out[@"includeInvisible"] = @(includeInvisible);
    out[@"depthMode"] = @"flat";
    out[@"depthNote"] = @"AXElement explorerElements is a flat list; every node is depth 1";
    out[@"nodes"] = @[];
    out[@"truncated"] = @NO;

    const uint64_t started = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    const uint64_t budgetNs = 5ULL * 1000ULL * 1000ULL * 1000ULL;
    const uint64_t deadlineNs = started + budgetNs;

    NSString *error = nil;
    uint64_t cls = lara_ax_load_framework_locked(&error);
    if (!cls) {
        out[@"available"] = @NO;
        out[@"error"] = error ?: @"accessibility unavailable";
        if (ch_remote_session_is_broken()) out[@"sessionBroken"] = @YES;
        return lara_support_json(out);
    }
    BOOL appOK = NO;
    uint64_t app = lara_ax_obj_main_retained_locked(cls, "primaryApp", &appOK);
    if (!appOK || !r_is_objc_ptr(app)) {
        out[@"available"] = @NO;
        out[@"error"] = appOK ? @"AXElement primaryApp returned nil"
                              : @"AXElement primaryApp call failed in SpringBoard";
        if (ch_remote_session_is_broken()) out[@"sessionBroken"] = @YES;
        return lara_support_json(out);
    }

    BOOL callOK = NO;
    NSString *appLabel = lara_ax_string_sel_main_locked(app, "label", 256, &callOK);
    if (!callOK) {
        out[@"available"] = @NO;
        out[@"error"] = @"AXElement application label query failed in SpringBoard";
        if (ch_remote_session_is_broken()) out[@"sessionBroken"] = @YES;
        r_release(app);
        return lara_support_json(out);
    }
    uint64_t appPidValue = 0;
    if (lara_ax_call_uint_main_locked(app, "pid", &appPidValue)) {
        int appPid = (int)appPidValue;
        if (appPid > 0) out[@"pid"] = @(appPid);
    } else if (ch_remote_session_is_broken()) {
        out[@"available"] = @NO;
        out[@"error"] = @"AXElement application pid query failed in SpringBoard";
        out[@"sessionBroken"] = @YES;
        r_release(app);
        return lara_support_json(out);
    }
    out[@"application"] = appLabel ?: [NSNull null];

    const char *arraySelectors[] = {
        "explorerElements", "visibleElements", "nativeFocusableElements", NULL
    };
    uint64_t array = 0;
    NSString *source = nil;
    BOOL callFailed = NO;
    for (int i = 0; arraySelectors[i]; i++) {
        BOOL ok = NO;
        uint64_t candidate = lara_ax_obj_main_retained_locked(app, arraySelectors[i], &ok);
        if (!ok) { callFailed = YES; break; }
        if (r_is_objc_ptr(candidate)) {
            uint64_t count = 0;
            if (!lara_ax_call_uint_main_locked(candidate, "count", &count)) {
                r_release(candidate);
                callFailed = YES;
                break;
            }
            if (count > 0) {
                array = candidate;
                source = @(arraySelectors[i]);
                break;
            }
        }
        if (r_is_objc_ptr(candidate)) r_release(candidate);
    }
    r_release(app);

    NSMutableArray *nodes = [NSMutableArray array];
    BOOL truncated = NO;
    NSString *partialError = nil;
    if (callFailed || ch_remote_session_is_broken()) {
        partialError = @"SpringBoard RemoteCall session broke during accessibility query";
        truncated = YES;
    }
    if (r_is_objc_ptr(array)) {
        uint64_t count = 0;
        if (!lara_ax_call_uint_main_locked(array, "count", &count)) {
            partialError = @"SpringBoard RemoteCall session broke during accessibility query";
            truncated = YES;
        }
        if (count > 4000) { count = 4000; truncated = YES; }
        uint64_t mask = 0;
        BOOL nodeTimedOut = NO;
        for (uint64_t i = 0; i < count; i++) {
            if ((NSInteger)nodes.count >= maxNodes) { truncated = YES; break; }
            if (ch_remote_session_is_broken()) {
                partialError = @"SpringBoard RemoteCall session broke during accessibility query";
                truncated = YES;
                break;
            }
            uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            if (now > started && (now - started) > budgetNs) {
                partialError = @"accessibility query time budget exceeded";
                truncated = YES;
                break;
            }
            uint64_t selObjAt = r_sel("objectAtIndex:");
            if (!selObjAt) { partialError = @"AXElement selector objectAtIndex: unavailable"; truncated = YES; break; }
            uint64_t rawItem = r_msg_main(array, selObjAt, i, 0, 0, 0);
            if (!lara_ax_main_call_ok()) {
                partialError = @"SpringBoard RemoteCall session broke during accessibility query";
                truncated = YES;
                break;
            }
            if (!r_is_objc_ptr(rawItem)) continue;
            uint64_t item = lara_support_retain_checked(rawItem);
            if (!r_is_objc_ptr(item)) continue;
            if (!mask) {
                if (!lara_ax_method_mask_locked(item, &mask)) {
                    r_release(item);
                    partialError = @"SpringBoard RemoteCall session broke during accessibility query";
                    truncated = YES;
                    break;
                }
            }
            if (!mask) {
                r_release(item);
                partialError = @"AXElement exposes no usable accessibility selectors";
                truncated = YES;
                break;
            }
            BOOL nodeCallFailed = NO;
            NSDictionary *node = lara_ax_node_for_element_locked(item, mask, includeInvisible,
                                                                 deadlineNs, &nodeTimedOut,
                                                                 &nodeCallFailed);
            r_release(item);
            if (nodeCallFailed) {
                partialError = @"SpringBoard RemoteCall session broke during accessibility query";
                truncated = YES;
                break;
            }
            if (nodeTimedOut) {
                partialError = @"accessibility query time budget exceeded";
                truncated = YES;
                break;
            }
            if (ch_remote_session_is_broken()) {
                partialError = @"SpringBoard RemoteCall session broke during accessibility query";
                truncated = YES;
                break;
            }
            if (node) {
                NSMutableDictionary *withDepth = [node mutableCopy];
                withDepth[@"depth"] = @(1);
                [nodes addObject:withDepth];
            }
        }
        r_release(array);
    }
    out[@"available"] = @YES;
    if (source) out[@"source"] = source;
    out[@"nodes"] = nodes;
    out[@"nodeCount"] = @(nodes.count);
    out[@"truncated"] = @(truncated);
    if (partialError) out[@"partialError"] = partialError;
    if (ch_remote_session_is_broken()) out[@"sessionBroken"] = @YES;
    return lara_support_json(out);
}

NSString *lara_ui_accessibility_tree_json(NSInteger maxDepth, NSInteger maxNodes,
                                          BOOL includeInvisible) {
    if (maxDepth < 1) maxDepth = 1;
    if (maxDepth > 10) maxDepth = 10;
    if (maxNodes < 1) maxNodes = 1;
    if (maxNodes > 1000) maxNodes = 1000;
    if (!lara_support_has_session()) return lara_support_error(@"no live SpringBoard RemoteCall session");
    if (!ch_remote_begin_operation()) return lara_support_error(@"RemoteCall session is draining/unavailable");
    pthread_mutex_lock(&gLaraSBAXLock);
    // Resolve/load the AX framework and runtime symbols before entering side
    // dispatch so a slow dlopen/dlsym never occupies the abandoned side queue.
    NSString *prewarmError = nil;
    (void)lara_ax_load_framework_locked(&prewarmError);
    (void)r_class("NSInvocation");
    if (!gLaraAXCallocFn) gLaraAXCallocFn = lara_ax_dlsym_default_locked("calloc");
    r_begin_side_dispatch();
    NSString *json = lara_ui_accessibility_tree_locked(maxDepth, maxNodes, includeInvisible);
    r_end_side_dispatch();
    pthread_mutex_unlock(&gLaraSBAXLock);
    ch_remote_end_operation();
    return json;
}
