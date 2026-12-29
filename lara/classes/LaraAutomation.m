//
//  LaraAutomation.m
//  lara-f2
//
//  Experimental UI automation primitives used by the daemon JSON-RPC bridge.
//  Private IOKit HID APIs are resolved dynamically so the app still links
//  cleanly against the public SDK. HID dispatch requires the calling process
//  to carry com.apple.private.hid.client.event-dispatch; availability is
//  reported honestly instead of claiming success from symbols alone.
//

#import "LaraAutomation.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach_time.h>
#import <string.h>
#import <unistd.h>
#import <errno.h>
#import <math.h>
#import <time.h>
#import <dispatch/dispatch.h>
#import <CoreGraphics/CoreGraphics.h>

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef double IOHIDFloat;
typedef uint32_t IOHIDDigitizerTransducerType;
typedef uint32_t IOHIDEventField;
typedef uint32_t IOOptionBits;

typedef IOHIDEventRef (*LaraDigitizerEventFn)(CFAllocatorRef, uint64_t, IOHIDDigitizerTransducerType,
    uint32_t, uint32_t, uint32_t, uint32_t, IOHIDFloat, IOHIDFloat, IOHIDFloat,
    IOHIDFloat, IOHIDFloat, Boolean, Boolean, IOOptionBits);
typedef IOHIDEventRef (*LaraFingerEventFn)(CFAllocatorRef, uint64_t, uint32_t, uint32_t,
    uint32_t, IOHIDFloat, IOHIDFloat, IOHIDFloat, IOHIDFloat, IOHIDFloat,
    Boolean, Boolean, IOOptionBits);
typedef IOHIDEventRef (*LaraKeyboardEventFn)(CFAllocatorRef, uint64_t, uint32_t, uint32_t,
    Boolean, IOOptionBits);
typedef void (*LaraEventSetIntFn)(IOHIDEventRef, IOHIDEventField, int);
typedef void (*LaraEventSetFloatFn)(IOHIDEventRef, IOHIDEventField, IOHIDFloat);
typedef void (*LaraEventAppendFn)(IOHIDEventRef, IOHIDEventRef);
typedef void (*LaraEventSetSenderFn)(IOHIDEventRef, uint64_t);
typedef IOHIDEventSystemClientRef (*LaraHIDClientCreateFn)(CFAllocatorRef);
typedef void (*LaraHIDDispatchFn)(IOHIDEventSystemClientRef, IOHIDEventRef);

static LaraDigitizerEventFn gDigitizerEvent;
static LaraFingerEventFn gFingerEvent;
static LaraKeyboardEventFn gKeyboardEvent;
static LaraEventSetIntFn gEventSetInt;
static LaraEventSetFloatFn gEventSetFloat;
static LaraEventAppendFn gEventAppend;
static LaraEventSetSenderFn gEventSetSender;
static LaraHIDClientCreateFn gHIDClientCreate;
static LaraHIDClientCreateFn gHIDClientCreateSimple;
static LaraHIDDispatchFn gHIDDispatch;
static IOHIDEventSystemClientRef gHIDClient;
static BOOL gHIDLoadAttempted;
static BOOL gTouchSymbolsLoaded;
static BOOL gKeyboardSymbolsLoaded;
static void *gIOKitHandle;
static BOOL gHasDigitizerEvent;
static NSObject *gStateLock;
static NSObject *gGestureLock;
static NSObject *gClipboardLock;
static dispatch_once_t gAutomationOnce;

#define LARA_HID_TRANSDUCER_HAND 3u
#define LARA_HID_EVENT_RANGE 0x1u
#define LARA_HID_EVENT_TOUCH 0x2u
#define LARA_HID_EVENT_POSITION 0x4u
#define LARA_HID_EVENT_IDENTITY 0x20u
#define LARA_FIELD_DISPLAY_INTEGRATED 0x000b0019u
#define LARA_FIELD_EVENT_MASK 0x000b0007u
#define LARA_FIELD_RANGE 0x000b0008u
#define LARA_FIELD_TOUCH 0x000b0009u
#define LARA_FIELD_MAJOR_RADIUS 0x000b0014u
#define LARA_FIELD_MINOR_RADIUS 0x000b0015u
#define LARA_HID_DIGITIZER_SENDER_ID 0x8000000817319372ULL
#define LARA_HID_PAGE_KEYBOARD 0x07u
#define LARA_HID_PAGE_CONSUMER 0x0Cu
#define LARA_HID_KEY_CMD 0xE3u
#define LARA_HID_KEY_V 0x1Au
#define LARA_HID_CONSUMER_HOME 0x40u
#define LARA_HID_ENTITLEMENT "com.apple.private.hid.client.event-dispatch"

typedef NS_ENUM(uint32_t, LaraTouchPhase) {
    LaraTouchPhaseDown = 0,
    LaraTouchPhaseMove = 1,
    LaraTouchPhaseUp = 2,
};

typedef struct {
    BOOL valid;
    CGSize screenSize;
    CGSize fixedSize;
    UIInterfaceOrientation orientation;
} LaraAutomationGeometry;

static void lara_automation_init_once(void) {
    dispatch_once(&gAutomationOnce, ^{
        gStateLock = [NSObject new];
        gGestureLock = [NSObject new];
        gClipboardLock = [NSObject new];
    });
}

static void lara_automation_sleep_us(uint64_t microseconds) {
    if (microseconds == 0) { return; }
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        usleep((useconds_t)MIN(microseconds, (uint64_t)UINT32_MAX));
        return;
    }
    uint64_t startNs = (uint64_t)start.tv_sec * 1000000000ULL + (uint64_t)start.tv_nsec;
    uint64_t targetNs = startNs + microseconds * 1000ULL;
    for (;;) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { return; }
        uint64_t nowNs = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
        if (nowNs >= targetNs) { return; }
        uint64_t remaining = targetNs - nowNs;
        struct timespec req;
        req.tv_sec = (time_t)(remaining / 1000000000ULL);
        req.tv_nsec = (long)(remaining % 1000000000ULL);
        if (nanosleep(&req, NULL) != 0 && errno != EINTR) { return; }
    }
}

static void lara_automation_entitlement_state(BOOL *outChecked, BOOL *outEntitled) {
    static BOOL checked = NO;
    static BOOL entitled = NO;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
        if (!handle) { handle = RTLD_DEFAULT; }
        void *createSym = dlsym(handle, "SecTaskCreateFromSelf");
        void *copySym = dlsym(handle, "SecTaskCopyValueForEntitlement");
        if (!createSym || !copySym) { return; }
        typedef const void *(*LaraSecTaskCreateFn)(CFAllocatorRef);
        typedef const void *(*LaraSecTaskCopyFn)(const void *, CFStringRef, CFErrorRef *);
        LaraSecTaskCreateFn createTask;
        LaraSecTaskCopyFn copyEntitlement;
        memcpy(&createTask, &createSym, sizeof(createSym));
        memcpy(&copyEntitlement, &copySym, sizeof(copySym));
        const void *task = createTask(kCFAllocatorDefault);
        if (!task) { return; }
        const void *value = copyEntitlement(task, CFSTR(LARA_HID_ENTITLEMENT), NULL);
        checked = YES;
        if (value) {
            CFTypeID type = CFGetTypeID(value);
            if (type == CFBooleanGetTypeID()) {
                entitled = CFBooleanGetValue((CFBooleanRef)value) ? YES : NO;
            } else if (type == CFNumberGetTypeID()) {
                int number = 0;
                if (CFNumberGetValue((CFNumberRef)value, kCFNumberIntType, &number)) {
                    entitled = number != 0;
                }
            } else if (type == CFArrayGetTypeID()) {
                entitled = CFArrayGetCount((CFArrayRef)value) > 0;
            }
            CFRelease((CFTypeRef)value);
        }
        CFRelease((CFTypeRef)task);
    });
    if (outChecked) { *outChecked = checked; }
    if (outEntitled) { *outEntitled = entitled; }
}

static void lara_automation_load_symbols_locked(void) {
    if (gHIDLoadAttempted) { return; }
    gHIDLoadAttempted = YES;
    void *handle = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!handle) { handle = RTLD_DEFAULT; }
    gIOKitHandle = handle;
    void *sym;
#define LARA_LOAD(dst, name) do { \
        sym = dlsym(handle, #name); \
        if (!sym && handle != RTLD_DEFAULT) { sym = dlsym(RTLD_DEFAULT, #name); } \
        if (sym) { memcpy(&(dst), &sym, sizeof(sym)); } \
    } while (0)
    LARA_LOAD(gDigitizerEvent, IOHIDEventCreateDigitizerEvent);
    LARA_LOAD(gFingerEvent, IOHIDEventCreateDigitizerFingerEvent);
    LARA_LOAD(gKeyboardEvent, IOHIDEventCreateKeyboardEvent);
    LARA_LOAD(gEventSetInt, IOHIDEventSetIntegerValue);
    LARA_LOAD(gEventSetFloat, IOHIDEventSetFloatValue);
    LARA_LOAD(gEventAppend, IOHIDEventAppendEvent);
    LARA_LOAD(gEventSetSender, IOHIDEventSetSenderID);
    LARA_LOAD(gHIDClientCreate, IOHIDEventSystemClientCreate);
    LARA_LOAD(gHIDClientCreateSimple, IOHIDEventSystemClientCreateSimpleClient);
    LARA_LOAD(gHIDDispatch, IOHIDEventSystemClientDispatchEvent);
#undef LARA_LOAD
    gHasDigitizerEvent = (gDigitizerEvent && gFingerEvent && gEventSetInt && gEventAppend &&
                          gEventSetSender && gHIDDispatch &&
                          (gHIDClientCreate || gHIDClientCreateSimple));
    gTouchSymbolsLoaded = gHasDigitizerEvent;
    gKeyboardSymbolsLoaded = (gKeyboardEvent && gEventSetSender && gHIDDispatch &&
                              (gHIDClientCreate || gHIDClientCreateSimple));
}

static BOOL lara_automation_ensure_client_locked(void) {
    if (gHIDClient) { return YES; }
    if (gHIDClientCreate) {
        gHIDClient = gHIDClientCreate(kCFAllocatorDefault);
    }
    if (!gHIDClient && gHIDClientCreateSimple) {
        gHIDClient = gHIDClientCreateSimple(kCFAllocatorDefault);
    }
    return gHIDClient != NULL;
}

static BOOL lara_automation_prepare_hid(BOOL needTouch, BOOL needKeyboard) {
    lara_automation_init_once();
    BOOL checked = NO, entitled = NO;
    lara_automation_entitlement_state(&checked, &entitled);
    if (!checked || !entitled) { return NO; }
    @synchronized(gStateLock) {
        lara_automation_load_symbols_locked();
        if (needTouch && !gTouchSymbolsLoaded) { return NO; }
        if (needKeyboard && !gKeyboardSymbolsLoaded) { return NO; }
        if (!needTouch && !needKeyboard && !gTouchSymbolsLoaded && !gKeyboardSymbolsLoaded) { return NO; }
        return lara_automation_ensure_client_locked();
    }
}

static UIWindowScene * _Nullable lara_active_window_scene(void) {
    UIWindowScene *active = nil;
    UIWindowScene *inactive = nil;
    UIWindowScene *other = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes.allObjects) {
        if (![scene isKindOfClass:[UIWindowScene class]]) { continue; }
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        if (windowScene.activationState == UISceneActivationStateForegroundActive) {
            if (!active) { active = windowScene; }
        } else if (windowScene.activationState == UISceneActivationStateForegroundInactive) {
            if (!inactive) { inactive = windowScene; }
        } else if (!other) {
            other = windowScene;
        }
    }
    return active ?: inactive ?: other;
}

static LaraAutomationGeometry lara_geometry_on_main(void) {
    LaraAutomationGeometry geometry;
    memset(&geometry, 0, sizeof(geometry));
    geometry.orientation = UIInterfaceOrientationUnknown;
    UIApplication *app = UIApplication.sharedApplication;
    if (!app) { return geometry; }
    UIWindowScene *scene = lara_active_window_scene();
    if (!scene) { return geometry; }
    UIScreen *screen = scene.screen ?: UIScreen.mainScreen;
    if (!screen) { return geometry; }
    CGRect sceneBounds = scene.coordinateSpace.bounds;
    if (!(sceneBounds.size.width > 0 && sceneBounds.size.height > 0)) {
        sceneBounds = screen.bounds;
    }
    if (!(sceneBounds.size.width > 0 && sceneBounds.size.height > 0)) { return geometry; }
    id<UICoordinateSpace> fixedSpace = screen.fixedCoordinateSpace;
    if (!fixedSpace) { return geometry; }
    CGRect fixedBounds = fixedSpace.bounds;
    if (!(fixedBounds.size.width > 0 && fixedBounds.size.height > 0)) { return geometry; }
    geometry.valid = YES;
    geometry.screenSize = sceneBounds.size;
    geometry.fixedSize = fixedBounds.size;
    geometry.orientation = scene.interfaceOrientation;
    return geometry;
}

static LaraAutomationGeometry lara_automation_geometry(void) {
    if ([NSThread isMainThread]) {
        return lara_geometry_on_main();
    }
    __block LaraAutomationGeometry geometry;
    memset(&geometry, 0, sizeof(geometry));
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            geometry = lara_geometry_on_main();
        }
    });
    return geometry;
}

static BOOL lara_automation_transform_points(const CGPoint *points, CGPoint *normalized,
                                             size_t count, CGSize *outScreenSize) {
    __block BOOL ok = NO;
    __block CGSize screenSize = CGSizeZero;
    void (^work)(void) = ^{
        @autoreleasepool {
            UIApplication *app = UIApplication.sharedApplication;
            if (!app) { return; }
            UIWindowScene *scene = lara_active_window_scene();
            if (!scene) { return; }
            UIScreen *screen = scene.screen ?: UIScreen.mainScreen;
            if (!screen) { return; }
            id<UICoordinateSpace> sceneSpace = scene.coordinateSpace;
            CGRect bounds = sceneSpace.bounds;
            if (!(bounds.size.width > 0 && bounds.size.height > 0)) { return; }
            id<UICoordinateSpace> fixedSpace = screen.fixedCoordinateSpace;
            if (!fixedSpace) { return; }
            CGRect fixedBounds = fixedSpace.bounds;
            if (!(fixedBounds.size.width > 0 && fixedBounds.size.height > 0)) { return; }
            for (size_t i = 0; i < count; i++) {
                CGPoint point = points[i];
                if (!isfinite(point.x) || !isfinite(point.y)) { return; }
                if (point.x < 0.0 || point.y < 0.0 ||
                    point.x > bounds.size.width || point.y > bounds.size.height) { return; }
                CGPoint converted = [sceneSpace convertPoint:point toCoordinateSpace:fixedSpace];
                if (!isfinite(converted.x) || !isfinite(converted.y)) { return; }
                double nx = (converted.x - fixedBounds.origin.x) / fixedBounds.size.width;
                double ny = (converted.y - fixedBounds.origin.y) / fixedBounds.size.height;
                if (nx < -0.001 || nx > 1.001 || ny < -0.001 || ny > 1.001) { return; }
                normalized[i] = CGPointMake(MIN(MAX(nx, 0.0), 1.0), MIN(MAX(ny, 0.0), 1.0));
            }
            screenSize = bounds.size;
            ok = YES;
        }
    };
    if ([NSThread isMainThread]) {
        work();
    } else {
        dispatch_sync(dispatch_get_main_queue(), work);
    }
    if (outScreenSize) { *outScreenSize = screenSize; }
    return ok;
}

static NSString *lara_orientation_name(UIInterfaceOrientation orientation) {
    switch (orientation) {
        case UIInterfaceOrientationPortrait: return @"portrait";
        case UIInterfaceOrientationPortraitUpsideDown: return @"portraitUpsideDown";
        case UIInterfaceOrientationLandscapeLeft: return @"landscapeLeft";
        case UIInterfaceOrientationLandscapeRight: return @"landscapeRight";
        default: return @"unknown";
    }
}


static BOOL lara_automation_touch_phase_locked(LaraTouchPhase phase, double nx, double ny, uint32_t finger) {
    if (!gHIDClient || !gHIDDispatch || !gDigitizerEvent || !gFingerEvent || !gEventAppend) { return NO; }
    uint64_t ts = mach_absolute_time();
    Boolean range = (phase == LaraTouchPhaseUp) ? false : true;
    Boolean touch = (phase == LaraTouchPhaseUp) ? false : true;
    uint32_t childMask = 0;
    switch (phase) {
        case LaraTouchPhaseDown: childMask = LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH; break;
        case LaraTouchPhaseMove: childMask = LARA_HID_EVENT_POSITION; break;
        case LaraTouchPhaseUp: childMask = LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH; break;
        default: return NO;
    }
    IOHIDEventRef parent = gDigitizerEvent(kCFAllocatorDefault, ts, LARA_HID_TRANSDUCER_HAND,
        0, 0, childMask, 0, 0, 0, 0, 0, 0, range, touch, 0);
    if (!parent) { return NO; }
    if (gEventSetInt) { gEventSetInt(parent, LARA_FIELD_DISPLAY_INTEGRATED, 1); }

    IOHIDEventRef child = gFingerEvent(kCFAllocatorDefault, ts, finger, finger + 1, childMask,
        nx, ny, 0, touch ? 1.0 : 0.0, 0, range, touch, 0);
    if (!child) {
        CFRelease(parent);
        return NO;
    }
    if (gEventSetFloat) {
        gEventSetFloat(child, LARA_FIELD_MAJOR_RADIUS, 0.04);
        gEventSetFloat(child, LARA_FIELD_MINOR_RADIUS, 0.04);
    }
    gEventAppend(parent, child);
    uint32_t parentMask = (phase == LaraTouchPhaseMove)
        ? LARA_HID_EVENT_POSITION
        : (LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH | LARA_HID_EVENT_IDENTITY);
    if (gEventSetInt) {
        gEventSetInt(parent, LARA_FIELD_EVENT_MASK, (int)parentMask);
        gEventSetInt(parent, LARA_FIELD_RANGE, range ? 1 : 0);
        gEventSetInt(parent, LARA_FIELD_TOUCH, touch ? 1 : 0);
    }
    gEventSetSender(parent, LARA_HID_DIGITIZER_SENDER_ID);
    gHIDDispatch(gHIDClient, parent);
    CFRelease(child);
    CFRelease(parent);
    return YES;
}

static BOOL lara_automation_key_locked(uint32_t page, uint32_t usage, BOOL down) {
    if (!gKeyboardEvent || !gHIDDispatch || !gHIDClient) { return NO; }
    IOHIDEventRef event = gKeyboardEvent(kCFAllocatorDefault, mach_absolute_time(), page, usage, down, 0);
    if (!event) { return NO; }
    // Keyboard/consumer events do not carry the digitizer sender ID.
    gHIDDispatch(gHIDClient, event);
    CFRelease(event);
    return YES;
}

BOOL lara_automation_is_loaded(void) {
    lara_automation_init_once();
    @synchronized(gStateLock) {
        lara_automation_load_symbols_locked();
        return (gTouchSymbolsLoaded || gKeyboardSymbolsLoaded) ? YES : NO;
    }
}

BOOL lara_automation_is_authorized(void) {
    BOOL checked = NO, entitled = NO;
    lara_automation_entitlement_state(&checked, &entitled);
    return (checked && entitled) ? YES : NO;
}

BOOL lara_automation_is_available(void) {
    return lara_automation_prepare_hid(YES, NO);
}

static Class lara_workspace_class(void) {
    Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
    if (workspaceClass) { return workspaceClass; }
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/System/Library/PrivateFrameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_NOW);
        if (!handle) {
            handle = dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
        }
    });
    return NSClassFromString(@"LSApplicationWorkspace");
}

BOOL lara_automation_is_app_control_available(void) {
    Class workspaceClass = lara_workspace_class();
    if (!workspaceClass) { return NO; }
    return ([workspaceClass respondsToSelector:NSSelectorFromString(@"defaultWorkspace")] &&
            [workspaceClass instancesRespondToSelector:NSSelectorFromString(@"openApplicationWithBundleID:")]) ? YES : NO;
}

NSString *lara_automation_status_json(void) {
    @autoreleasepool {
        lara_automation_init_once();
        BOOL checked = NO, entitled = NO;
        lara_automation_entitlement_state(&checked, &entitled);
        BOOL touchLoaded = NO, keyboardLoaded = NO, clientCreated = NO;
        @synchronized(gStateLock) {
            lara_automation_load_symbols_locked();
            touchLoaded = gTouchSymbolsLoaded;
            keyboardLoaded = gKeyboardSymbolsLoaded;
            if (checked && entitled) {
                clientCreated = lara_automation_ensure_client_locked();
            }
        }
        BOOL authorized = (checked && entitled);
        BOOL available = authorized && clientCreated && touchLoaded;
        BOOL keyboardAvailable = authorized && clientCreated && keyboardLoaded;
        BOOL appControl = lara_automation_is_app_control_available();
        LaraAutomationGeometry geometry = lara_automation_geometry();
        NSDictionary *geometryDict = @{
            @"valid": @(geometry.valid),
            @"orientation": lara_orientation_name(geometry.orientation),
            @"screenWidth": @(geometry.valid ? geometry.screenSize.width : 0.0),
            @"screenHeight": @(geometry.valid ? geometry.screenSize.height : 0.0),
            @"fixedWidth": @(geometry.valid ? geometry.fixedSize.width : 0.0),
            @"fixedHeight": @(geometry.valid ? geometry.fixedSize.height : 0.0),
        };
        NSDictionary *status = @{
            @"symbolsLoaded": @(touchLoaded || keyboardLoaded),
            @"loaded": @(touchLoaded || keyboardLoaded),
            @"touchLoaded": @(touchLoaded),
            @"keyboardLoaded": @(keyboardLoaded),
            @"clientCreated": @(clientCreated),
            @"entitlementChecked": @(checked),
            @"entitled": @(entitled),
            @"authorized": @(authorized),
            @"available": @(available),
            @"keyboardAvailable": @(keyboardAvailable),
            @"appControlAvailable": @(appControl),
            @"openURLSupported": @YES,
            @"entitlementKey": @"com.apple.private.hid.client.event-dispatch",
            @"geometry": geometryDict,
        };
        NSData *data = [NSJSONSerialization dataWithJSONObject:status options:0 error:nil];
        if (data) {
            NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (json) { return json; }
        }
        return @"{\"available\":false,\"authorized\":false,\"symbolsLoaded\":false}";
    }
}

BOOL lara_automation_tap(double x, double y) {
    @autoreleasepool {
        if (!isfinite(x) || !isfinite(y)) { return NO; }
        CGPoint points[1] = { CGPointMake(x, y) };
        CGPoint normalized[1];
        if (!lara_automation_transform_points(points, normalized, 1, NULL)) { return NO; }
        if (!lara_automation_prepare_hid(YES, NO)) { return NO; }
        @synchronized(gGestureLock) {
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, normalized[0].x, normalized[0].y, 0)) {
                return NO;
            }
            lara_automation_sleep_us(45000);
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0);
                return NO;
            }
            return YES;
        }
    }
}

BOOL lara_automation_long_press(double x, double y, double duration) {
    @autoreleasepool {
        if (!isfinite(x) || !isfinite(y) || !isfinite(duration)) { return NO; }
        if (duration < 0.15) { duration = 0.15; }
        if (duration > 5.0) { duration = 5.0; }
        CGPoint points[1] = { CGPointMake(x, y) };
        CGPoint normalized[1];
        if (!lara_automation_transform_points(points, normalized, 1, NULL)) { return NO; }
        if (!lara_automation_prepare_hid(YES, NO)) { return NO; }
        @synchronized(gGestureLock) {
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, normalized[0].x, normalized[0].y, 0)) {
                return NO;
            }
            lara_automation_sleep_us((uint64_t)llround(duration * 1000000.0));
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0);
                return NO;
            }
            return YES;
        }
    }
}

BOOL lara_automation_swipe(double x1, double y1, double x2, double y2, double duration) {
    @autoreleasepool {
        if (!isfinite(x1) || !isfinite(y1) || !isfinite(x2) || !isfinite(y2) || !isfinite(duration)) {
            return NO;
        }
        if (duration < 0.05) { duration = 0.05; }
        if (duration > 8.0) { duration = 8.0; }
        CGPoint points[2] = { CGPointMake(x1, y1), CGPointMake(x2, y2) };
        CGPoint normalized[2];
        if (!lara_automation_transform_points(points, normalized, 2, NULL)) { return NO; }
        if (!lara_automation_prepare_hid(YES, NO)) { return NO; }
        @synchronized(gGestureLock) {
            double ax = normalized[0].x, ay = normalized[0].y;
            double bx = normalized[1].x, by = normalized[1].y;
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, ax, ay, 0)) { return NO; }
            const int steps = 16;
            uint64_t delayUs = (uint64_t)llround((duration * 1000000.0) / (double)(steps + 1));
            double lastX = ax, lastY = ay;
            BOOL failed = NO;
            for (int i = 1; i <= steps; i++) {
                double t = (double)i / (double)(steps + 1);
                double nx = ax + (bx - ax) * t;
                double ny = ay + (by - ay) * t;
                lara_automation_sleep_us(delayUs);
                if (!lara_automation_touch_phase_locked(LaraTouchPhaseMove, nx, ny, 0)) {
                    failed = YES;
                    break;
                }
                lastX = nx;
                lastY = ny;
            }
            if (failed) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, lastX, lastY, 0);
                return NO;
            }
            lara_automation_sleep_us(delayUs);
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, bx, by, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, bx, by, 0);
                return NO;
            }
            return YES;
        }
    }
}

BOOL lara_automation_press_home(void) {
    @autoreleasepool {
        if (!lara_automation_prepare_hid(NO, YES)) { return NO; }
        @synchronized(gGestureLock) {
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, YES)) {
                return NO;
            }
            lara_automation_sleep_us(30000);
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, NO)) {
                (void)lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, NO);
                return NO;
            }
            return YES;
        }
    }
}

static void lara_automation_set_pasteboard_main(NSString *string) {
    if ([NSThread isMainThread]) {
        UIPasteboard.generalPasteboard.string = string;
        return;
    }
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            UIPasteboard.generalPasteboard.string = string;
        }
    });
}

static NSString * _Nullable lara_automation_get_pasteboard_main(void) {
    if ([NSThread isMainThread]) {
        return UIPasteboard.generalPasteboard.string;
    }
    __block NSString *result = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            result = UIPasteboard.generalPasteboard.string;
        }
    });
    return result;
}

static BOOL lara_automation_send_paste_text(NSString *text) {
    if (!lara_automation_prepare_hid(NO, YES)) { return NO; }
    lara_automation_set_pasteboard_main(text);
    @synchronized(gGestureLock) {
        BOOL cmdDown = NO, vDown = NO;
        BOOL ok = NO;
        do {
            if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, YES)) { break; }
            cmdDown = YES;
            lara_automation_sleep_us(30000);
            if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, YES)) { break; }
            vDown = YES;
            lara_automation_sleep_us(30000);
            if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO)) { break; }
            vDown = NO;
            lara_automation_sleep_us(30000);
            if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO)) { break; }
            cmdDown = NO;
            ok = YES;
        } while (0);
        if (vDown) { (void)lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO); }
        if (cmdDown) { (void)lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO); }
        return ok;
    }
}

BOOL lara_automation_type_text(const char * _Nullable text) {
    if (!text) { return NO; }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *string = [NSString stringWithUTF8String:text];
        if (!string) { return NO; }
        // Check HID availability before mutating the pasteboard.
        if (!lara_automation_prepare_hid(NO, YES)) { return NO; }
        if ([NSThread isMainThread]) {
            return lara_automation_send_paste_text(string);
        }
        @synchronized(gClipboardLock) {
            return lara_automation_send_paste_text(string);
        }
    }
}

BOOL lara_automation_set_clipboard(const char * _Nullable text) {
    if (!text) { return NO; }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *string = [NSString stringWithUTF8String:text];
        if (!string) { return NO; }
        if ([NSThread isMainThread]) {
            lara_automation_set_pasteboard_main(string);
            return YES;
        }
        @synchronized(gClipboardLock) {
            lara_automation_set_pasteboard_main(string);
        }
        return YES;
    }
}

NSString * _Nullable lara_automation_get_clipboard(void) {
    lara_automation_init_once();
    @autoreleasepool {
        if ([NSThread isMainThread]) {
            return lara_automation_get_pasteboard_main();
        }
        @synchronized(gClipboardLock) {
            return lara_automation_get_pasteboard_main();
        }
    }
}

BOOL lara_automation_open_app(const char * _Nullable bundleIdentifier) {
    if (!bundleIdentifier || !bundleIdentifier[0]) { return NO; }
    @autoreleasepool {
        NSString *bundle = [NSString stringWithUTF8String:bundleIdentifier];
        if (!bundle || bundle.length == 0) { return NO; }
        BOOL result = NO;
        @try {
            Class workspaceClass = lara_workspace_class();
            if (!workspaceClass) { return NO; }
            SEL defaultSel = NSSelectorFromString(@"defaultWorkspace");
            if (![workspaceClass respondsToSelector:defaultSel]) { return NO; }
            IMP defaultImp = class_getMethodImplementation(object_getClass((id)workspaceClass), defaultSel);
            if (!defaultImp) { return NO; }
            id (*defaultFn)(id, SEL) = (void *)defaultImp;
            id workspace = defaultFn((id)workspaceClass, defaultSel);
            if (!workspace) { return NO; }
            SEL openSel = NSSelectorFromString(@"openApplicationWithBundleID:");
            if (![workspace respondsToSelector:openSel]) { return NO; }
            IMP openImp = class_getMethodImplementation(object_getClass(workspace), openSel);
            if (!openImp) { return NO; }
            BOOL (*openFn)(id, SEL, NSString *) = (void *)openImp;
            result = openFn(workspace, openSel, bundle) ? YES : NO;
        } @catch (NSException *exception) {
            (void)exception;
            result = NO;
        }
        return result;
    }
}

static BOOL lara_automation_open_url_public(NSURL *url) {
    if ([NSThread isMainThread]) {
        UIApplication *app = UIApplication.sharedApplication;
        if (!app) { return NO; }
        [app openURL:url options:@{} completionHandler:^(BOOL success) {
            (void)success;
        }];
        return YES;
    }
    __block BOOL opened = NO;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            UIApplication *app = UIApplication.sharedApplication;
            if (!app) {
                dispatch_semaphore_signal(semaphore);
                return;
            }
            [app openURL:url options:@{} completionHandler:^(BOOL success) {
                opened = success;
                dispatch_semaphore_signal(semaphore);
            }];
        }
    });
    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(semaphore, timeout) != 0) { return NO; }
    return opened;
}

BOOL lara_automation_open_url(const char * _Nullable urlString) {
    if (!urlString || !urlString[0]) { return NO; }
    @autoreleasepool {
        NSString *str = [NSString stringWithUTF8String:urlString];
        if (!str || str.length == 0) { return NO; }
        NSURL *url = [NSURL URLWithString:str];
        if (!url || url.scheme.length == 0) { return NO; }
        BOOL openedViaWorkspace = NO;
        @try {
            Class workspaceClass = lara_workspace_class();
            if (workspaceClass) {
                SEL defaultSel = NSSelectorFromString(@"defaultWorkspace");
                if ([workspaceClass respondsToSelector:defaultSel]) {
                    IMP defaultImp = class_getMethodImplementation(object_getClass((id)workspaceClass), defaultSel);
                    if (defaultImp) {
                        id (*defaultFn)(id, SEL) = (void *)defaultImp;
                        id workspace = defaultFn((id)workspaceClass, defaultSel);
                        SEL openSel = NSSelectorFromString(@"openURL:withOptions:");
                        if (workspace && [workspace respondsToSelector:openSel]) {
                            IMP openImp = class_getMethodImplementation(object_getClass(workspace), openSel);
                            if (openImp) {
                                BOOL (*openFn)(id, SEL, NSURL *, NSDictionary *) = (void *)openImp;
                                openedViaWorkspace = openFn(workspace, openSel, url, @{}) ? YES : NO;
                            }
                        }
                    }
                }
            }
        } @catch (NSException *exception) {
            (void)exception;
            openedViaWorkspace = NO;
        }
        if (openedViaWorkspace) { return YES; }
        return lara_automation_open_url_public(url);
    }
}
