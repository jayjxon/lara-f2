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
//  Return-value contract (see also LaraAutomation.h):
//  - Gesture/keyboard calls return YES after verifying local preconditions,
//    constructing the events and calling IOHIDEventSystemClientDispatchEvent.
//    That function returns void and cannot report acceptance; status JSON
//    exposes `dispatchVerified:false`, `dispatchAttempted` and a caveat string.
//  - Clipboard writes and typeText verify the pasteboard write via changeCount
//    and read-back before sending Cmd+V, and restore the previous clipboard
//    item(s) after the paste when it is still safe to do so.
//  - lara_automation_last_error()/status JSON `lastError` carry a human-readable
//    reason for the last failed operation.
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
#import <pthread.h>
#import <dispatch/dispatch.h>
#import <CoreGraphics/CoreGraphics.h>

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef double IOHIDFloat;
typedef uint32_t IOHIDDigitizerTransducerType;
typedef uint32_t IOHIDEventField;
typedef uint32_t IOOptionBits;

// IOHIDEventSetIntegerValue takes CFIndex (64-bit on arm64), not int.
typedef IOHIDEventRef (*LaraDigitizerEventFn)(CFAllocatorRef, uint64_t, IOHIDDigitizerTransducerType,
    uint32_t, uint32_t, uint32_t, uint32_t, IOHIDFloat, IOHIDFloat, IOHIDFloat,
    IOHIDFloat, IOHIDFloat, Boolean, Boolean, IOOptionBits);
typedef IOHIDEventRef (*LaraFingerEventFn)(CFAllocatorRef, uint64_t, uint32_t, uint32_t,
    uint32_t, IOHIDFloat, IOHIDFloat, IOHIDFloat, IOHIDFloat, IOHIDFloat,
    Boolean, Boolean, IOOptionBits);
typedef IOHIDEventRef (*LaraKeyboardEventFn)(CFAllocatorRef, uint64_t, uint32_t, uint32_t,
    Boolean, IOOptionBits);
typedef void (*LaraEventSetIntFn)(IOHIDEventRef, IOHIDEventField, CFIndex);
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
static NSString * _Nullable gHIDClientConstructor;
static BOOL gTouchSymbolsLoaded;
static BOOL gKeyboardSymbolsLoaded;
static void *gIOKitHandle;
static BOOL gIOKitDlopenAttempted;
static NSUInteger gHIDLoadAttempts;
static uint64_t gHIDLoadLastAttemptNs;
static NSObject *gStateLock;
static NSObject *gGestureLock;
static NSObject *gDiagnosticsLock;
static pthread_mutex_t gClipboardMutex = PTHREAD_MUTEX_INITIALIZER;
static dispatch_once_t gAutomationOnce;

// Last-operation diagnostics (protected by gDiagnosticsLock).
static NSString * _Nullable gLastError;
static NSString * _Nullable gLastOperation;
static BOOL gDispatchAttempted;
static NSUInteger gDispatchAttemptCount;

// Cancellation generation for long direct gestures / paste typing. Bumped by
// background/lifecycle teardown so an in-flight sleep releases held input.
static uint64_t gAutomationCancelGeneration = 0;
static BOOL gLastTextClipboardRestored = YES;

// HID constants. These mirror IOKit's HIDEventTypes.h private/public
// definitions. Field IDs are magic numbers from the header and cannot be
// compile-time checked here because no private headers are imported; they are
// documented with their symbolic names and must be verified on-device
// (IOHIDEventGetIntegerValue/GetFloatValue round-trip + real injection tests are
// the recommended validation). Wrong field IDs fail silently because the
// setters return void.
#define LARA_HID_TRANSDUCER_HAND 3u             // kIOHIDDigitizerTransducerTypeHand
#define LARA_HID_EVENT_RANGE 0x1u               // kIOHIDDigitizerEventRange
#define LARA_HID_EVENT_TOUCH 0x2u               // kIOHIDDigitizerEventTouch
#define LARA_HID_EVENT_POSITION 0x4u            // kIOHIDDigitizerEventPosition
#define LARA_HID_EVENT_IDENTITY 0x20u           // kIOHIDDigitizerEventIdentity
#define LARA_FIELD_DISPLAY_INTEGRATED 0x000b0019u // kIOHIDEventFieldDigitizerIsDisplayIntegrated
#define LARA_FIELD_EVENT_MASK 0x000b0007u       // kIOHIDEventFieldDigitizerEventMask
#define LARA_FIELD_RANGE 0x000b0008u            // kIOHIDEventFieldDigitizerRange
#define LARA_FIELD_TOUCH 0x000b0009u            // kIOHIDEventFieldDigitizerTouch
#define LARA_FIELD_MAJOR_RADIUS 0x000b0014u     // kIOHIDEventFieldDigitizerMajorRadius
#define LARA_FIELD_MINOR_RADIUS 0x000b0015u     // kIOHIDEventFieldDigitizerMinorRadius
#define LARA_HID_DIGITIZER_SENDER_ID 0x8000000817319372ULL // empirically used digitizer sender ID
#define LARA_HID_PAGE_KEYBOARD 0x07u            // kHIDPage_KeyboardOrKeypad
#define LARA_HID_PAGE_CONSUMER 0x0Cu            // kHIDPage_Consumer
#define LARA_HID_KEY_CMD 0xE3u                  // left GUI / Command usage
#define LARA_HID_KEY_V 0x1Au                    // keyboard V
#define LARA_HID_CONSUMER_HOME 0x40u            // consumer menu/home usage (unverified on iOS 27)
#define LARA_HID_ENTITLEMENT "com.apple.private.hid.client.event-dispatch"

static const NSUInteger kLaraAutomationMaxClipboardBytes = 262144u; // matches USBDebugLimits.maxClipboardBytes

typedef NS_ENUM(uint32_t, LaraTouchPhase) {
    LaraTouchPhaseDown = 0,
    LaraTouchPhaseMove = 1,
    LaraTouchPhaseUp = 2,
};

typedef struct {
    BOOL valid;
    BOOL sceneBacked;
    CGSize screenSize; // current interface-orientation screen points
    CGSize fixedSize;  // fixed-portrait screen points
    UIInterfaceOrientation orientation;
} LaraAutomationGeometry;

@interface LaraClipboardWriteResultObj : NSObject
@property (nonatomic) BOOL ok;
@property (nonatomic, copy, nullable) NSArray *previousItems;
@property (nonatomic) NSInteger newChangeCount;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end
@implementation LaraClipboardWriteResultObj
@end

@interface LaraClipboardReadResultObj : NSObject
@property (nonatomic) LaraClipboardReadResult result;
@property (nonatomic, copy, nullable) NSString *text;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end
@implementation LaraClipboardReadResultObj
@end

static void lara_automation_init_once(void) {
    dispatch_once(&gAutomationOnce, ^{
        gStateLock = [NSObject new];
        gGestureLock = [NSObject new];
        gDiagnosticsLock = [NSObject new];
    });
}

static uint64_t lara_automation_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0; }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t lara_automation_cancel_token(void) {
    return __atomic_load_n(&gAutomationCancelGeneration, __ATOMIC_ACQUIRE);
}

static BOOL lara_automation_cancelled(uint64_t token) {
    return __atomic_load_n(&gAutomationCancelGeneration, __ATOMIC_ACQUIRE) != token;
}

void lara_automation_cancel_active_gestures(void) {
    __atomic_fetch_add(&gAutomationCancelGeneration, 1, __ATOMIC_RELEASE);
}

// Deadline-based sleep that also wakes promptly when the cancellation
// generation advances. Returns NO when cancelled (not on timeout).
static BOOL lara_automation_sleep_us_interruptible(uint64_t microseconds, uint64_t token) {
    if (lara_automation_cancelled(token)) { return NO; }
    if (microseconds == 0) { return YES; }
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        uint64_t remaining = microseconds;
        while (remaining > 0) {
            if (lara_automation_cancelled(token)) { return NO; }
            uint64_t step = MIN(remaining, (uint64_t)50000);
            usleep((useconds_t)step);
            remaining -= step;
        }
        return !lara_automation_cancelled(token);
    }
    uint64_t startNs = (uint64_t)start.tv_sec * 1000000000ULL + (uint64_t)start.tv_nsec;
    uint64_t targetNs = startNs + microseconds * 1000ULL;
    for (;;) {
        if (lara_automation_cancelled(token)) { return NO; }
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { return NO; }
        uint64_t nowNs = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
        if (nowNs >= targetNs) { return YES; }
        uint64_t remaining = targetNs - nowNs;
        uint64_t chunk = MIN(remaining, (uint64_t)50000000ULL);
        struct timespec req;
        req.tv_sec = (time_t)(chunk / 1000000000ULL);
        req.tv_nsec = (long)(chunk % 1000000000ULL);
        if (nanosleep(&req, NULL) != 0 && errno != EINTR) { return NO; }
    }
}

static void lara_automation_set_diag(NSString *operation, NSString * _Nullable error) {
    lara_automation_init_once();
    @synchronized(gDiagnosticsLock) {
        gLastOperation = [operation copy];
        gLastError = [error copy];
    }
}

static void lara_automation_note_dispatch(void) {
    lara_automation_init_once();
    @synchronized(gDiagnosticsLock) {
        gDispatchAttempted = YES;
        gDispatchAttemptCount++;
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

// Resolve symbols once, but allow bounded retries when the symbol set is
// incomplete (for example if the framework was not ready during the first
// call). Retries are throttled to once per 0.5 seconds so status polling does
// not hammer dlsym.
static void lara_automation_load_symbols_locked(void) {
    if (gTouchSymbolsLoaded && gKeyboardSymbolsLoaded) { return; }
    uint64_t now = lara_automation_now_ns();
    if (gHIDLoadAttempts > 0 && now != 0 && gHIDLoadLastAttemptNs != 0 &&
        now > gHIDLoadLastAttemptNs && (now - gHIDLoadLastAttemptNs) < 500000000ULL) {
        return;
    }
    gHIDLoadAttempts++;
    if (now != 0) { gHIDLoadLastAttemptNs = now; }
    if (!gIOKitDlopenAttempted) {
        gIOKitDlopenAttempted = YES;
        void *handle = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        gIOKitHandle = handle ?: RTLD_DEFAULT;
    }
    void *handle = gIOKitHandle ?: RTLD_DEFAULT;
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
    gTouchSymbolsLoaded = (gDigitizerEvent && gFingerEvent && gEventSetInt && gEventAppend &&
                           gEventSetSender && gHIDDispatch &&
                           (gHIDClientCreate || gHIDClientCreateSimple)) ? YES : NO;
    // Keyboard/consumer path only needs the keyboard event constructor and
    // dispatch; it does not call IOHIDEventSetSenderID, so don't require that
    // symbol here (see lara_automation_key_locked).
    gKeyboardSymbolsLoaded = (gKeyboardEvent && gHIDDispatch &&
                              (gHIDClientCreate || gHIDClientCreateSimple)) ? YES : NO;
}

// Prefer the general client constructor (the form used by successful iOS
// event-injection implementations and by the SpringBoard fallback), then fall
// back to the simple client if it is missing or returns NULL. Report which
// constructor was used for diagnostics.
static BOOL lara_automation_ensure_client_locked(void) {
    if (gHIDClient) { return YES; }
    IOHIDEventSystemClientRef client = NULL;
    NSString *constructor = nil;
    if (gHIDClientCreate) {
        client = gHIDClientCreate(kCFAllocatorDefault);
        if (client) { constructor = @"create"; }
    }
    if (!client && gHIDClientCreateSimple) {
        client = gHIDClientCreateSimple(kCFAllocatorDefault);
        if (client) { constructor = @"simple"; }
    }
    if (client) {
        gHIDClient = client;
        gHIDClientConstructor = constructor;
        return YES;
    }
    gHIDClientConstructor = nil;
    return NO;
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

static UIWindowScene * _Nullable lara_foreground_window_scene(void) {
    UIApplication *app = UIApplication.sharedApplication;
    if (!app) { return nil; }
    UIWindowScene *active = nil;
    UIWindowScene *inactive = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) { continue; }
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        if (windowScene.activationState == UISceneActivationStateForegroundActive) {
            if (!active) { active = windowScene; }
        } else if (windowScene.activationState == UISceneActivationStateForegroundInactive) {
            if (!inactive) { inactive = windowScene; }
        }
    }
    return active ?: inactive;
}

// Returns the interface orientation implied by the current->fixed screen
// transform. Note the UIKit landscape mapping: for the standard transform,
// current (1,0) -> fixed (0,+1) is LandscapeRight, and (0,-1) is
// LandscapeLeft (UIDeviceOrientation uses the opposite landscape names).
static UIInterfaceOrientation lara_orientation_from_spaces(id<UICoordinateSpace> _Nullable current,
                                                          id<UICoordinateSpace> _Nullable fixed) {
    if (!current || !fixed) { return UIInterfaceOrientationUnknown; }
    UIInterfaceOrientation orientation = UIInterfaceOrientationUnknown;
    @try {
        CGPoint origin = [fixed convertPoint:CGPointZero fromCoordinateSpace:current];
        CGPoint x = [fixed convertPoint:CGPointMake(1.0, 0.0) fromCoordinateSpace:current];
        CGPoint y = [fixed convertPoint:CGPointMake(0.0, 1.0) fromCoordinateSpace:current];
        CGFloat a = x.x - origin.x;
        CGFloat b = x.y - origin.y;
        CGFloat c = y.x - origin.x;
        CGFloat d = y.y - origin.y;
        if (!isfinite(a) || !isfinite(b) || !isfinite(c) || !isfinite(d)) { return UIInterfaceOrientationUnknown; }
        if (fabs(hypot((double)a, (double)b) - 1.0) > 0.25 ||
            fabs(hypot((double)c, (double)d) - 1.0) > 0.25) {
            return UIInterfaceOrientationUnknown;
        }
        if (fabs(b) > 0.5 && fabs(b) > fabs(a)) {
            orientation = (b > 0) ? UIInterfaceOrientationLandscapeRight
                                  : UIInterfaceOrientationLandscapeLeft;
        } else if (fabs(a) > 0.5 && fabs(a) > fabs(b)) {
            orientation = (a < 0) ? UIInterfaceOrientationPortraitUpsideDown
                                  : UIInterfaceOrientationPortrait;
        }
    } @catch (NSException *exception) {
        (void)exception;
        orientation = UIInterfaceOrientationUnknown;
    }
    return orientation;
}

static UIInterfaceOrientation lara_orientation_from_device(void) {
    UIDevice *device = UIDevice.currentDevice;
    if (!device) { return UIInterfaceOrientationUnknown; }
    switch (device.orientation) {
        case UIDeviceOrientationPortrait: return UIInterfaceOrientationPortrait;
        case UIDeviceOrientationPortraitUpsideDown: return UIInterfaceOrientationPortraitUpsideDown;
        // UIKit landscape interface orientations are the opposite of the
        // physical UIDeviceOrientation names.
        case UIDeviceOrientationLandscapeLeft: return UIInterfaceOrientationLandscapeRight;
        case UIDeviceOrientationLandscapeRight: return UIInterfaceOrientationLandscapeLeft;
        // faceUp / faceDown / unknown do not imply an interface orientation.
        default: return UIInterfaceOrientationUnknown;
    }
}

static CGSize lara_size_for_orientation(CGSize fixedSize, UIInterfaceOrientation orientation) {
    if (orientation == UIInterfaceOrientationLandscapeLeft ||
        orientation == UIInterfaceOrientationLandscapeRight) {
        return CGSizeMake(fixedSize.height, fixedSize.width);
    }
    return fixedSize;
}

static LaraAutomationGeometry lara_geometry_on_main(void) {
    LaraAutomationGeometry geometry;
    memset(&geometry, 0, sizeof(geometry));
    geometry.orientation = UIInterfaceOrientationUnknown;

    UIWindowScene *scene = lara_foreground_window_scene();
    UIScreen *screen = scene.screen ?: UIScreen.mainScreen;
    if (!screen) { return geometry; }
    id<UICoordinateSpace> fixedSpace = screen.fixedCoordinateSpace;
    if (!fixedSpace) { return geometry; }
    CGRect fixedBounds = fixedSpace.bounds;
    if (!(fixedBounds.size.width > 0.0 && fixedBounds.size.height > 0.0)) { return geometry; }

    UIInterfaceOrientation orientation = UIInterfaceOrientationUnknown;
    CGSize currentSize = CGSizeZero;
    id<UICoordinateSpace> currentSpace = nil;
    if (scene) {
        orientation = scene.interfaceOrientation;
        currentSpace = scene.coordinateSpace;
        if (currentSpace) {
            CGRect sceneBounds = currentSpace.bounds;
            if (sceneBounds.size.width > 0.0 && sceneBounds.size.height > 0.0) {
                currentSize = sceneBounds.size;
            }
        }
    }
    if (!currentSpace) {
        // In background use the screen coordinate spaces rather than lara's
        // own (possibly stale) background scene.
        currentSpace = screen.coordinateSpace;
    }
    if (orientation == UIInterfaceOrientationUnknown) {
        orientation = lara_orientation_from_spaces(currentSpace, fixedSpace);
    }
    if (orientation == UIInterfaceOrientationUnknown) {
        orientation = lara_orientation_from_device();
    }
    if (!(currentSize.width > 0.0 && currentSize.height > 0.0)) {
        if (orientation != UIInterfaceOrientationUnknown) {
            currentSize = lara_size_for_orientation(fixedBounds.size, orientation);
        } else {
            CGRect screenBounds = screen.bounds;
            if (screenBounds.size.width > 0.0 && screenBounds.size.height > 0.0) {
                currentSize = screenBounds.size;
            } else {
                currentSize = fixedBounds.size;
            }
        }
    }
    if (orientation == UIInterfaceOrientationUnknown && currentSize.width > 0.0 && currentSize.height > 0.0) {
        // Last-resort deterministic fallback: landscape dimensions with an
        // unknown direction are treated as landscapeRight; otherwise portrait.
        orientation = (currentSize.width > currentSize.height)
            ? UIInterfaceOrientationLandscapeRight
            : UIInterfaceOrientationPortrait;
    }
    if (orientation != UIInterfaceOrientationUnknown) {
        CGSize expected = lara_size_for_orientation(fixedBounds.size, orientation);
        BOOL currentLandscape = currentSize.width > currentSize.height;
        BOOL expectedLandscape = expected.width > expected.height;
        if (currentLandscape != expectedLandscape) {
            currentSize = expected;
        }
    }
    if (!(currentSize.width > 0.0 && currentSize.height > 0.0)) { return geometry; }

    geometry.valid = YES;
    geometry.sceneBacked = (scene != nil);
    geometry.screenSize = currentSize;
    geometry.fixedSize = fixedBounds.size;
    geometry.orientation = orientation;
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

static BOOL lara_automation_normalize_point(CGPoint point,
                                            CGSize screenSize,
                                            UIInterfaceOrientation orientation,
                                            CGPoint *normalized) {
    if (!isfinite(point.x) || !isfinite(point.y)) { return NO; }
    if (!(screenSize.width > 0.0 && screenSize.height > 0.0)) { return NO; }
    if (point.x < 0.0 || point.y < 0.0 ||
        point.x > screenSize.width || point.y > screenSize.height) {
        return NO;
    }
    double x = (double)point.x / (double)screenSize.width;
    double y = (double)point.y / (double)screenSize.height;
    double nx = x;
    double ny = y;
    switch (orientation) {
        case UIInterfaceOrientationPortraitUpsideDown:
            nx = 1.0 - x;
            ny = 1.0 - y;
            break;
        case UIInterfaceOrientationLandscapeLeft:
            // current (x,y) -> fixed (y, Fh - x)
            nx = y;
            ny = 1.0 - x;
            break;
        case UIInterfaceOrientationLandscapeRight:
            // current (x,y) -> fixed (Fw - y, x)
            nx = 1.0 - y;
            ny = x;
            break;
        case UIInterfaceOrientationPortrait:
        default:
            break;
    }
    if (!isfinite(nx) || !isfinite(ny)) { return NO; }
    if (nx < -0.001 || nx > 1.001 || ny < -0.001 || ny > 1.001) { return NO; }
    if (normalized) {
        *normalized = CGPointMake(MIN(MAX(nx, 0.0), 1.0), MIN(MAX(ny, 0.0), 1.0));
    }
    return YES;
}

static BOOL lara_automation_transform_points(const CGPoint *points, CGPoint *normalized,
                                             size_t count, CGSize *outScreenSize) {
    __block BOOL ok = NO;
    __block CGSize screenSize = CGSizeZero;
    void (^work)(void) = ^{
        @autoreleasepool {
            LaraAutomationGeometry geometry = lara_geometry_on_main();
            if (!geometry.valid) { return; }
            for (size_t i = 0; i < count; i++) {
                if (!lara_automation_normalize_point(points[i], geometry.screenSize,
                                                     geometry.orientation, &normalized[i])) {
                    return;
                }
            }
            screenSize = geometry.screenSize;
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
    if (!gHIDClient || !gHIDDispatch || !gDigitizerEvent || !gFingerEvent ||
        !gEventAppend || !gEventSetInt || !gEventSetSender) {
        return NO;
    }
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
    gEventSetInt(parent, LARA_FIELD_DISPLAY_INTEGRATED, (CFIndex)1);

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
    gEventSetInt(parent, LARA_FIELD_EVENT_MASK, (CFIndex)parentMask);
    gEventSetInt(parent, LARA_FIELD_RANGE, (CFIndex)(range ? 1 : 0));
    gEventSetInt(parent, LARA_FIELD_TOUCH, (CFIndex)(touch ? 1 : 0));
    gEventSetSender(parent, LARA_HID_DIGITIZER_SENDER_ID);
    gHIDDispatch(gHIDClient, parent);
    lara_automation_note_dispatch();
    CFRelease(child);
    CFRelease(parent);
    return YES;
}

static BOOL lara_automation_key_locked(uint32_t page, uint32_t usage, BOOL down) {
    if (!gKeyboardEvent || !gHIDDispatch || !gHIDClient) { return NO; }
    IOHIDEventRef event = gKeyboardEvent(kCFAllocatorDefault, mach_absolute_time(), page, usage, down, 0);
    if (!event) { return NO; }
    // Keyboard/consumer events do not carry the digitizer sender ID; the
    // keyboard symbol predicate therefore does not require gEventSetSender.
    gHIDDispatch(gHIDClient, event);
    lara_automation_note_dispatch();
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
        (void)handle;
    });
    return NSClassFromString(@"LSApplicationWorkspace");
}

BOOL lara_automation_is_app_control_available(void) {
    Class workspaceClass = lara_workspace_class();
    if (!workspaceClass) { return NO; }
    return ([workspaceClass respondsToSelector:NSSelectorFromString(@"defaultWorkspace")] &&
            [workspaceClass instancesRespondToSelector:NSSelectorFromString(@"openApplicationWithBundleID:")]) ? YES : NO;
}

static BOOL lara_automation_public_open_url_available(void) {
    Class appClass = NSClassFromString(@"UIApplication");
    if (!appClass) { return NO; }
    return [appClass instancesRespondToSelector:NSSelectorFromString(@"openURL:options:completionHandler:")] ? YES : NO;
}

static BOOL lara_automation_workspace_open_url_available(void) {
    Class workspaceClass = lara_workspace_class();
    if (!workspaceClass) { return NO; }
    return ([workspaceClass respondsToSelector:NSSelectorFromString(@"defaultWorkspace")] &&
            [workspaceClass instancesRespondToSelector:NSSelectorFromString(@"openURL:withOptions:")]) ? YES : NO;
}

static NSString *lara_automation_open_url_provider(void) {
    if (lara_automation_workspace_open_url_available()) { return @"workspace"; }
    if (lara_automation_public_open_url_available()) { return @"uiapplication"; }
    return @"none";
}

static BOOL lara_automation_clipboard_api_present(void) {
    Class pasteboardClass = NSClassFromString(@"UIPasteboard");
    if (!pasteboardClass) { return NO; }
    return [pasteboardClass respondsToSelector:NSSelectorFromString(@"generalPasteboard")] ? YES : NO;
}

static BOOL lara_automation_clipboard_read_api_present(void) {
    Class pasteboardClass = NSClassFromString(@"UIPasteboard");
    if (!pasteboardClass) { return NO; }
    return [pasteboardClass instancesRespondToSelector:NSSelectorFromString(@"string")] ? YES : NO;
}

NSString *lara_automation_status_json(void) {
    @autoreleasepool {
        lara_automation_init_once();
        BOOL checked = NO, entitled = NO;
        lara_automation_entitlement_state(&checked, &entitled);
        BOOL touchLoaded = NO, keyboardLoaded = NO, clientCreated = NO;
        NSUInteger loadAttempts = 0;
        NSString *clientConstructor = nil;
        @synchronized(gStateLock) {
            lara_automation_load_symbols_locked();
            touchLoaded = gTouchSymbolsLoaded;
            keyboardLoaded = gKeyboardSymbolsLoaded;
            loadAttempts = gHIDLoadAttempts;
            if (checked && entitled) {
                clientCreated = lara_automation_ensure_client_locked();
            }
            clientConstructor = gHIDClientConstructor;
        }
        BOOL authorized = (checked && entitled);
        // `available`/`keyboardAvailable` intentionally mean local preconditions
        // only; actual dispatch acceptance cannot be observed from the void
        // IOHIDEventSystemClientDispatchEvent API.
        BOOL available = authorized && clientCreated && touchLoaded;
        BOOL keyboardAvailable = authorized && clientCreated && keyboardLoaded;
        BOOL appControl = lara_automation_is_app_control_available();
        NSString *openURLProvider = lara_automation_open_url_provider();
        BOOL openURLSupported = ![openURLProvider isEqualToString:@"none"];
        BOOL clipboardSupported = lara_automation_clipboard_api_present();
        BOOL clipboardReadSupported = clipboardSupported && lara_automation_clipboard_read_api_present();

        BOOL dispatchAttempted = NO;
        NSUInteger dispatchCount = 0;
        NSString *lastOperation = nil;
        NSString *lastError = nil;
        @synchronized(gDiagnosticsLock) {
            dispatchAttempted = gDispatchAttempted;
            dispatchCount = gDispatchAttemptCount;
            lastOperation = gLastOperation;
            lastError = gLastError;
        }

        LaraAutomationGeometry geometry = lara_automation_geometry();
        NSDictionary *geometryDict = @{
            @"valid": @(geometry.valid),
            @"orientation": lara_orientation_name(geometry.orientation),
            @"screenWidth": @(geometry.valid ? geometry.screenSize.width : 0.0),
            @"screenHeight": @(geometry.valid ? geometry.screenSize.height : 0.0),
            @"fixedWidth": @(geometry.valid ? geometry.fixedSize.width : 0.0),
            @"fixedHeight": @(geometry.valid ? geometry.fixedSize.height : 0.0),
            @"source": (geometry.sceneBacked ? @"foregroundScene" : @"screenFallback"),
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
            @"openURLSupported": @(openURLSupported),
            @"openURLProvider": openURLProvider,
            @"clipboardSupported": @(clipboardSupported),
            @"clipboardReadSupported": @(clipboardReadSupported),
            @"entitlementKey": @"com.apple.private.hid.client.event-dispatch",
            @"geometry": geometryDict,
            // Honesty/diagnostic fields: these make clear that entitlement,
            // symbols and client creation are preconditions only and that
            // dispatch acceptance is unverified.
            @"availableMeaning": @"local_preconditions_only",
            @"authorizationNote": @"authorized reflects only the code-signature entitlement bit, not dispatch acceptance",
            @"dispatchVerified": @NO,
            @"dispatchVerification": @"unverified",
            @"dispatchAttempted": @(dispatchAttempted),
            @"dispatchAttemptCount": @(dispatchCount),
            @"dispatchResultCaveat": @"IOHIDEventSystemClientDispatchEvent returns void; success does not prove the system accepted the event",
            @"symbolLoadAttempts": @(loadAttempts),
            @"symbolLoadComplete": @(touchLoaded && keyboardLoaded),
            @"clientConstructor": (clientConstructor ?: (id)[NSNull null]),
            @"appControlNote": @"appControlAvailable checks API/selector presence only",
            @"lastOperation": (lastOperation ?: (id)[NSNull null]),
            @"lastError": (lastError ?: (id)[NSNull null]),
        };
        NSData *data = [NSJSONSerialization dataWithJSONObject:status options:0 error:nil];
        if (data) {
            NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (json) { return json; }
        }
        return @"{\"available\":false,\"authorized\":false,\"symbolsLoaded\":false}";
    }
}

NSString * _Nullable lara_automation_last_error(void) {
    lara_automation_init_once();
    @autoreleasepool {
        NSString *error = nil;
        @synchronized(gDiagnosticsLock) {
            error = gLastError;
        }
        return error;
    }
}

BOOL lara_automation_tap(double x, double y) {
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!isfinite(x) || !isfinite(y)) {
            lara_automation_set_diag(@"tap", @"coordinates are not finite");
            return NO;
        }
        CGPoint points[1] = { CGPointMake(x, y) };
        CGPoint normalized[1];
        if (!lara_automation_transform_points(points, normalized, 1, NULL)) {
            lara_automation_set_diag(@"tap", @"coordinates out of bounds or screen geometry unavailable");
            return NO;
        }
        if (!lara_automation_prepare_hid(YES, NO)) {
            lara_automation_set_diag(@"tap", @"HID touch preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"tap", @"tap cancelled");
                return NO;
            }
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, normalized[0].x, normalized[0].y, 0)) {
                lara_automation_set_diag(@"tap", @"failed to construct or dispatch touch down");
                return NO;
            }
            BOOL cancelled = !lara_automation_sleep_us_interruptible(45000, token);
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0);
                lara_automation_set_diag(@"tap", @"failed to construct or dispatch touch up");
                return NO;
            }
            if (cancelled) {
                lara_automation_set_diag(@"tap", @"tap cancelled");
                return NO;
            }
            lara_automation_set_diag(@"tap", nil);
            return YES;
        }
    }
}

BOOL lara_automation_long_press(double x, double y, double duration) {
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!isfinite(x) || !isfinite(y) || !isfinite(duration)) {
            lara_automation_set_diag(@"longPress", @"parameters are not finite");
            return NO;
        }
        if (duration < 0.15) { duration = 0.15; }
        if (duration > 5.0) { duration = 5.0; }
        CGPoint points[1] = { CGPointMake(x, y) };
        CGPoint normalized[1];
        if (!lara_automation_transform_points(points, normalized, 1, NULL)) {
            lara_automation_set_diag(@"longPress", @"coordinates out of bounds or screen geometry unavailable");
            return NO;
        }
        if (!lara_automation_prepare_hid(YES, NO)) {
            lara_automation_set_diag(@"longPress", @"HID touch preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"longPress", @"long press cancelled");
                return NO;
            }
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, normalized[0].x, normalized[0].y, 0)) {
                lara_automation_set_diag(@"longPress", @"failed to construct or dispatch touch down");
                return NO;
            }
            BOOL cancelled = !lara_automation_sleep_us_interruptible(
                (uint64_t)llround(duration * 1000000.0), token);
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, normalized[0].x, normalized[0].y, 0);
                lara_automation_set_diag(@"longPress", @"failed to construct or dispatch touch up");
                return NO;
            }
            if (cancelled) {
                lara_automation_set_diag(@"longPress", @"long press cancelled");
                return NO;
            }
            lara_automation_set_diag(@"longPress", nil);
            return YES;
        }
    }
}

BOOL lara_automation_swipe(double x1, double y1, double x2, double y2, double duration) {
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!isfinite(x1) || !isfinite(y1) || !isfinite(x2) || !isfinite(y2) || !isfinite(duration)) {
            lara_automation_set_diag(@"swipe", @"parameters are not finite");
            return NO;
        }
        if (duration < 0.05) { duration = 0.05; }
        if (duration > 8.0) { duration = 8.0; }
        CGPoint points[2] = { CGPointMake(x1, y1), CGPointMake(x2, y2) };
        CGPoint normalized[2];
        if (!lara_automation_transform_points(points, normalized, 2, NULL)) {
            lara_automation_set_diag(@"swipe", @"coordinates out of bounds or screen geometry unavailable");
            return NO;
        }
        if (!lara_automation_prepare_hid(YES, NO)) {
            lara_automation_set_diag(@"swipe", @"HID touch preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            double ax = normalized[0].x, ay = normalized[0].y;
            double bx = normalized[1].x, by = normalized[1].y;
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"swipe", @"swipe cancelled");
                return NO;
            }
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseDown, ax, ay, 0)) {
                lara_automation_set_diag(@"swipe", @"failed to construct or dispatch touch down");
                return NO;
            }
            const int steps = 16;
            uint64_t delayUs = (uint64_t)llround((duration * 1000000.0) / (double)(steps + 1));
            double lastX = ax, lastY = ay;
            BOOL failed = NO;
            BOOL cancelled = NO;
            for (int i = 1; i <= steps; i++) {
                double t = (double)i / (double)(steps + 1);
                double nx = ax + (bx - ax) * t;
                double ny = ay + (by - ay) * t;
                if (!lara_automation_sleep_us_interruptible(delayUs, token)) {
                    cancelled = YES;
                    break;
                }
                if (!lara_automation_touch_phase_locked(LaraTouchPhaseMove, nx, ny, 0)) {
                    failed = YES;
                    break;
                }
                lastX = nx;
                lastY = ny;
            }
            if (failed || cancelled) {
                if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, lastX, lastY, 0)) {
                    (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, lastX, lastY, 0);
                }
                lara_automation_set_diag(@"swipe", cancelled ? @"swipe cancelled"
                                                              : @"failed to construct or dispatch touch move");
                return NO;
            }
            if (!lara_automation_sleep_us_interruptible(delayUs, token)) {
                if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, lastX, lastY, 0)) {
                    (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, lastX, lastY, 0);
                }
                lara_automation_set_diag(@"swipe", @"swipe cancelled");
                return NO;
            }
            if (!lara_automation_touch_phase_locked(LaraTouchPhaseUp, bx, by, 0)) {
                (void)lara_automation_touch_phase_locked(LaraTouchPhaseUp, bx, by, 0);
                lara_automation_set_diag(@"swipe", @"failed to construct or dispatch touch up");
                return NO;
            }
            lara_automation_set_diag(@"swipe", nil);
            return YES;
        }
    }
}

BOOL lara_automation_press_home(void) {
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!lara_automation_prepare_hid(NO, YES)) {
            lara_automation_set_diag(@"pressHome", @"HID keyboard preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"pressHome", @"pressHome cancelled");
                return NO;
            }
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, YES)) {
                lara_automation_set_diag(@"pressHome", @"failed to construct or dispatch Home key down");
                return NO;
            }
            BOOL cancelled = !lara_automation_sleep_us_interruptible(30000, token);
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, NO)) {
                (void)lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, NO);
                lara_automation_set_diag(@"pressHome", @"failed to construct or dispatch Home key up");
                return NO;
            }
            if (cancelled) {
                lara_automation_set_diag(@"pressHome", @"pressHome cancelled");
                return NO;
            }
            lara_automation_set_diag(@"pressHome", nil);
            return YES;
        }
    }
}

BOOL lara_automation_press_button(const char * _Nullable name, double holdSeconds) {
    if (!name) { return NO; }
    uint32_t usage = 0;
    if (strcmp(name, "home") == 0) { usage = LARA_HID_CONSUMER_HOME; }
    else if (strcmp(name, "lock") == 0 || strcmp(name, "power") == 0) { usage = 0x30u; }
    else if (strcmp(name, "volumeUp") == 0) { usage = 0xE9u; }
    else if (strcmp(name, "volumeDown") == 0) { usage = 0xEAu; }
    else if (strcmp(name, "mute") == 0) { usage = 0xE2u; }
    else if (strcmp(name, "siri") == 0) { usage = 0xCFu; }
    else { return NO; }
    if (!isfinite(holdSeconds) || holdSeconds <= 0.0) { holdSeconds = 0.05; }
    if (holdSeconds < 0.01) { holdSeconds = 0.01; }
    if (holdSeconds > 5.0) { holdSeconds = 5.0; }
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!lara_automation_prepare_hid(NO, YES)) {
            lara_automation_set_diag(@"pressButton", @"HID keyboard preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"pressButton", @"button press cancelled");
                return NO;
            }
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, usage, YES)) {
                lara_automation_set_diag(@"pressButton", @"failed to construct or dispatch button down");
                return NO;
            }
            BOOL cancelled = !lara_automation_sleep_us_interruptible(
                (uint64_t)(holdSeconds * 1000000.0), token);
            if (!lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, usage, NO)) {
                (void)lara_automation_key_locked(LARA_HID_PAGE_CONSUMER, usage, NO);
                lara_automation_set_diag(@"pressButton", @"failed to construct or dispatch button up");
                return NO;
            }
            if (cancelled) {
                lara_automation_set_diag(@"pressButton", @"button press cancelled");
                return NO;
            }
            lara_automation_set_diag(@"pressButton", nil);
            return YES;
        }
    }
}

BOOL lara_automation_press_key(uint32_t page, uint32_t usage,
                               const uint32_t * _Nullable modifiers,
                               uint32_t modifierCount, double holdSeconds) {
    if (page == 0 || page > 0xFF) { return NO; }
    if (usage == 0 || usage > 0xFFFF) { return NO; }
    if (modifierCount > 8) { return NO; }
    if (modifierCount > 0 && !modifiers) { return NO; }
    if (!isfinite(holdSeconds) || holdSeconds <= 0.0) { holdSeconds = 0.05; }
    if (holdSeconds < 0.01) { holdSeconds = 0.01; }
    if (holdSeconds > 5.0) { holdSeconds = 5.0; }
    @autoreleasepool {
        lara_automation_init_once();
        uint64_t token = lara_automation_cancel_token();
        if (!lara_automation_prepare_hid(NO, YES)) {
            lara_automation_set_diag(@"pressKey", @"HID keyboard preconditions unavailable (entitlement, symbols, or client)");
            return NO;
        }
        @synchronized(gGestureLock) {
            if (lara_automation_cancelled(token)) {
                lara_automation_set_diag(@"pressKey", @"key press cancelled");
                return NO;
            }
            uint32_t downMods[8];
            uint32_t downCount = 0;
            BOOL keyDown = NO;
            BOOL failure = NO;
            BOOL cancelled = NO;
            for (uint32_t i = 0; i < modifierCount; i++) {
                if (lara_automation_cancelled(token)) {
                    cancelled = YES;
                    break;
                }
                uint32_t mod = modifiers[i];
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, mod, YES)) {
                    failure = YES;
                    break;
                }
                downMods[downCount++] = mod;
            }
            if (!failure && !cancelled) {
                if (!lara_automation_key_locked(page, usage, YES)) {
                    failure = YES;
                } else {
                    keyDown = YES;
                    cancelled = !lara_automation_sleep_us_interruptible(
                        (uint64_t)(holdSeconds * 1000000.0), token);
                    if (!lara_automation_key_locked(page, usage, NO)) {
                        if (!lara_automation_key_locked(page, usage, NO)) {
                            failure = YES;
                        }
                    }
                    keyDown = NO;
                }
            }
            if (keyDown) {
                if (!lara_automation_key_locked(page, usage, NO)) {
                    if (!lara_automation_key_locked(page, usage, NO)) {
                        failure = YES;
                    }
                }
            }
            for (uint32_t i = downCount; i > 0; i--) {
                uint32_t mod = downMods[i - 1];
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, mod, NO)) {
                    (void)lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, mod, NO);
                }
            }
            if (failure) {
                lara_automation_set_diag(@"pressKey", @"failed to construct or dispatch key event");
                return NO;
            }
            if (cancelled) {
                lara_automation_set_diag(@"pressKey", @"key press cancelled");
                return NO;
            }
            lara_automation_set_diag(@"pressKey", nil);
            return YES;
        }
    }
}

// ---- Clipboard ----------------------------------------------------------

static BOOL lara_clipboard_lock(void) {
    if ([NSThread isMainThread]) {
        // Never block the main thread on a background clipboard operation that
        // is itself dispatching_sync to the main queue. If busy, report it.
        return pthread_mutex_trylock(&gClipboardMutex) == 0;
    }
    return pthread_mutex_lock(&gClipboardMutex) == 0;
}

static void lara_clipboard_unlock(void) {
    pthread_mutex_unlock(&gClipboardMutex);
}

static BOOL lara_clipboard_text_matches(NSString * _Nullable readBack, NSString *text) {
    if (text.length == 0) {
        return (readBack == nil || readBack.length == 0) ? YES : NO;
    }
    return (readBack != nil && [readBack isEqualToString:text]) ? YES : NO;
}

// All of the following *_on_main helpers must be invoked on the main thread.
static LaraClipboardWriteResultObj *lara_clipboard_write_verified_on_main(NSString *text,
                                                                          BOOL capturePrevious) {
    LaraClipboardWriteResultObj *result = [LaraClipboardWriteResultObj new];
    @try {
        UIPasteboard *pasteboard = UIPasteboard.generalPasteboard;
        if (!pasteboard) {
            result.errorMessage = @"pasteboard unavailable";
            return result;
        }
        if (capturePrevious) {
            NSArray *items = pasteboard.items;
            result.previousItems = items ? [items copy] : @[];
        }
        NSInteger beforeCount = pasteboard.changeCount;
        pasteboard.string = text;
        NSInteger afterCount = pasteboard.changeCount;
        NSString *readBack = pasteboard.string;
        if (afterCount != beforeCount) {
            result.newChangeCount = afterCount;
        }
        if (afterCount == beforeCount) {
            result.errorMessage = @"pasteboard write did not advance changeCount (rejected or restricted)";
            return result;
        }
        if (!lara_clipboard_text_matches(readBack, text)) {
            result.errorMessage = @"pasteboard read-back did not match written text";
            return result;
        }
        result.ok = YES;
    } @catch (NSException *exception) {
        result.errorMessage = [NSString stringWithFormat:@"pasteboard write exception: %@", exception.name];
    }
    return result;
}

static NSString * _Nullable lara_clipboard_verify_matches_on_main(NSString *text,
                                                                   NSInteger expectedChangeCount) {
    @try {
        UIPasteboard *pasteboard = UIPasteboard.generalPasteboard;
        if (!pasteboard) { return @"pasteboard unavailable"; }
        if (pasteboard.changeCount != expectedChangeCount) {
            return @"pasteboard changed since automation write";
        }
        if (!lara_clipboard_text_matches(pasteboard.string, text)) {
            return @"pasteboard content no longer matches automation text";
        }
        return nil;
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"pasteboard verification exception: %@", exception.name];
    }
}

static NSString * _Nullable lara_clipboard_restore_on_main(NSArray * _Nullable savedItems,
                                                            NSInteger expectedChangeCount) {
    @try {
        UIPasteboard *pasteboard = UIPasteboard.generalPasteboard;
        if (!pasteboard) { return @"pasteboard unavailable"; }
        if (pasteboard.changeCount != expectedChangeCount) {
            // Another writer changed the clipboard; do not clobber it.
            return @"pasteboard changed before restore";
        }
        NSInteger beforeCount = pasteboard.changeCount;
        if (savedItems.count > 0) {
            pasteboard.items = savedItems;
        } else {
            pasteboard.items = @[];
        }
        if (pasteboard.changeCount == beforeCount) {
            return @"pasteboard restore did not persist";
        }
        return nil;
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"pasteboard restore exception: %@", exception.name];
    }
}

static LaraClipboardReadResultObj *lara_clipboard_read_on_main(void) {
    LaraClipboardReadResultObj *result = [LaraClipboardReadResultObj new];
    result.result = LaraClipboardReadUnavailable;
    @try {
        UIPasteboard *pasteboard = UIPasteboard.generalPasteboard;
        if (!pasteboard) {
            result.errorMessage = @"pasteboard unavailable";
            return result;
        }
        NSInteger itemCount = pasteboard.numberOfItems;
        NSString *string = pasteboard.string;
        if (string == nil) {
            if (itemCount == 0) {
                result.result = LaraClipboardReadText;
                result.text = @"";
            } else {
                result.result = LaraClipboardReadNonText;
                result.errorMessage = @"clipboard has no text representation";
            }
            return result;
        }
        NSUInteger bytes = [string lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (bytes > kLaraAutomationMaxClipboardBytes) {
            result.result = LaraClipboardReadTooLarge;
            result.errorMessage = [NSString stringWithFormat:
                @"clipboard text exceeds %lu byte limit",
                (unsigned long)kLaraAutomationMaxClipboardBytes];
            return result;
        }
        result.result = LaraClipboardReadText;
        result.text = string;
        return result;
    } @catch (NSException *exception) {
        result.result = LaraClipboardReadUnavailable;
        result.errorMessage = [NSString stringWithFormat:@"pasteboard read exception: %@", exception.name];
        return result;
    }
}

static LaraClipboardReadResultObj *lara_clipboard_read_locked(void) {
    __block LaraClipboardReadResultObj *result = nil;
    if ([NSThread isMainThread]) {
        result = lara_clipboard_read_on_main();
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                result = lara_clipboard_read_on_main();
            }
        });
    }
    return result;
}

static BOOL lara_automation_send_paste_text_locked(NSString *text, uint64_t token) {
    if (lara_automation_cancelled(token)) {
        lara_automation_set_diag(@"typeText", @"typeText cancelled");
        return NO;
    }
    if (!lara_automation_prepare_hid(NO, YES)) {
        lara_automation_set_diag(@"typeText", @"HID keyboard preconditions unavailable (entitlement, symbols, or client)");
        return NO;
    }
    if (lara_automation_cancelled(token)) {
        lara_automation_set_diag(@"typeText", @"typeText cancelled");
        return NO;
    }

    __block LaraClipboardWriteResultObj *writeResult = nil;
    if ([NSThread isMainThread]) {
        writeResult = lara_clipboard_write_verified_on_main(text, YES);
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                writeResult = lara_clipboard_write_verified_on_main(text, YES);
            }
        });
    }
    if (!writeResult.ok) {
        if (writeResult.previousItems != nil && writeResult.newChangeCount != 0) {
            // The write advanced changeCount but failed verification; try to
            // restore the original items so automation text is not left behind.
            __block NSString *rollbackError = nil;
            if ([NSThread isMainThread]) {
                rollbackError = lara_clipboard_restore_on_main(writeResult.previousItems,
                                                               writeResult.newChangeCount);
            } else {
                dispatch_sync(dispatch_get_main_queue(), ^{
                    @autoreleasepool {
                        rollbackError = lara_clipboard_restore_on_main(writeResult.previousItems,
                                                                       writeResult.newChangeCount);
                    }
                });
            }
            if (rollbackError) {
                @synchronized(gDiagnosticsLock) { gLastTextClipboardRestored = NO; }
            }
        }
        lara_automation_set_diag(@"typeText", writeResult.errorMessage ?: @"pasteboard write verification failed");
        return NO;
    }
    NSArray *savedItems = writeResult.previousItems;
    NSInteger expectedChangeCount = writeResult.newChangeCount;

    BOOL keyOK = NO;
    NSString *keyFailure = nil;
    // Verify the pasteboard on the main thread BEFORE taking gGestureLock:
    // main-thread gesture entry points acquire gGestureLock, so holding it
    // across dispatch_sync(main) would deadlock.
    __block NSString *verifyError = nil;
    if (lara_automation_cancelled(token)) {
        keyFailure = @"typeText cancelled";
    } else if ([NSThread isMainThread]) {
        verifyError = lara_clipboard_verify_matches_on_main(text, expectedChangeCount);
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                verifyError = lara_clipboard_verify_matches_on_main(text, expectedChangeCount);
            }
        });
    }
    if (!keyFailure && verifyError) {
        keyFailure = [NSString stringWithFormat:@"pasteboard verification before paste failed: %@", verifyError];
    }
    if (!keyFailure) {
        @synchronized(gGestureLock) {
            BOOL cmdDown = NO, vDown = NO;
            do {
                if (lara_automation_cancelled(token)) {
                    keyFailure = @"typeText cancelled";
                    break;
                }
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, YES)) {
                    keyFailure = @"failed to construct or dispatch Cmd key down";
                    break;
                }
                cmdDown = YES;
                if (!lara_automation_sleep_us_interruptible(30000, token)) {
                    keyFailure = @"typeText cancelled";
                    break;
                }
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, YES)) {
                    keyFailure = @"failed to construct or dispatch V key down";
                    break;
                }
                vDown = YES;
                if (!lara_automation_sleep_us_interruptible(30000, token)) {
                    keyFailure = @"typeText cancelled";
                    break;
                }
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO)) {
                    keyFailure = @"failed to construct or dispatch V key up";
                    break;
                }
                vDown = NO;
                if (!lara_automation_sleep_us_interruptible(30000, token)) {
                    keyFailure = @"typeText cancelled";
                    break;
                }
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO)) {
                    keyFailure = @"failed to construct or dispatch Cmd key up";
                    break;
                }
                cmdDown = NO;
                keyOK = YES;
            } while (0);
            if (vDown) {
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO)) {
                    (void)lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO);
                }
            }
            if (cmdDown) {
                if (!lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO)) {
                    (void)lara_automation_key_locked(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO);
                }
            }
        }
    }

    // Give the foreground app a short window to service the paste before
    // restoring the previous clipboard items (prevents the injected text from
    // staying pasteable). The restore only touches the clipboard if its
    // changeCount still matches our verified write. Cancellation cuts the wait
    // short but still restores the clipboard.
    if (keyOK) {
        (void)lara_automation_sleep_us_interruptible(150000, token);
    }
    __block NSString *restoreError = nil;
    if ([NSThread isMainThread]) {
        restoreError = lara_clipboard_restore_on_main(savedItems, expectedChangeCount);
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                restoreError = lara_clipboard_restore_on_main(savedItems, expectedChangeCount);
            }
        });
    }

    @synchronized(gDiagnosticsLock) {
        gLastTextClipboardRestored = (restoreError == nil) ? YES : NO;
    }
    if (!keyOK) {
        lara_automation_set_diag(@"typeText", keyFailure ?: @"HID keyboard dispatch failed");
        return NO;
    }
    if (restoreError) {
        lara_automation_set_diag(@"typeText", [NSString stringWithFormat:
            @"text dispatched; previous clipboard restore failed: %@", restoreError]);
    } else {
        lara_automation_set_diag(@"typeText", nil);
    }
    return YES;
}

BOOL lara_automation_last_text_clipboard_restored(void) {
    lara_automation_init_once();
    @synchronized(gDiagnosticsLock) {
        return gLastTextClipboardRestored;
    }
}

BOOL lara_automation_type_text(const char * _Nullable text) {
    lara_automation_init_once();
    @synchronized(gDiagnosticsLock) {
        // No clipboard mutation has happened yet for this attempt.
        gLastTextClipboardRestored = YES;
    }
    if (!text) {
        lara_automation_set_diag(@"typeText", @"text is NULL");
        return NO;
    }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *string = [NSString stringWithUTF8String:text];
        if (!string) {
            lara_automation_set_diag(@"typeText", @"text is not valid UTF-8");
            return NO;
        }
        if (string.length == 0) {
            lara_automation_set_diag(@"typeText", @"text must not be empty");
            return NO;
        }
        uint64_t token = lara_automation_cancel_token();
        if (!lara_clipboard_lock()) {
            lara_automation_set_diag(@"typeText", @"clipboard is busy (main-thread call while another clipboard operation is in progress)");
            return NO;
        }
        BOOL ok = lara_automation_send_paste_text_locked(string, token);
        lara_clipboard_unlock();
        return ok;
    }
}

BOOL lara_automation_set_clipboard(const char * _Nullable text) {
    if (!text) {
        lara_automation_init_once();
        lara_automation_set_diag(@"setClipboard", @"text is NULL");
        return NO;
    }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *string = [NSString stringWithUTF8String:text];
        if (!string) {
            lara_automation_set_diag(@"setClipboard", @"text is not valid UTF-8");
            return NO;
        }
        if (!lara_clipboard_lock()) {
            lara_automation_set_diag(@"setClipboard", @"clipboard is busy (main-thread call while another clipboard operation is in progress)");
            return NO;
        }
        __block LaraClipboardWriteResultObj *writeResult = nil;
        if ([NSThread isMainThread]) {
            writeResult = lara_clipboard_write_verified_on_main(string, NO);
        } else {
            dispatch_sync(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    writeResult = lara_clipboard_write_verified_on_main(string, NO);
                }
            });
        }
        BOOL ok = writeResult.ok;
        lara_clipboard_unlock();
        if (!ok) {
            lara_automation_set_diag(@"setClipboard", writeResult.errorMessage ?: @"pasteboard write verification failed");
            return NO;
        }
        lara_automation_set_diag(@"setClipboard", nil);
        return YES;
    }
}

LaraClipboardReadResult lara_automation_read_clipboard(NSString * _Nullable * _Nullable outText) {
    if (outText) { *outText = nil; }
    lara_automation_init_once();
    @autoreleasepool {
        if (!lara_clipboard_lock()) {
            lara_automation_set_diag(@"getClipboard", @"clipboard is busy (main-thread call while another clipboard operation is in progress)");
            return LaraClipboardReadUnavailable;
        }
        LaraClipboardReadResultObj *result = lara_clipboard_read_locked();
        lara_clipboard_unlock();
        if (result.result == LaraClipboardReadText) {
            if (outText) { *outText = result.text; }
            lara_automation_set_diag(@"getClipboard", nil);
        } else {
            lara_automation_set_diag(@"getClipboard", result.errorMessage ?: @"clipboard read failed");
        }
        return result.result;
    }
}

NSString * _Nullable lara_automation_get_clipboard(void) {
    NSString *text = nil;
    LaraClipboardReadResult result = lara_automation_read_clipboard(&text);
    return (result == LaraClipboardReadText) ? text : nil;
}

BOOL lara_automation_open_app(const char * _Nullable bundleIdentifier) {
    if (!bundleIdentifier || !bundleIdentifier[0]) { return NO; }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *bundle = [NSString stringWithUTF8String:bundleIdentifier];
        if (!bundle || bundle.length == 0) {
            lara_automation_set_diag(@"app.launch", @"bundle identifier is not valid UTF-8");
            return NO;
        }
        BOOL result = NO;
        @try {
            Class workspaceClass = lara_workspace_class();
            if (!workspaceClass) {
                lara_automation_set_diag(@"app.launch", @"LSApplicationWorkspace unavailable");
                return NO;
            }
            SEL defaultSel = NSSelectorFromString(@"defaultWorkspace");
            if (![workspaceClass respondsToSelector:defaultSel]) {
                lara_automation_set_diag(@"app.launch", @"LSApplicationWorkspace defaultWorkspace unavailable");
                return NO;
            }
            IMP defaultImp = class_getMethodImplementation(object_getClass((id)workspaceClass), defaultSel);
            if (!defaultImp) {
                lara_automation_set_diag(@"app.launch", @"LSApplicationWorkspace defaultWorkspace IMP unavailable");
                return NO;
            }
            id (*defaultFn)(id, SEL) = (void *)defaultImp;
            id workspace = defaultFn((id)workspaceClass, defaultSel);
            if (!workspace) {
                lara_automation_set_diag(@"app.launch", @"LSApplicationWorkspace defaultWorkspace returned nil");
                return NO;
            }
            SEL openSel = NSSelectorFromString(@"openApplicationWithBundleID:");
            if (![workspace respondsToSelector:openSel]) {
                lara_automation_set_diag(@"app.launch", @"openApplicationWithBundleID: unavailable");
                return NO;
            }
            IMP openImp = class_getMethodImplementation(object_getClass(workspace), openSel);
            if (!openImp) {
                lara_automation_set_diag(@"app.launch", @"openApplicationWithBundleID: IMP unavailable");
                return NO;
            }
            BOOL (*openFn)(id, SEL, NSString *) = (void *)openImp;
            result = openFn(workspace, openSel, bundle) ? YES : NO;
        } @catch (NSException *exception) {
            lara_automation_set_diag(@"app.launch", [NSString stringWithFormat:@"exception %@", exception.name]);
            return NO;
        }
        lara_automation_set_diag(@"app.launch", result ? nil : @"openApplicationWithBundleID: returned NO");
        return result;
    }
}

static BOOL lara_automation_open_url_public(NSURL *url) {
    if ([NSThread isMainThread]) {
        UIApplication *app = UIApplication.sharedApplication;
        if (!app) { return NO; }
        NSLock *lock = [NSLock new];
        __block BOOL done = NO;
        __block BOOL opened = NO;
        [app openURL:url options:@{} completionHandler:^(BOOL success) {
            [lock lock];
            opened = success;
            done = YES;
            [lock unlock];
        }];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
        for (;;) {
            [lock lock];
            BOOL finished = done;
            [lock unlock];
            if (finished) { break; }
            if ([deadline timeIntervalSinceNow] <= 0.0) { break; }
            @autoreleasepool {
                [[NSRunLoop mainRunLoop] runMode:NSRunLoopCommonModes
                                      beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
            }
        }
        [lock lock];
        BOOL finished = done;
        BOOL result = opened;
        [lock unlock];
        return (finished && result) ? YES : NO;
    }
    NSLock *lock = [NSLock new];
    __block BOOL done = NO;
    __block BOOL opened = NO;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            UIApplication *app = UIApplication.sharedApplication;
            if (!app) {
                [lock lock];
                done = YES;
                opened = NO;
                [lock unlock];
                dispatch_semaphore_signal(semaphore);
                return;
            }
            [app openURL:url options:@{} completionHandler:^(BOOL success) {
                [lock lock];
                opened = success;
                done = YES;
                [lock unlock];
                dispatch_semaphore_signal(semaphore);
            }];
        }
    });
    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(semaphore, timeout) != 0) { return NO; }
    [lock lock];
    BOOL finished = done;
    BOOL result = opened;
    [lock unlock];
    return (finished && result) ? YES : NO;
}

BOOL lara_automation_open_url(const char * _Nullable urlString) {
    if (!urlString || !urlString[0]) { return NO; }
    lara_automation_init_once();
    @autoreleasepool {
        NSString *str = [NSString stringWithUTF8String:urlString];
        if (!str || str.length == 0) {
            lara_automation_set_diag(@"app.openURL", @"URL is not valid UTF-8");
            return NO;
        }
        NSURL *url = [NSURL URLWithString:str];
        if (!url || url.scheme.length == 0) {
            lara_automation_set_diag(@"app.openURL", @"URL is invalid or has no scheme");
            return NO;
        }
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
        if (openedViaWorkspace) {
            lara_automation_set_diag(@"app.openURL", nil);
            return YES;
        }
        BOOL opened = lara_automation_open_url_public(url);
        lara_automation_set_diag(@"app.openURL", opened ? nil : @"workspace and UIApplication openURL fallback did not confirm opening");
        return opened;
    }
}
