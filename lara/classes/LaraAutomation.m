//
//  LaraAutomation.m
//  lara-f2
//
//  Experimental UI automation primitives used by the daemon JSON-RPC bridge.
//  Private IOKit HID APIs are resolved dynamically so the app still links
//  cleanly against the public SDK. HID dispatch requires the calling process
//  to be authorized by the platform; the daemon reports failures instead of
//  crashing if unavailable.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach_time.h>
#import <string.h>
#import <unistd.h>
#import <dispatch/dispatch.h>

@class LSApplicationWorkspace;

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)openApplicationWithBundleID:(NSString *)bundleIdentifier;
- (BOOL)openURL:(NSURL *)url withOptions:(NSDictionary *)options;
- (BOOL)openSensitiveURL:(NSURL *)url withOptions:(NSDictionary *)options;
@end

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
static LaraHIDDispatchFn gHIDDispatch;
static IOHIDEventSystemClientRef gHIDClient;
static BOOL gHIDLoaded;
static NSObject *gAutomationLock;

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

static void lara_automation_init_locked(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gAutomationLock = [NSObject new];
    });
}

static void lara_automation_load_hid_locked(void) {
    if (gHIDLoaded) return;
    void *handle = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!handle) handle = RTLD_DEFAULT;
    void *sym;
#define LARA_LOAD(dst, name) do { \
        sym = dlsym(handle, #name); \
        if (!sym) sym = dlsym(RTLD_DEFAULT, #name); \
        if (sym) memcpy(&(dst), &sym, sizeof(sym)); \
    } while (0)
    LARA_LOAD(gDigitizerEvent, IOHIDEventCreateDigitizerEvent);
    LARA_LOAD(gFingerEvent, IOHIDEventCreateDigitizerFingerEvent);
    LARA_LOAD(gKeyboardEvent, IOHIDEventCreateKeyboardEvent);
    LARA_LOAD(gEventSetInt, IOHIDEventSetIntegerValue);
    LARA_LOAD(gEventSetFloat, IOHIDEventSetFloatValue);
    LARA_LOAD(gEventAppend, IOHIDEventAppendEvent);
    LARA_LOAD(gEventSetSender, IOHIDEventSetSenderID);
    LARA_LOAD(gHIDClientCreate, IOHIDEventSystemClientCreate);
    LARA_LOAD(gHIDDispatch, IOHIDEventSystemClientDispatchEvent);
#undef LARA_LOAD
    gHIDLoaded = (gDigitizerEvent && gFingerEvent && gKeyboardEvent &&
                  gEventSetInt && gEventSetFloat && gEventAppend &&
                  gHIDClientCreate && gHIDDispatch);
    if (gHIDLoaded && !gHIDClient) {
        gHIDClient = gHIDClientCreate(kCFAllocatorDefault);
    }
}

static CGSize lara_automation_screen_size(void) {
    __block CGSize size = CGSizeMake(390.0, 844.0);
    if ([NSThread isMainThread]) {
        size = UIScreen.mainScreen.bounds.size;
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            size = UIScreen.mainScreen.bounds.size;
        });
    }
    if (size.width <= 0 || size.height <= 0) size = CGSizeMake(390.0, 844.0);
    return size;
}

static BOOL lara_automation_touch_phase(uint32_t phase, double nx, double ny, uint32_t finger) {
    if (!gHIDClient || !gHIDDispatch) return NO;
    uint64_t ts = mach_absolute_time();
    BOOL down = (phase == 0); // 0=down, 1=move, 2=up
    uint32_t childMask = down ? (LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH)
                              : (phase == 1 ? LARA_HID_EVENT_POSITION
                                            : (LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH));
    Boolean range = (phase == 2) ? false : true;
    Boolean touch = (phase == 2) ? false : true;

    IOHIDEventRef parent = gDigitizerEvent(kCFAllocatorDefault, ts, LARA_HID_TRANSDUCER_HAND,
        0, 0, childMask, 0, 0, 0, 0, 0, 0, range, touch, 0);
    if (!parent) return NO;
    if (gEventSetInt) gEventSetInt(parent, LARA_FIELD_DISPLAY_INTEGRATED, 1);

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
    uint32_t parentMask = (phase == 1) ? LARA_HID_EVENT_POSITION
        : (LARA_HID_EVENT_RANGE | LARA_HID_EVENT_TOUCH | LARA_HID_EVENT_IDENTITY);
    if (gEventSetInt) {
        gEventSetInt(parent, LARA_FIELD_EVENT_MASK, (int)parentMask);
        gEventSetInt(parent, LARA_FIELD_RANGE, range ? 1 : 0);
        gEventSetInt(parent, LARA_FIELD_TOUCH, touch ? 1 : 0);
    }
    if (gEventSetSender) gEventSetSender(parent, LARA_HID_DIGITIZER_SENDER_ID);
    gHIDDispatch(gHIDClient, parent);
    CFRelease(child);
    CFRelease(parent);
    return YES;
}

static BOOL lara_automation_key(uint32_t page, uint32_t usage, BOOL down) {
    if (!gHIDClient || !gHIDDispatch || !gKeyboardEvent) return NO;
    IOHIDEventRef event = gKeyboardEvent(kCFAllocatorDefault, mach_absolute_time(), page, usage, down, 0);
    if (!event) return NO;
    if (gEventSetSender) gEventSetSender(event, LARA_HID_DIGITIZER_SENDER_ID);
    gHIDDispatch(gHIDClient, event);
    CFRelease(event);
    return YES;
}

BOOL lara_automation_is_available(void) {
    lara_automation_init_locked();
    @synchronized(gAutomationLock) {
        lara_automation_load_hid_locked();
        return gHIDLoaded && gHIDClient != NULL;
    }
}

BOOL lara_automation_tap(double x, double y) {
    lara_automation_init_locked();
    @synchronized(gAutomationLock) {
        lara_automation_load_hid_locked();
        if (!gHIDLoaded || !gHIDClient) return NO;
        CGSize size = lara_automation_screen_size();
        double nx = x / size.width, ny = y / size.height;
        if (!lara_automation_touch_phase(0, nx, ny, 0)) return NO;
        usleep(45000);
        if (!lara_automation_touch_phase(2, nx, ny, 0)) return NO;
        return YES;
    }
}

BOOL lara_automation_long_press(double x, double y, double duration) {
    lara_automation_init_locked();
    @synchronized(gAutomationLock) {
        lara_automation_load_hid_locked();
        if (!gHIDLoaded || !gHIDClient) return NO;
        CGSize size = lara_automation_screen_size();
        double nx = x / size.width, ny = y / size.height;
        if (duration < 0.15) duration = 0.15;
        if (duration > 5.0) duration = 5.0;
        if (!lara_automation_touch_phase(0, nx, ny, 0)) return NO;
        usleep((useconds_t)(duration * 1000000.0));
        return lara_automation_touch_phase(2, nx, ny, 0);
    }
}

BOOL lara_automation_swipe(double x1, double y1, double x2, double y2, double duration) {
    lara_automation_init_locked();
    @synchronized(gAutomationLock) {
        lara_automation_load_hid_locked();
        if (!gHIDLoaded || !gHIDClient) return NO;
        CGSize size = lara_automation_screen_size();
        if (duration < 0.05) duration = 0.05;
        if (duration > 8.0) duration = 8.0;
        double ax = x1 / size.width, ay = y1 / size.height;
        double bx = x2 / size.width, by = y2 / size.height;
        if (!lara_automation_touch_phase(0, ax, ay, 0)) return NO;
        const int steps = 16;
        useconds_t delay = (useconds_t)((duration * 1000000.0) / (steps + 1));
        for (int i = 1; i <= steps; i++) {
            double t = (double)i / (double)(steps + 1);
            double nx = ax + (bx - ax) * t;
            double ny = ay + (by - ay) * t;
            usleep(delay);
            if (!lara_automation_touch_phase(1, nx, ny, 0)) return NO;
        }
        usleep(delay);
        return lara_automation_touch_phase(2, bx, by, 0);
    }
}

BOOL lara_automation_press_home(void) {
    lara_automation_init_locked();
    @synchronized(gAutomationLock) {
        lara_automation_load_hid_locked();
        if (!gHIDLoaded || !gHIDClient) return NO;
        if (!lara_automation_key(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, YES)) return NO;
        usleep(30000);
        return lara_automation_key(LARA_HID_PAGE_CONSUMER, LARA_HID_CONSUMER_HOME, NO);
    }
}

BOOL lara_automation_type_text(const char *text) {
    if (!text) return NO;
    @autoreleasepool {
        UIPasteboard.generalPasteboard.string = [NSString stringWithUTF8String:text] ?: @"";
        lara_automation_init_locked();
        @synchronized(gAutomationLock) {
            lara_automation_load_hid_locked();
            if (!gHIDLoaded || !gHIDClient) return NO;
            // Paste via Cmd+V so arbitrary Unicode/emoji works through the
            // same hardware path as a physical keyboard.
            if (!lara_automation_key(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, YES)) return NO;
            usleep(30000);
            if (!lara_automation_key(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, YES)) return NO;
            usleep(30000);
            if (!lara_automation_key(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_V, NO)) return NO;
            usleep(30000);
            return lara_automation_key(LARA_HID_PAGE_KEYBOARD, LARA_HID_KEY_CMD, NO);
        }
    }
}

BOOL lara_automation_set_clipboard(const char *text) {
    if (!text) return NO;
    @autoreleasepool {
        UIPasteboard.generalPasteboard.string = [NSString stringWithUTF8String:text] ?: @"";
    }
    return YES;
}

NSString * _Nullable lara_automation_get_clipboard(void) {
    @autoreleasepool {
        return UIPasteboard.generalPasteboard.string;
    }
}

BOOL lara_automation_open_app(const char *bundleIdentifier) {
    if (!bundleIdentifier || !bundleIdentifier[0]) return NO;
    @autoreleasepool {
        Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
        if (!workspaceClass) return NO;
        SEL defaultSel = NSSelectorFromString(@"defaultWorkspace");
        IMP defaultImp = [workspaceClass methodForSelector:defaultSel];
        if (!defaultImp) return NO;
        id (*defaultFn)(id, SEL) = (void *)defaultImp;
        id workspace = defaultFn((id)workspaceClass, defaultSel);
        if (!workspace) return NO;
        SEL openSel = NSSelectorFromString(@"openApplicationWithBundleID:");
        IMP openImp = [workspace methodForSelector:openSel];
        if (!openImp) return NO;
        BOOL (*openFn)(id, SEL, NSString *) = (void *)openImp;
        NSString *bundle = [NSString stringWithUTF8String:bundleIdentifier];
        return openFn(workspace, openSel, bundle);
    }
}

BOOL lara_automation_open_url(const char *urlString) {
    if (!urlString || !urlString[0]) return NO;
    @autoreleasepool {
        NSString *str = [NSString stringWithUTF8String:urlString];
        NSURL *url = str ? [NSURL URLWithString:str] : nil;
        if (!url) return NO;
        Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
        if (workspaceClass) {
            SEL defaultSel = NSSelectorFromString(@"defaultWorkspace");
            IMP defaultImp = [workspaceClass methodForSelector:defaultSel];
            if (defaultImp) {
                id (*defaultFn)(id, SEL) = (void *)defaultImp;
                id workspace = defaultFn((id)workspaceClass, defaultSel);
                for (NSString *name in @[@"openSensitiveURL:withOptions:", @"openURL:withOptions:"]) {
                    SEL sel = NSSelectorFromString(name);
                    IMP imp = [workspace methodForSelector:sel];
                    if (!imp) continue;
                    BOOL (*fn)(id, SEL, NSURL *, NSDictionary *) = (void *)imp;
                    if (fn(workspace, sel, url, @{})) return YES;
                }
            }
        }
        __block BOOL ok = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication.sharedApplication openURL:url options:@{} completionHandler:^(BOOL success) {
                ok = success;
                dispatch_semaphore_signal(sem);
            }];
        });
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
        return ok;
    }
}
