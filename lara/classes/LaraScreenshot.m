//
//  LaraScreenshot.m
//  lara-f2
//
//  Multi-tier native screen capture used by the daemon JSON-RPC bridge.
//
//  All private symbols are resolved with dlsym at runtime; no private headers
//  are imported and unavailable symbols are simply reported as unavailable.
//
//  Tiers (first usable result wins):
//    1. UIKit `_UICreateScreenUIImage` (returns a +1 UIImage)
//    2. UIKit `_UICreateScreenUIImageWithRotation(NO)` (same, fixed orientation)
//    3. QuartzCore `CARenderServerCaptureDisplay` (returns a +1 CGImage)
//    4. UIKit `UIWindow +createScreenIOSurface` + `UICreateCGImageFromIOSurface`
//    5. QuartzCore `CARenderServerRenderDisplay` into an IOSurface
//
//  Captured images are redrawn with the current interface orientation applied
//  (and optional maxWidth downscale), then always converted to an explicit
//  8-bit standard-range sRGB bitmap before encoding with UIImagePNGRepresentation
//  / UIImageJPEGRepresentation. This avoids 16-bit / wide-gamut / non-sRGB
//  capture buffers failing encoding or producing off-color output and handles
//  orientation consistently across strategies.
//
//  Orientation metadata uses UIKit UIInterfaceOrientation naming (the same
//  convention as uiAutomation.geometry.orientation). LandscapeLeft maps to
//  +90 degrees in UIKit's y-down context and LandscapeRight to -90 degrees.
//
//  Capture work is serialized by gShotCaptureMutex. Main-thread callers never
//  block on that mutex (they try-lock and report busy), and background callers
//  dispatch to main asynchronously with a bounded capture timeout instead of
//  holding the mutex across dispatch_sync(main), so a main-thread API call
//  cannot deadlock with a background request.
//

#import "LaraScreenshot.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <string.h>
#import <math.h>
#import <stdint.h>
#import <limits.h>
#import <errno.h>
#import <time.h>
#import <pthread.h>
#import <dispatch/dispatch.h>

static NSString * const LaraScreenshotErrorDomain = @"com.roooot.lara.screenshot";

typedef NS_ENUM(NSInteger, LaraScreenshotErrorCode) {
    LaraScreenshotErrorInvalidParameters = 1,
    LaraScreenshotErrorUnavailable = 2,
    LaraScreenshotErrorCaptureFailed = 3,
    LaraScreenshotErrorRenderFailed = 4,
    LaraScreenshotErrorEncodeFailed = 5,
};

NS_ASSUME_NONNULL_BEGIN

// Raw ownership: both UIKit capture functions are documented/historically
// retained (+1), so callers bridge-transfer the returned pointer. Using raw
// `const void *` avoids ARC guessing ownership of indirect C function calls.
typedef void * _Nullable (*LaraRawScreenImageFn)(void);
typedef void * _Nullable (*LaraRawScreenImageRotationFn)(BOOL);
typedef CGImageRef _Nullable (*LaraRenderServerCaptureDisplayFn)(uint32_t serverPort,
                                                                  CFStringRef _Nullable displayName,
                                                                  CFDictionaryRef _Nullable options);
typedef void (*LaraRenderServerRenderDisplayFn)(uint32_t serverPort,
                                                CFStringRef _Nullable displayName,
                                                void * _Nullable surface,
                                                int x, int y);
typedef CGImageRef _Nullable (*LaraCreateCGImageFromIOSurfaceFn)(const void * _Nullable surface);
typedef void * _Nullable (*LaraIOSurfaceCreateFn)(CFDictionaryRef _Nullable properties);
typedef int32_t (*LaraIOSurfaceLockFn)(void * _Nullable surface, uint32_t options, uint32_t * _Nullable seed);
typedef int32_t (*LaraIOSurfaceUnlockFn)(void * _Nullable surface, uint32_t options, uint32_t * _Nullable seed);
typedef void * _Nullable (*LaraIOSurfaceGetBaseAddressFn)(void * _Nullable surface);
typedef size_t (*LaraIOSurfaceGetBytesPerRowFn)(void * _Nullable surface);

static LaraRawScreenImageFn gCreateScreenImage;
static LaraRawScreenImageRotationFn gCreateScreenImageWithRotation;
static LaraRenderServerCaptureDisplayFn gRenderServerCaptureDisplay;
static LaraRenderServerRenderDisplayFn gRenderServerRenderDisplay;
static LaraCreateCGImageFromIOSurfaceFn gCreateCGImageFromIOSurface;
static LaraIOSurfaceCreateFn gIOSurfaceCreate;
static LaraIOSurfaceLockFn gIOSurfaceLock;
static LaraIOSurfaceUnlockFn gIOSurfaceUnlock;
static LaraIOSurfaceGetBaseAddressFn gIOSurfaceGetBaseAddress;
static LaraIOSurfaceGetBytesPerRowFn gIOSurfaceGetBytesPerRow;

static dispatch_once_t gScreenshotOnce;
static NSObject *gScreenshotStateLock;
static pthread_mutex_t gShotCaptureMutex = PTHREAD_MUTEX_INITIALIZER;
static NSString * _Nullable gScreenshotLastError;
static NSString * _Nullable gScreenshotLastStrategy;
static BOOL gScreenshotHasLastResult;
static BOOL gScreenshotLastSucceeded;

static const uint32_t kLaraIOSurfacePixelFormatBGRA = 0x42475241u; // 'BGRA'
static const uint32_t kLaraIOSurfaceLockReadOnly = 0x00000001u;
static const double kLaraScreenshotMaxWidthLimit = 8192.0;
static const size_t kLaraScreenshotMaxDimension = 16384;
static const double kLaraScreenshotMaxPixels = 64.0 * 1024.0 * 1024.0;
static const NSUInteger kLaraScreenshotMaxEncodedBytes = 32u * 1024u * 1024u;
static const NSTimeInterval kLaraScreenshotLockTimeoutSeconds = 12.0;
static const NSTimeInterval kLaraScreenshotCaptureTimeoutSeconds = 10.0;

typedef struct {
    BOOL valid;
    BOOL mainScreen;
    BOOL foregroundScene;
    CGSize pixelSize;
    UIInterfaceOrientation orientation;
} LaraScreenshotTarget;

@interface LaraScreenshotCaptureBox : NSObject
@property (atomic, getter=isCancelled) BOOL cancelled;
@property (nonatomic, strong, nullable) UIImage *captured;
@property (nonatomic, copy, nullable) NSArray<NSString *> *attempts;
@property (nonatomic, copy, nullable) NSString *strategy;
@property (nonatomic) UIInterfaceOrientation orientation;
@end
@implementation LaraScreenshotCaptureBox
@end

static void lara_shot_load(void *handle, const char *name, void *dst, size_t dstSize) {
    void *sym = dlsym(handle, name);
    if (!sym && handle != RTLD_DEFAULT) {
        sym = dlsym(RTLD_DEFAULT, name);
    }
    if (sym) {
        memcpy(dst, &sym, MIN(dstSize, sizeof(sym)));
    }
}

static void lara_screenshot_init(void) {
    dispatch_once(&gScreenshotOnce, ^{
        gScreenshotStateLock = [NSObject new];

        void *uikit = dlopen("/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore",
                             RTLD_LAZY | RTLD_LOCAL);
        if (!uikit) {
            uikit = dlopen("/System/Library/Frameworks/UIKit.framework/UIKit",
                           RTLD_LAZY | RTLD_LOCAL);
        }
        if (!uikit) { uikit = RTLD_DEFAULT; }

        void *quartz = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
                              RTLD_LAZY | RTLD_LOCAL);
        if (!quartz) { quartz = RTLD_DEFAULT; }

        void *iosurface = dlopen("/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface",
                                 RTLD_LAZY | RTLD_LOCAL);
        if (!iosurface) {
            iosurface = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface",
                               RTLD_LAZY | RTLD_LOCAL);
        }
        if (!iosurface) { iosurface = RTLD_DEFAULT; }

        lara_shot_load(uikit, "_UICreateScreenUIImage", &gCreateScreenImage, sizeof(gCreateScreenImage));
        lara_shot_load(uikit, "_UICreateScreenUIImageWithRotation", &gCreateScreenImageWithRotation, sizeof(gCreateScreenImageWithRotation));
        lara_shot_load(uikit, "UICreateCGImageFromIOSurface", &gCreateCGImageFromIOSurface, sizeof(gCreateCGImageFromIOSurface));

        lara_shot_load(quartz, "CARenderServerCaptureDisplay", &gRenderServerCaptureDisplay, sizeof(gRenderServerCaptureDisplay));
        lara_shot_load(quartz, "CARenderServerRenderDisplay", &gRenderServerRenderDisplay, sizeof(gRenderServerRenderDisplay));

        lara_shot_load(iosurface, "IOSurfaceCreate", &gIOSurfaceCreate, sizeof(gIOSurfaceCreate));
        lara_shot_load(iosurface, "IOSurfaceLock", &gIOSurfaceLock, sizeof(gIOSurfaceLock));
        lara_shot_load(iosurface, "IOSurfaceUnlock", &gIOSurfaceUnlock, sizeof(gIOSurfaceUnlock));
        lara_shot_load(iosurface, "IOSurfaceGetBaseAddress", &gIOSurfaceGetBaseAddress, sizeof(gIOSurfaceGetBaseAddress));
        lara_shot_load(iosurface, "IOSurfaceGetBytesPerRow", &gIOSurfaceGetBytesPerRow, sizeof(gIOSurfaceGetBytesPerRow));
    });
}

static void lara_shot_set_error(NSError * _Nullable * _Nullable outError,
                                LaraScreenshotErrorCode code,
                                NSString *message,
                                NSArray<NSString *> * _Nullable attempts) {
    if (!outError) { return; }
    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    info[NSLocalizedDescriptionKey] = message ?: @"Screenshot failed";
    if (attempts.count > 0) {
        info[@"attempts"] = attempts;
    }
    *outError = [NSError errorWithDomain:LaraScreenshotErrorDomain code:code userInfo:info];
}

static BOOL lara_shot_window_surface_selector_available(void) {
    Class windowClass = NSClassFromString(@"UIWindow");
    if (!windowClass) { return NO; }
    SEL sel = NSSelectorFromString(@"createScreenIOSurface");
    if (!sel) { return NO; }
    return class_respondsToSelector(object_getClass((id)windowClass), sel) ? YES : NO;
}

static BOOL lara_shot_render_display_symbols_available(void) {
    return (gRenderServerRenderDisplay && gIOSurfaceCreate && gIOSurfaceLock &&
            gIOSurfaceUnlock && gIOSurfaceGetBaseAddress && gIOSurfaceGetBytesPerRow) ? YES : NO;
}

static BOOL lara_shot_screen_surface_available(void) {
    return (gCreateCGImageFromIOSurface && lara_shot_window_surface_selector_available()) ? YES : NO;
}

static NSString *lara_shot_orientation_name(UIInterfaceOrientation orientation) {
    switch (orientation) {
        case UIInterfaceOrientationPortrait: return @"portrait";
        case UIInterfaceOrientationPortraitUpsideDown: return @"portraitUpsideDown";
        case UIInterfaceOrientationLandscapeLeft: return @"landscapeLeft";
        case UIInterfaceOrientationLandscapeRight: return @"landscapeRight";
        default: return @"unknown";
    }
}

static UIWindowScene * _Nullable lara_shot_foreground_scene_on_main(void) {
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

// Interface orientation implied by current->fixed screen transform. UIKit
// landscape naming is opposite to UIDeviceOrientation: b > 0 is
// UIInterfaceOrientationLandscapeRight (and b < 0 is LandscapeLeft).
static UIInterfaceOrientation lara_shot_orientation_from_spaces(id<UICoordinateSpace> _Nullable current,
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
        if (!isfinite(a) || !isfinite(b) || !isfinite(c) || !isfinite(d)) {
            return UIInterfaceOrientationUnknown;
        }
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

static UIInterfaceOrientation lara_shot_orientation_from_device_on_main(void) {
    UIDevice *device = UIDevice.currentDevice;
    if (!device) { return UIInterfaceOrientationUnknown; }
    switch (device.orientation) {
        case UIDeviceOrientationPortrait: return UIInterfaceOrientationPortrait;
        case UIDeviceOrientationPortraitUpsideDown: return UIInterfaceOrientationPortraitUpsideDown;
        case UIDeviceOrientationLandscapeLeft: return UIInterfaceOrientationLandscapeRight;
        case UIDeviceOrientationLandscapeRight: return UIInterfaceOrientationLandscapeLeft;
        // faceUp / faceDown / unknown: keep last known interface orientation
        // from the scene/screen; do not guess from the physical device.
        default: return UIInterfaceOrientationUnknown;
    }
}

// Rotation angle (radians, positive = clockwise in UIKit's y-down context) that
// turns the fixed-portrait capture into the given UIInterfaceOrientation.
static CGFloat lara_shot_rotation_for_orientation(UIInterfaceOrientation orientation) {
    switch (orientation) {
        case UIInterfaceOrientationLandscapeLeft: return (CGFloat)M_PI_2;
        case UIInterfaceOrientationLandscapeRight: return -(CGFloat)M_PI_2;
        case UIInterfaceOrientationPortraitUpsideDown: return (CGFloat)M_PI;
        default: return 0.0;
    }
}

static NSArray<NSString *> *lara_shot_display_names(void) {
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    @try {
        Class displayClass = NSClassFromString(@"CADisplay");
        SEL mainSel = NSSelectorFromString(@"mainDisplay");
        if (displayClass && [displayClass respondsToSelector:mainSel]) {
            IMP mainImp = class_getMethodImplementation(object_getClass((id)displayClass), mainSel);
            if (mainImp) {
                id (*mainFn)(id, SEL) = (void *)mainImp;
                id display = mainFn((id)displayClass, mainSel);
                SEL nameSel = NSSelectorFromString(@"name");
                if (display && [display respondsToSelector:nameSel]) {
                    IMP nameImp = class_getMethodImplementation(object_getClass(display), nameSel);
                    if (nameImp) {
                        id (*nameFn)(id, SEL) = (void *)nameImp;
                        id name = nameFn(display, nameSel);
                        if ([name isKindOfClass:[NSString class]] && [(NSString *)name length] > 0) {
                            [names addObject:(NSString *)name];
                        }
                    }
                }
            }
        }
    } @catch (NSException *exception) {
        (void)exception;
    }
    if (![names containsObject:@"LCD"]) { [names addObject:@"LCD"]; }
    if (![names containsObject:@"Main"]) { [names addObject:@"Main"]; }
    return names;
}

static CGSize lara_shot_screen_pixel_size_on_main(UIScreen * _Nullable screen) {
    if (!screen) { return CGSizeZero; }
    CGRect native = screen.nativeBounds;
    if (native.size.width >= 1.0 && native.size.height >= 1.0) {
        return native.size;
    }
    CGRect bounds = screen.bounds;
    CGFloat scale = screen.nativeScale > 0.0 ? screen.nativeScale : screen.scale;
    if (bounds.size.width >= 1.0 && bounds.size.height >= 1.0 && scale > 0.0) {
        return CGSizeMake(bounds.size.width * scale, bounds.size.height * scale);
    }
    return CGSizeZero;
}

// Resolve the active foreground scene/screen and its orientation consistently.
// Falls back to UIScreen.mainScreen (screen coordinate spaces) and device
// orientation when there is no foreground scene (e.g. lara backgrounded).
static LaraScreenshotTarget lara_shot_target_on_main(void) {
    LaraScreenshotTarget target;
    memset(&target, 0, sizeof(target));
    target.orientation = UIInterfaceOrientationUnknown;

    UIWindowScene *scene = lara_shot_foreground_scene_on_main();
    UIScreen *mainScreen = UIScreen.mainScreen;
    UIScreen *screen = scene.screen ?: mainScreen;
    if (!screen) { return target; }
    target.foregroundScene = (scene != nil);
    target.mainScreen = (screen == mainScreen || [screen isEqual:mainScreen]) ? YES : NO;
    target.pixelSize = lara_shot_screen_pixel_size_on_main(screen);

    UIInterfaceOrientation orientation = UIInterfaceOrientationUnknown;
    if (scene) {
        orientation = scene.interfaceOrientation;
    }
    if (orientation == UIInterfaceOrientationUnknown && screen) {
        orientation = lara_shot_orientation_from_spaces(screen.coordinateSpace, screen.fixedCoordinateSpace);
    }
    if (orientation == UIInterfaceOrientationUnknown) {
        orientation = lara_shot_orientation_from_device_on_main();
    }
    target.orientation = orientation;
    target.valid = (target.pixelSize.width >= 1.0 && target.pixelSize.height >= 1.0) ? YES : NO;
    return target;
}

static CGColorSpaceRef _Nullable lara_shot_srgb_colorspace(void) {
    // Explicit standard sRGB color space; nil means the platform cannot create
    // it and conversion/encoding must fail honestly rather than silently
    // producing a device-RGB/wide image.
    return CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
}

static BOOL lara_shot_colorspace_is_srgb(CGColorSpaceRef _Nullable space) {
    if (!space) { return NO; }
    CFStringRef name = CGColorSpaceCopyName(space);
    if (!name) { return NO; }
    BOOL equal = (CFEqual(name, kCGColorSpaceSRGB) || CFEqual(name, CFSTR("sRGB"))) ? YES : NO;
    CFRelease(name);
    return equal;
}

static BOOL lara_shot_size_within_budget(size_t width, size_t height) {
    if (width == 0 || height == 0) { return NO; }
    if (width > kLaraScreenshotMaxDimension || height > kLaraScreenshotMaxDimension) { return NO; }
    if (width > SIZE_MAX / height) { return NO; }
    double pixels = (double)width * (double)height;
    return (pixels > 0.0 && pixels <= kLaraScreenshotMaxPixels) ? YES : NO;
}

static CGImageRef _Nullable lara_shot_copy_cgimage_8bit(CGImageRef _Nullable source) {
    if (!source) { return NULL; }
    size_t width = CGImageGetWidth(source);
    size_t height = CGImageGetHeight(source);
    if (!lara_shot_size_within_budget(width, height)) { return NULL; }
    CGColorSpaceRef space = lara_shot_srgb_colorspace();
    if (!space) { return NULL; }
    CGBitmapInfo bitmapInfo = (CGBitmapInfo)((uint32_t)kCGImageAlphaNoneSkipFirst | (uint32_t)kCGBitmapByteOrder32Little);
    CGContextRef ctx = CGBitmapContextCreate(NULL, width, height, 8, 0, space, bitmapInfo);
    CGColorSpaceRelease(space);
    if (!ctx) { return NULL; }
    CGContextSetRGBFillColor(ctx, 0.0, 0.0, 0.0, 1.0);
    CGContextFillRect(ctx, CGRectMake(0.0, 0.0, (CGFloat)width, (CGFloat)height));
    CGContextDrawImage(ctx, CGRectMake(0.0, 0.0, (CGFloat)width, (CGFloat)height), source);
    CGImageRef output = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    return output;
}

static UIImage * _Nullable lara_shot_image_from_cgimage(CGImageRef _Nullable cgImage,
                                                        NSString *strategy,
                                                        NSMutableArray<NSString *> *attempts) {
    if (!cgImage) {
        [attempts addObject:[NSString stringWithFormat:@"%@: returned no image", strategy]];
        return nil;
    }
    size_t width = CGImageGetWidth(cgImage);
    size_t height = CGImageGetHeight(cgImage);
    if (width == 0 || height == 0 ||
        width > kLaraScreenshotMaxDimension || height > kLaraScreenshotMaxDimension) {
        [attempts addObject:[NSString stringWithFormat:@"%@: invalid image dimensions %zux%zu", strategy, width, height]];
        return nil;
    }
    UIImage *image = [UIImage imageWithCGImage:cgImage scale:1.0 orientation:UIImageOrientationUp];
    return image;
}

static void lara_shot_set_surface_int(CFMutableDictionaryRef dict, CFStringRef key, int64_t value) {
    CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &value);
    if (number) {
        CFDictionarySetValue(dict, key, number);
        CFRelease(number);
    }
}

static BOOL lara_shot_clear_surface(void *surface, size_t width, size_t height) {
    if (!surface) { return NO; }
    BOOL ok = NO;
    if (gIOSurfaceLock(surface, 0, NULL) == 0) {
        void *base = gIOSurfaceGetBaseAddress(surface);
        size_t bpr = gIOSurfaceGetBytesPerRow(surface);
        if (base && bpr >= width * 4u && height > 0 && bpr <= SIZE_MAX / height) {
            memset(base, 0, bpr * height);
            ok = YES;
        }
        gIOSurfaceUnlock(surface, 0, NULL);
    }
    return ok;
}

static CGImageRef _Nullable lara_shot_try_copy_rendered_surface(void *surface,
                                                                 size_t width,
                                                                 size_t height,
                                                                 NSString *displayName,
                                                                 NSMutableArray<NSString *> *attempts) {
    CGImageRef result = NULL;
    BOOL locked = NO;
    @try {
        if (gIOSurfaceLock(surface, kLaraIOSurfaceLockReadOnly, NULL) != 0) {
            [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): IOSurfaceLock failed", displayName]];
            return NULL;
        }
        locked = YES;
        void *base = gIOSurfaceGetBaseAddress(surface);
        size_t bpr = gIOSurfaceGetBytesPerRow(surface);
        if (!base || height == 0 || bpr < width * 4u || bpr > SIZE_MAX / height) {
            [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): invalid surface layout", displayName]];
            return NULL;
        }
        // Detect a no-op/failed render: the surface was cleared before the
        // render call, so an all-zero buffer means no pixels were written.
        const uint8_t *bytes = (const uint8_t *)base;
        size_t total = bpr * height;
        BOOL hasNonZero = NO;
        for (size_t i = 0; i < total; i++) {
            if (bytes[i] != 0) { hasNonZero = YES; break; }
        }
        if (!hasNonZero) {
            [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): render produced no pixels", displayName]];
            return NULL;
        }
        CGColorSpaceRef space = lara_shot_srgb_colorspace();
        CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, base, total, NULL);
        CGImageRef raw = NULL;
        if (space && provider) {
            CGBitmapInfo bitmapInfo = (CGBitmapInfo)((uint32_t)kCGImageAlphaNoneSkipFirst | (uint32_t)kCGBitmapByteOrder32Little);
            raw = CGImageCreate(width, height, 8, 32, bpr, space, bitmapInfo,
                                provider, NULL, false, kCGRenderingIntentDefault);
        }
        if (raw) {
            result = lara_shot_copy_cgimage_8bit(raw);
            CGImageRelease(raw);
        }
        if (provider) { CGDataProviderRelease(provider); }
        if (space) { CGColorSpaceRelease(space); }
        if (!result) {
            [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): could not copy rendered display", displayName]];
        }
    } @catch (NSException *exception) {
        [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): exception %@", displayName, exception.name]];
        if (result) { CGImageRelease(result); result = NULL; }
    } @finally {
        if (locked) { gIOSurfaceUnlock(surface, kLaraIOSurfaceLockReadOnly, NULL); }
    }
    return result;
}

static CGImageRef _Nullable lara_shot_render_display_cgimage(NSMutableArray<NSString *> *attempts,
                                                              LaraScreenshotTarget target) {
    if (!lara_shot_render_display_symbols_available()) {
        [attempts addObject:@"render_server_display: symbols unavailable"];
        return NULL;
    }
    if (!target.valid) {
        [attempts addObject:@"render_server_display: screen size unavailable"];
        return NULL;
    }
    if (!target.mainScreen) {
        [attempts addObject:@"render_server_display: active display is not the main display (unsupported)"];
        return NULL;
    }
    CGSize pixelSize = target.pixelSize;
    if (!(pixelSize.width >= 1.0 && pixelSize.height >= 1.0)) {
        [attempts addObject:@"render_server_display: screen size unavailable"];
        return NULL;
    }
    if (!isfinite(pixelSize.width) || !isfinite(pixelSize.height)) {
        [attempts addObject:@"render_server_display: non-finite target size"];
        return NULL;
    }
    double rawWidth = round(pixelSize.width);
    double rawHeight = round(pixelSize.height);
    if (rawWidth < 1.0 || rawHeight < 1.0 ||
        rawWidth > (double)kLaraScreenshotMaxDimension ||
        rawHeight > (double)kLaraScreenshotMaxDimension) {
        [attempts addObject:[NSString stringWithFormat:@"render_server_display: invalid target size %.0fx%.0f",
                             rawWidth, rawHeight]];
        return NULL;
    }
    size_t width = (size_t)rawWidth;
    size_t height = (size_t)rawHeight;
    // Enforce the pixel budget BEFORE allocating the IOSurface/bitmap.
    if (!lara_shot_size_within_budget(width, height)) {
        [attempts addObject:[NSString stringWithFormat:@"render_server_display: target %zux%zu exceeds pixel budget",
                             width, height]];
        return NULL;
    }
    if (width > SIZE_MAX / 4u) {
        [attempts addObject:@"render_server_display: target width overflow"];
        return NULL;
    }
    size_t rawRowBytes = width * 4u;
    if (rawRowBytes > SIZE_MAX - 63u) {
        [attempts addObject:@"render_server_display: row size overflow"];
        return NULL;
    }
    size_t bytesPerRow = (rawRowBytes + 63u) & ~(size_t)63u;
    if (height > SIZE_MAX / bytesPerRow) {
        [attempts addObject:@"render_server_display: allocation size overflow"];
        return NULL;
    }
    size_t allocSize = bytesPerRow * height;

    CFMutableDictionaryRef props = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                                             &kCFTypeDictionaryKeyCallBacks,
                                                             &kCFTypeDictionaryValueCallBacks);
    if (!props) {
        [attempts addObject:@"render_server_display: IOSurface dictionary allocation failed"];
        return NULL;
    }
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceWidth"), (int64_t)width);
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceHeight"), (int64_t)height);
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceBytesPerElement"), 4);
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceBytesPerRow"), (int64_t)bytesPerRow);
    lara_shot_set_surface_int(props, CFSTR("IOSurfacePixelFormat"), (int64_t)kLaraIOSurfacePixelFormatBGRA);
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceAllocSize"), (int64_t)allocSize);
    void *surface = gIOSurfaceCreate(props);
    CFRelease(props);
    if (!surface) {
        [attempts addObject:@"render_server_display: IOSurfaceCreate failed"];
        return NULL;
    }

    CGImageRef result = NULL;
    NSArray<NSString *> *displayNames = lara_shot_display_names();
    @try {
        for (NSString *displayName in displayNames) {
            if (!lara_shot_clear_surface(surface, width, height)) {
                [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): could not clear IOSurface", displayName]];
                continue;
            }
            @try {
                // CARenderServerRenderDisplay is declared void in QuartzCore;
                // its return value is not checked. Cleared-surface/no-pixels
                // validation below detects a no-op or failed render.
                gRenderServerRenderDisplay(0, (__bridge CFStringRef)displayName, surface, 0, 0);
            } @catch (NSException *exception) {
                [attempts addObject:[NSString stringWithFormat:@"render_server_display (%@): exception %@", displayName, exception.name]];
                break;
            }
            CGImageRef copied = lara_shot_try_copy_rendered_surface(surface, width, height, displayName, attempts);
            if (copied) {
                result = copied;
                break;
            }
        }
    } @catch (NSException *exception) {
        [attempts addObject:[NSString stringWithFormat:@"render_server_display: exception %@", exception.name]];
    } @finally {
        if (surface) { CFRelease(surface); }
    }
    return result;
}

static UIImage * _Nullable lara_shot_capture_on_main(NSMutableArray<NSString *> *attempts,
                                                     NSMutableArray<NSString *> *strategyOut,
                                                     UIInterfaceOrientation *outOrientation) {
    UIImage *captured = nil;
    NSString *strategy = nil;
    LaraScreenshotTarget target = lara_shot_target_on_main();
    if (outOrientation) { *outOrientation = target.orientation; }

    if (!captured && gCreateScreenImage) {
        @try {
            void *raw = gCreateScreenImage();
            if (raw) {
                UIImage *image = (__bridge_transfer UIImage *)raw;
                if (image && image.CGImage &&
                    CGImageGetWidth(image.CGImage) > 0 && CGImageGetHeight(image.CGImage) > 0) {
                    captured = image;
                    strategy = @"uikit_screen_image";
                } else {
                    [attempts addObject:@"uikit_screen_image: returned empty image"];
                }
            } else {
                [attempts addObject:@"uikit_screen_image: returned nil"];
            }
        } @catch (NSException *exception) {
            [attempts addObject:[NSString stringWithFormat:@"uikit_screen_image: exception %@", exception.name]];
        }
    }

    if (!captured && gCreateScreenImageWithRotation) {
        @try {
            void *raw = gCreateScreenImageWithRotation(NO);
            if (raw) {
                UIImage *image = (__bridge_transfer UIImage *)raw;
                if (image && image.CGImage &&
                    CGImageGetWidth(image.CGImage) > 0 && CGImageGetHeight(image.CGImage) > 0) {
                    captured = image;
                    strategy = @"uikit_screen_image_with_rotation";
                } else {
                    [attempts addObject:@"uikit_screen_image_with_rotation: returned empty image"];
                }
            } else {
                [attempts addObject:@"uikit_screen_image_with_rotation: returned nil"];
            }
        } @catch (NSException *exception) {
            [attempts addObject:[NSString stringWithFormat:@"uikit_screen_image_with_rotation: exception %@", exception.name]];
        }
    }

    if (!captured && gRenderServerCaptureDisplay) {
        NSUInteger attemptsBefore = attempts.count;
        NSArray<NSString *> *displayNames = lara_shot_display_names();
        for (NSString *displayName in displayNames) {
            @try {
                CGImageRef cgImage = gRenderServerCaptureDisplay(0,
                                                                 (__bridge CFStringRef)displayName,
                                                                 NULL);
                if (cgImage) {
                    UIImage *image = nil;
                    @try {
                        image = lara_shot_image_from_cgimage(cgImage, @"render_server_capture_display", attempts);
                    } @finally {
                        CGImageRelease(cgImage);
                    }
                    if (image) {
                        captured = image;
                        strategy = @"render_server_capture_display";
                        break;
                    }
                } else {
                    [attempts addObject:[NSString stringWithFormat:@"render_server_capture_display (%@): returned nil", displayName]];
                }
            } @catch (NSException *exception) {
                [attempts addObject:[NSString stringWithFormat:@"render_server_capture_display: exception %@", exception.name]];
                break;
            }
        }
        if (!captured && attempts.count == attemptsBefore) {
            [attempts addObject:@"render_server_capture_display: returned no image"];
        }
    }

    if (!captured && lara_shot_screen_surface_available()) {
        const void *surface = NULL;
        @try {
            Class windowClass = NSClassFromString(@"UIWindow");
            SEL sel = NSSelectorFromString(@"createScreenIOSurface");
            IMP imp = NULL;
            if (windowClass) {
                imp = class_getMethodImplementation(object_getClass((id)windowClass), sel);
            }
            if (imp) {
                const void *(*createSurface)(id, SEL) = (void *)imp;
                surface = createSurface((id)windowClass, sel);
                if (surface) {
                    CGImageRef cgImage = NULL;
                    @try {
                        cgImage = gCreateCGImageFromIOSurface(surface);
                        if (cgImage) {
                            UIImage *image = lara_shot_image_from_cgimage(cgImage, @"screen_iosurface", attempts);
                            if (image) {
                                captured = image;
                                strategy = @"screen_iosurface";
                            }
                        } else {
                            [attempts addObject:@"screen_iosurface: UICreateCGImageFromIOSurface returned nil"];
                        }
                    } @catch (NSException *exception) {
                        [attempts addObject:[NSString stringWithFormat:@"screen_iosurface: exception %@", exception.name]];
                    } @finally {
                        if (cgImage) { CGImageRelease(cgImage); }
                    }
                } else {
                    [attempts addObject:@"screen_iosurface: createScreenIOSurface returned nil"];
                }
            } else {
                [attempts addObject:@"screen_iosurface: selector unavailable"];
            }
        } @catch (NSException *exception) {
            [attempts addObject:[NSString stringWithFormat:@"screen_iosurface: exception %@", exception.name]];
        } @finally {
            if (surface) { CFRelease(surface); }
        }
    }

    if (!captured && lara_shot_render_display_symbols_available()) {
        @try {
            CGImageRef cgImage = lara_shot_render_display_cgimage(attempts, target);
            if (cgImage) {
                UIImage *image = nil;
                @try {
                    image = lara_shot_image_from_cgimage(cgImage, @"render_server_display", attempts);
                } @finally {
                    CGImageRelease(cgImage);
                }
                if (image) {
                    captured = image;
                    strategy = @"render_server_display";
                }
            }
        } @catch (NSException *exception) {
            [attempts addObject:[NSString stringWithFormat:@"render_server_display: exception %@", exception.name]];
        }
    }

    if (strategy) { [strategyOut addObject:strategy]; }
    return captured;
}

static CGRect lara_shot_draw_rect_for_image(UIImage *image, CGSize *outUprightSize) {
    CGImageRef cgImage = image.CGImage;
    size_t rawWidth = cgImage ? CGImageGetWidth(cgImage) : 0;
    size_t rawHeight = cgImage ? CGImageGetHeight(cgImage) : 0;
    CGSize upright = CGSizeMake((CGFloat)rawWidth, (CGFloat)rawHeight);
    UIImageOrientation orientation = image.imageOrientation;
    BOOL swaps = (orientation == UIImageOrientationLeft ||
                  orientation == UIImageOrientationRight ||
                  orientation == UIImageOrientationLeftMirrored ||
                  orientation == UIImageOrientationRightMirrored);
    if (swaps) {
        upright = CGSizeMake((CGFloat)rawHeight, (CGFloat)rawWidth);
    }
    if (outUprightSize) { *outUprightSize = upright; }
    return CGRectMake(-upright.width / 2.0, -upright.height / 2.0, upright.width, upright.height);
}

static NSDictionary<NSString *, id> * _Nullable lara_shot_encode_image(UIImage *source,
                                                                      NSString *format,
                                                                      double quality,
                                                                      double maxWidth,
                                                                      UIInterfaceOrientation screenOrientation,
                                                                      NSString *strategy,
                                                                      NSArray<NSString *> *captureAttempts,
                                                                      NSError * _Nullable * _Nullable outError) {
    NSMutableArray<NSString *> *errorAttempts = [NSMutableArray array];
    if (captureAttempts) { [errorAttempts addObjectsFromArray:captureAttempts]; }
    NSString *strategyName = strategy ?: @"unknown";
#define LARA_SHOT_ENCODE_FAIL(code, message) do { \
        [errorAttempts addObject:[NSString stringWithFormat:@"%@: %@", strategyName, (message)]]; \
        lara_shot_set_error(outError, (code), (message), [errorAttempts copy]); \
        return nil; \
    } while (0)

    CGImageRef sourceCG = source.CGImage;
    if (!sourceCG) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorCaptureFailed, @"Captured image has no CGImage");
    }
    size_t rawWidth = CGImageGetWidth(sourceCG);
    size_t rawHeight = CGImageGetHeight(sourceCG);
    if (rawWidth == 0 || rawHeight == 0 ||
        rawWidth > kLaraScreenshotMaxDimension || rawHeight > kLaraScreenshotMaxDimension) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorCaptureFailed,
                              ([NSString stringWithFormat:@"Captured image has invalid dimensions %zux%zu",
                                rawWidth, rawHeight]));
    }

    CGSize uprightSize = CGSizeZero;
    CGRect drawRect = lara_shot_draw_rect_for_image(source, &uprightSize);
    if (!(uprightSize.width >= 1.0 && uprightSize.height >= 1.0) ||
        !isfinite(uprightSize.width) || !isfinite(uprightSize.height)) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Captured image has invalid oriented size");
    }
    // Only apply screen-orientation rotation when the source is a raw fixed
    // capture (orientation Up). An image that already carries an orientation
    // is drawn upright by UIKit and must not be rotated a second time. Also
    // skip 90-degree rotation if the capture is already landscape, so a future
    // UIKit that pre-rotates its image is not rotated twice.
    CGFloat angle = 0.0;
    if (source.imageOrientation == UIImageOrientationUp) {
        BOOL rawIsLandscape = rawWidth > rawHeight;
        if (screenOrientation == UIInterfaceOrientationPortraitUpsideDown) {
            angle = (CGFloat)M_PI;
        } else if (screenOrientation == UIInterfaceOrientationLandscapeLeft ||
                   screenOrientation == UIInterfaceOrientationLandscapeRight) {
            if (!rawIsLandscape) {
                angle = lara_shot_rotation_for_orientation(screenOrientation);
            }
        }
    }
    double absAngle = fabs((double)angle);
    BOOL swapDimensions = (absAngle > M_PI_2 - 0.1 && absAngle < M_PI_2 + 0.1);
    CGSize orientedSize = swapDimensions
        ? CGSizeMake(uprightSize.height, uprightSize.width)
        : uprightSize;
    if (!(orientedSize.width >= 1.0 && orientedSize.height >= 1.0) ||
        !isfinite(orientedSize.width) || !isfinite(orientedSize.height)) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Captured image has invalid oriented size");
    }

    // Apply maxWidth downscaling BEFORE enforcing the output pixel budget so an
    // oversized capture can still be rescued by requesting a smaller width.
    double scale = 1.0;
    if (maxWidth > 0.0 && (double)orientedSize.width > maxWidth) {
        scale = maxWidth / (double)orientedSize.width;
    }
    if (!isfinite(scale) || scale <= 0.0) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Invalid output scale");
    }
    double targetWidthD = round((double)orientedSize.width * scale);
    double targetHeightD = round((double)orientedSize.height * scale);
    if (!isfinite(targetWidthD) || !isfinite(targetHeightD) ||
        targetWidthD < 1.0 || targetHeightD < 1.0 ||
        targetWidthD > (double)kLaraScreenshotMaxDimension ||
        targetHeightD > (double)kLaraScreenshotMaxDimension) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Requested output image has invalid dimensions");
    }
    size_t targetWidthPx = (size_t)targetWidthD;
    size_t targetHeightPx = (size_t)targetHeightD;
    if (!lara_shot_size_within_budget(targetWidthPx, targetHeightPx)) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Requested output image exceeds pixel budget");
    }
    CGFloat targetWidth = (CGFloat)targetWidthPx;
    CGFloat targetHeight = (CGFloat)targetHeightPx;

    UIGraphicsImageRendererFormat *formatSettings = [UIGraphicsImageRendererFormat defaultFormat];
    formatSettings.scale = 1.0;
    formatSettings.opaque = YES;
    if (@available(iOS 12.0, *)) {
        formatSettings.preferredRange = UIGraphicsImageRendererFormatRangeStandard;
    }
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
        initWithSize:CGSizeMake(targetWidth, targetHeight)
               format:formatSettings];
    UIImage *rendered = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
        CGContextRef cg = ctx.CGContext;
        CGContextSetRGBFillColor(cg, 0.0, 0.0, 0.0, 1.0);
        CGContextFillRect(cg, CGRectMake(0.0, 0.0, targetWidth, targetHeight));
        CGContextSaveGState(cg);
        CGContextTranslateCTM(cg, targetWidth / 2.0, targetHeight / 2.0);
        if (angle != 0.0) {
            CGContextRotateCTM(cg, angle);
        }
        if (scale != 1.0) {
            CGContextScaleCTM(cg, (CGFloat)scale, (CGFloat)scale);
        }
        [source drawInRect:drawRect];
        CGContextRestoreGState(cg);
    }];
    if (!rendered || !rendered.CGImage) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorRenderFailed, @"Could not redraw captured image");
    }

    // Always enforce the documented 8-bit sRGB contract. If the renderer
    // already produced an explicit 8-bit sRGB bitmap we can encode it directly;
    // otherwise a required copy is performed and failure is an encode error.
    CGImageRef renderedCG = rendered.CGImage;
    CGImageRef encodeCG = renderedCG;
    CGImageRef copiedCG = NULL;
    BOOL needsSRGBCopy = (CGImageGetBitsPerComponent(renderedCG) != 8 ||
                          CGImageGetBitsPerPixel(renderedCG) != 32 ||
                          !lara_shot_colorspace_is_srgb(CGImageGetColorSpace(renderedCG)));
    if (needsSRGBCopy) {
        copiedCG = lara_shot_copy_cgimage_8bit(renderedCG);
        if (!copiedCG) {
            LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorEncodeFailed,
                                  @"Could not convert captured image to 8-bit sRGB bitmap");
        }
        encodeCG = copiedCG;
    }
    UIImage *encodeImage = [UIImage imageWithCGImage:encodeCG
                                              scale:1.0
                                        orientation:UIImageOrientationUp];
    NSData *encoded = nil;
    BOOL isJPEG = [format isEqualToString:@"jpeg"];
    if (isJPEG) {
        encoded = UIImageJPEGRepresentation(encodeImage, (CGFloat)quality);
    } else {
        encoded = UIImagePNGRepresentation(encodeImage);
    }
    size_t finalWidth = CGImageGetWidth(encodeCG);
    size_t finalHeight = CGImageGetHeight(encodeCG);
    if (copiedCG) { CGImageRelease(copiedCG); }
    if (!encoded || encoded.length == 0) {
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorEncodeFailed,
                              (isJPEG ? @"JPEG encoding failed" : @"PNG encoding failed"));
    }
    if (encoded.length > kLaraScreenshotMaxEncodedBytes) {
        NSString *message = [NSString stringWithFormat:@"Encoded screenshot exceeds %lu MiB limit",
                             (unsigned long)(kLaraScreenshotMaxEncodedBytes / (1024u * 1024u))];
        LARA_SHOT_ENCODE_FAIL(LaraScreenshotErrorEncodeFailed, message);
    }

    NSMutableDictionary<NSString *, id> *result = [NSMutableDictionary dictionary];
    result[@"data"] = encoded;
    result[@"format"] = isJPEG ? @"jpeg" : @"png";
    result[@"mimeType"] = isJPEG ? @"image/jpeg" : @"image/png";
    result[@"width"] = @((long long)finalWidth);
    result[@"height"] = @((long long)finalHeight);
    result[@"bytes"] = @((unsigned long long)encoded.length);
    result[@"strategy"] = strategyName;
    result[@"orientation"] = lara_shot_orientation_name(screenOrientation);
    result[@"rotationApplied"] = @(angle != 0.0);
    result[@"colorSpace"] = @"sRGB";
    if (isJPEG) {
        result[@"quality"] = @(quality);
    }
    return [result copy];
#undef LARA_SHOT_ENCODE_FAIL
}

static UIInterfaceOrientation lara_shot_interface_orientation_from_name(NSString * _Nullable name)
{
    if (![name isKindOfClass:[NSString class]]) return UIInterfaceOrientationPortrait;
    NSString *n = name.lowercaseString;
    if ([n isEqualToString:@"portraitupsidedown"]) return UIInterfaceOrientationPortraitUpsideDown;
    if ([n isEqualToString:@"landscapeleft"]) return UIInterfaceOrientationLandscapeLeft;
    if ([n isEqualToString:@"landscaperight"]) return UIInterfaceOrientationLandscapeRight;
    return UIInterfaceOrientationPortrait;
}

NSDictionary<NSString *, id> * _Nullable lara_screenshot_encode_captured_data(
    NSData *data,
    NSString * _Nullable format,
    double quality,
    double maxWidth,
    NSString * _Nullable orientation,
    NSString * _Nullable strategy,
    NSError * _Nullable * _Nullable error)
{
    if (![data isKindOfClass:[NSData class]] || data.length == 0) {
        lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, @"Captured image data is empty", @[]);
        return nil;
    }
    if (!isfinite(quality) || quality < 0.0 || quality > 1.0) quality = 0.8;
    if (!isfinite(maxWidth) || maxWidth < 0.0) maxWidth = 0.0;
    UIImage *image = [UIImage imageWithData:data];
    if (!image || !image.CGImage) {
        lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, @"Captured image bytes could not be decoded", @[]);
        return nil;
    }
    NSString *fmt = [format isKindOfClass:[NSString class]] ? format.lowercaseString : @"png";
    if ([fmt isEqualToString:@"jpg"]) fmt = @"jpeg";
    if (![fmt isEqualToString:@"png"] && ![fmt isEqualToString:@"jpeg"]) fmt = @"png";
    UIInterfaceOrientation screenOrientation = lara_shot_interface_orientation_from_name(orientation);
    NSString *strategyName = [strategy isKindOfClass:[NSString class]] && strategy.length
        ? strategy : @"springboard_rc_screenshot";
    return lara_shot_encode_image(image, fmt, quality, maxWidth, screenOrientation,
                                  strategyName, @[], error);
}

static void lara_shot_record_result(NSString * _Nullable error,
                                    NSString * _Nullable strategy,
                                    BOOL succeeded) {
    @synchronized(gScreenshotStateLock) {
        gScreenshotLastError = error;
        gScreenshotLastStrategy = strategy;
        gScreenshotHasLastResult = YES;
        gScreenshotLastSucceeded = succeeded;
    }
}

NSString *lara_screenshot_status_json(void) {
    @autoreleasepool {
        lara_screenshot_init();
        BOOL uikit = gCreateScreenImage != NULL;
        BOOL uikitRotation = gCreateScreenImageWithRotation != NULL;
        BOOL renderCapture = gRenderServerCaptureDisplay != NULL;
        BOOL screenSurface = lara_shot_screen_surface_available();
        BOOL renderDisplay = lara_shot_render_display_symbols_available();
        BOOL available = (uikit || uikitRotation || renderCapture || screenSurface || renderDisplay);

        NSMutableArray<NSString *> *strategies = [NSMutableArray array];
        if (uikit) { [strategies addObject:@"uikit_screen_image"]; }
        if (uikitRotation) { [strategies addObject:@"uikit_screen_image_with_rotation"]; }
        if (renderCapture) { [strategies addObject:@"render_server_capture_display"]; }
        if (screenSurface) { [strategies addObject:@"screen_iosurface"]; }
        if (renderDisplay) { [strategies addObject:@"render_server_display"]; }

        NSMutableDictionary<NSString *, id> *status = [NSMutableDictionary dictionary];
        status[@"available"] = @(available);
        status[@"supported"] = @(available);
        // Symbol-only availability is preserved for compatibility; extra fields
        // make the semantics and runtime outcome explicit.
        status[@"symbolsAvailable"] = @(available);
        status[@"availabilityBasis"] = @"symbols_only";
        status[@"runtimeVerified"] = @NO;
        status[@"availabilityNote"] = @"available/supported reflect private symbol presence only; capture can still fail when locked/backgrounded or when a private call no-ops";
        status[@"formats"] = @[@"png", @"jpeg"];
        status[@"defaultFormat"] = @"png";
        status[@"supportsQuality"] = @YES;
        status[@"supportsMaxWidth"] = @YES;
        status[@"maxWidthRange"] = @[@16, @8192];
        status[@"maxDimension"] = @((unsigned long long)kLaraScreenshotMaxDimension);
        status[@"maxPixels"] = @((unsigned long long)kLaraScreenshotMaxPixels);
        status[@"maxEncodedBytes"] = @((unsigned long long)kLaraScreenshotMaxEncodedBytes);
        status[@"colorSpace"] = @"sRGB";
        status[@"bitsPerComponent"] = @8;
        status[@"captureTimeoutSeconds"] = @(kLaraScreenshotCaptureTimeoutSeconds);
        status[@"lockTimeoutSeconds"] = @(kLaraScreenshotLockTimeoutSeconds);
        status[@"strategies"] = [strategies copy];
        status[@"uikitScreenImageAvailable"] = @(uikit);
        status[@"uikitScreenImageWithRotationAvailable"] = @(uikitRotation);
        status[@"renderServerCaptureDisplayAvailable"] = @(renderCapture);
        status[@"screenIOSurfaceAvailable"] = @(screenSurface);
        status[@"renderServerDisplayAvailable"] = @(renderDisplay);
        status[@"displayScope"] = @"active_foreground_screen";
        status[@"renderServerDisplayMainDisplayOnly"] = @YES;

        NSString *lastError = nil;
        NSString *lastStrategy = nil;
        BOOL hasLast = NO;
        BOOL lastSucceeded = NO;
        @synchronized(gScreenshotStateLock) {
            lastError = gScreenshotLastError;
            lastStrategy = gScreenshotLastStrategy;
            hasLast = gScreenshotHasLastResult;
            lastSucceeded = gScreenshotLastSucceeded;
        }
        status[@"lastError"] = lastError ? (id)lastError : (id)[NSNull null];
        status[@"lastStrategy"] = lastStrategy ? (id)lastStrategy : (id)[NSNull null];
        status[@"lastCaptureSucceeded"] = hasLast ? (id)@(lastSucceeded) : (id)[NSNull null];

        NSData *data = [NSJSONSerialization dataWithJSONObject:status options:0 error:nil];
        if (data) {
            NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (json) { return json; }
        }
        return @"{\"available\":false,\"supported\":false}";
    }
}

static int lara_shot_acquire_capture_lock(void) {
    if ([NSThread isMainThread]) {
        // Never block main on a background capture that may be waiting for the
        // main thread. Report busy instead of deadlocking.
        return pthread_mutex_trylock(&gShotCaptureMutex) == 0 ? 0 : EBUSY;
    }
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:kLaraScreenshotLockTimeoutSeconds];
    for (;;) {
        int rc = pthread_mutex_trylock(&gShotCaptureMutex);
        if (rc == 0) { return 0; }
        if (rc != EBUSY) { return rc; }
        if ([deadline timeIntervalSinceNow] <= 0.0) { return ETIMEDOUT; }
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 5 * 1000 * 1000; // 5 ms
        nanosleep(&ts, NULL);
    }
}

static NSDictionary<NSString *, id> * _Nullable lara_shot_capture_locked(NSString *normalizedFormat,
                                                                          double quality,
                                                                          double maxWidth,
                                                                          NSError * _Nullable * _Nullable error) {
    NSMutableArray<NSString *> *attempts = [NSMutableArray array];
    NSMutableArray<NSString *> *strategyOut = [NSMutableArray array];
    UIImage *captured = nil;
    UIInterfaceOrientation screenOrientation = UIInterfaceOrientationUnknown;
    NSString *naturalStrategy = nil;

    if ([NSThread isMainThread]) {
        captured = lara_shot_capture_on_main(attempts, strategyOut, &screenOrientation);
        naturalStrategy = strategyOut.firstObject;
    } else {
        LaraScreenshotCaptureBox *box = [LaraScreenshotCaptureBox new];
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                if ([box isCancelled]) {
                    dispatch_semaphore_signal(semaphore);
                    return;
                }
                NSMutableArray<NSString *> *localAttempts = [NSMutableArray array];
                NSMutableArray<NSString *> *localStrategy = [NSMutableArray array];
                UIInterfaceOrientation localOrientation = UIInterfaceOrientationUnknown;
                UIImage *localCaptured = lara_shot_capture_on_main(localAttempts, localStrategy, &localOrientation);
                if ([box isCancelled]) {
                    dispatch_semaphore_signal(semaphore);
                    return;
                }
                box.captured = localCaptured;
                box.attempts = localAttempts;
                box.strategy = localStrategy.firstObject;
                box.orientation = localOrientation;
                dispatch_semaphore_signal(semaphore);
            }
        });
        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(kLaraScreenshotCaptureTimeoutSeconds * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(semaphore, timeout) != 0) {
            box.cancelled = YES;
            NSString *message = [NSString stringWithFormat:
                @"Screenshot capture timed out after %.1f seconds waiting for the main thread",
                kLaraScreenshotCaptureTimeoutSeconds];
            lara_shot_record_result(message, nil, NO);
            lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message,
                                @[@"capture: timed out waiting for main thread"]);
            return nil;
        }
        if ([box isCancelled]) {
            NSString *message = @"Screenshot capture was cancelled";
            lara_shot_record_result(message, nil, NO);
            lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message,
                                @[@"capture: cancelled"]);
            return nil;
        }
        captured = box.captured;
        if (box.attempts) { attempts = [box.attempts mutableCopy]; }
        naturalStrategy = box.strategy;
        screenOrientation = box.orientation;
    }

    if (!captured) {
        if (attempts.count == 0) {
            [attempts addObject:@"no supported capture API found"];
        }
        NSString *detail = [attempts componentsJoinedByString:@"; "];
        NSString *message = [NSString stringWithFormat:@"Screenshot capture failed: %@", detail];
        lara_shot_record_result(message, nil, NO);
        lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message, [attempts copy]);
        return nil;
    }

    NSError *encodeError = nil;
    NSDictionary<NSString *, id> *result = lara_shot_encode_image(captured,
                                                                   normalizedFormat,
                                                                   quality,
                                                                   maxWidth,
                                                                   screenOrientation,
                                                                   naturalStrategy ?: @"unknown",
                                                                   [attempts copy],
                                                                   &encodeError);
    if (!result) {
        NSString *message = encodeError.localizedDescription ?: @"Screenshot encoding failed";
        lara_shot_record_result(message, naturalStrategy, NO);
        if (error) { *error = encodeError; }
        return nil;
    }
    lara_shot_record_result(nil, naturalStrategy, YES);
    return result;
}

NSDictionary<NSString *, id> * _Nullable lara_screenshot_capture(NSString * _Nullable format,
                                                                 double quality,
                                                                 double maxWidth,
                                                                 NSError * _Nullable * _Nullable error) {
    @autoreleasepool {
        lara_screenshot_init();
        if (error) { *error = nil; }

        NSString *trimmed = format ? [format stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"png";
        NSString *normalizedFormat = trimmed.lowercaseString;
        if ([normalizedFormat isEqualToString:@"jpg"]) { normalizedFormat = @"jpeg"; }
        if (![normalizedFormat isEqualToString:@"png"] && ![normalizedFormat isEqualToString:@"jpeg"]) {
            lara_shot_set_error(error, LaraScreenshotErrorInvalidParameters,
                                @"format must be 'png' or 'jpeg'", nil);
            return nil;
        }
        BOOL isJPEG = [normalizedFormat isEqualToString:@"jpeg"];
        // quality is documented as ignored for PNG; only validate it for JPEG.
        if (isJPEG && (!isfinite(quality) || quality < 0.0 || quality > 1.0)) {
            lara_shot_set_error(error, LaraScreenshotErrorInvalidParameters,
                                @"quality must be between 0 and 1", nil);
            return nil;
        }
        if (!isfinite(maxWidth) || maxWidth < 0.0 || maxWidth > kLaraScreenshotMaxWidthLimit) {
            lara_shot_set_error(error, LaraScreenshotErrorInvalidParameters,
                                @"maxWidth must be between 0 and 8192", nil);
            return nil;
        }
        if (maxWidth > 0.0 && (maxWidth < 16.0 || floor(maxWidth) != maxWidth)) {
            lara_shot_set_error(error, LaraScreenshotErrorInvalidParameters,
                                @"maxWidth must be an integer between 16 and 8192", nil);
            return nil;
        }

        int lockResult = lara_shot_acquire_capture_lock();
        if (lockResult != 0) {
            NSString *message = [NSThread isMainThread]
                ? @"Screenshot capture already in progress (main-thread caller)"
                : [NSString stringWithFormat:@"Timed out after %.1f seconds waiting for another screenshot capture",
                   kLaraScreenshotLockTimeoutSeconds];
            lara_shot_record_result(message, nil, NO);
            lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message,
                                @[@"capture: lock busy or timed out"]);
            return nil;
        }

        NSDictionary<NSString *, id> *result = nil;
        @try {
            result = lara_shot_capture_locked(normalizedFormat, quality, maxWidth, error);
        } @catch (NSException *exception) {
            NSString *message = [NSString stringWithFormat:
                @"Screenshot capture failed: unexpected exception %@", exception.name ?: @"unknown"];
            lara_shot_record_result(message, nil, NO);
            lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message,
                                @[[NSString stringWithFormat:@"capture: exception %@", exception.name ?: @"unknown"]]);
            result = nil;
        } @finally {
            pthread_mutex_unlock(&gShotCaptureMutex);
        }
        return result;
    }
}

NS_ASSUME_NONNULL_END
