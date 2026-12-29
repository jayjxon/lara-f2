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
//  Captured images are redrawn into an 8-bit sRGB bitmap with the current
//  interface orientation applied (and optional maxWidth downscale) before
//  encoding with UIImagePNGRepresentation / UIImageJPEGRepresentation. This
//  avoids 16-bit / wide-gamut capture buffers failing JPEG encoding and handles
//  orientation consistently across strategies.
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
static NSObject *gScreenshotLock;
static NSObject *gScreenshotStateLock;
static NSString * _Nullable gScreenshotLastError;
static NSString * _Nullable gScreenshotLastStrategy;

static const uint32_t kLaraIOSurfacePixelFormatBGRA = 0x42475241u; // 'BGRA'
static const uint32_t kLaraIOSurfaceLockReadOnly = 0x00000001u;
static const double kLaraScreenshotMaxWidthLimit = 8192.0;
static const size_t kLaraScreenshotMaxDimension = 16384;
static const double kLaraScreenshotMaxPixels = 64.0 * 1024.0 * 1024.0;
static const NSUInteger kLaraScreenshotMaxEncodedBytes = 32u * 1024u * 1024u;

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
        gScreenshotLock = [NSObject new];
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

static UIInterfaceOrientation lara_shot_screen_orientation_on_main(void) {
    UIScreen *screen = UIScreen.mainScreen;
    if (!screen) { return UIInterfaceOrientationPortrait; }
    id<UICoordinateSpace> current = screen.coordinateSpace;
    id<UICoordinateSpace> fixed = screen.fixedCoordinateSpace;
    if (!current || !fixed) { return UIInterfaceOrientationPortrait; }
    CGPoint origin = [fixed convertPoint:CGPointZero fromCoordinateSpace:current];
    CGPoint x = [fixed convertPoint:CGPointMake(1.0, 0.0) fromCoordinateSpace:current];
    CGPoint y = [fixed convertPoint:CGPointMake(0.0, 1.0) fromCoordinateSpace:current];
    CGFloat a = x.x - origin.x;
    CGFloat b = x.y - origin.y;
    if (b > 0.5) { return UIInterfaceOrientationLandscapeLeft; }
    if (b < -0.5) { return UIInterfaceOrientationLandscapeRight; }
    if (a < -0.5) { return UIInterfaceOrientationPortraitUpsideDown; }
    return UIInterfaceOrientationPortrait;
}

// Rotation angle (radians, positive = clockwise in UIKit's y-down context) that
// turns the fixed-portrait capture into the current interface orientation.
static CGFloat lara_shot_rotation_for_orientation(UIInterfaceOrientation orientation) {
    switch (orientation) {
        case UIInterfaceOrientationLandscapeLeft: return -(CGFloat)M_PI_2;
        case UIInterfaceOrientationLandscapeRight: return (CGFloat)M_PI_2;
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

static CGSize lara_shot_screen_pixel_size_on_main(void) {
    UIScreen *screen = UIScreen.mainScreen;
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

static CGColorSpaceRef _Nullable lara_shot_srgb_colorspace(void) {
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (!space) {
        space = CGColorSpaceCreateDeviceRGB();
    }
    return space;
}

static CGImageRef _Nullable lara_shot_copy_cgimage_8bit(CGImageRef _Nullable source) {
    if (!source) { return NULL; }
    size_t width = CGImageGetWidth(source);
    size_t height = CGImageGetHeight(source);
    if (width == 0 || height == 0 ||
        width > kLaraScreenshotMaxDimension || height > kLaraScreenshotMaxDimension) {
        return NULL;
    }
    CGColorSpaceRef space = lara_shot_srgb_colorspace();
    if (!space) { return NULL; }
    CGContextRef ctx = CGBitmapContextCreate(NULL, width, height, 8, 0, space,
                                             kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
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

static CGImageRef _Nullable lara_shot_render_display_cgimage(NSMutableArray<NSString *> *attempts) {
    if (!lara_shot_render_display_symbols_available()) {
        [attempts addObject:@"render_server_display: symbols unavailable"];
        return NULL;
    }
    CGSize pixelSize = lara_shot_screen_pixel_size_on_main();
    if (!(pixelSize.width >= 1.0 && pixelSize.height >= 1.0)) {
        [attempts addObject:@"render_server_display: screen size unavailable"];
        return NULL;
    }
    size_t width = (size_t)llround(pixelSize.width);
    size_t height = (size_t)llround(pixelSize.height);
    if (width == 0 || height == 0 ||
        width > kLaraScreenshotMaxDimension || height > kLaraScreenshotMaxDimension) {
        [attempts addObject:[NSString stringWithFormat:@"render_server_display: invalid target size %zux%zu", width, height]];
        return NULL;
    }
    size_t bytesPerRow = ((width * 4u) + 63u) & ~(size_t)63u;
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
    lara_shot_set_surface_int(props, CFSTR("IOSurfaceAllocSize"), (int64_t)(bytesPerRow * height));
    void *surface = gIOSurfaceCreate(props);
    CFRelease(props);
    if (!surface) {
        [attempts addObject:@"render_server_display: IOSurfaceCreate failed"];
        return NULL;
    }

    CGImageRef result = NULL;
    NSArray<NSString *> *displayNames = lara_shot_display_names();
    for (NSString *displayName in displayNames) {
        gRenderServerRenderDisplay(0, (__bridge CFStringRef)displayName, surface, 0, 0);
        if (gIOSurfaceLock(surface, kLaraIOSurfaceLockReadOnly, NULL) != 0) {
            continue;
        }
        void *base = gIOSurfaceGetBaseAddress(surface);
        size_t bpr = gIOSurfaceGetBytesPerRow(surface);
        if (base && bpr >= width * 4u) {
            CGColorSpaceRef space = lara_shot_srgb_colorspace();
            CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, base, bpr * height, NULL);
            CGImageRef raw = NULL;
            if (space && provider) {
                raw = CGImageCreate(width, height, 8, 32, bpr, space,
                                    kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little,
                                    provider, NULL, false, kCGRenderingIntentDefault);
            }
            if (raw) {
                result = lara_shot_copy_cgimage_8bit(raw);
                CGImageRelease(raw);
            }
            if (provider) { CGDataProviderRelease(provider); }
            if (space) { CGColorSpaceRelease(space); }
        }
        gIOSurfaceUnlock(surface, kLaraIOSurfaceLockReadOnly, NULL);
        if (result) { break; }
    }
    CFRelease(surface);
    if (!result) {
        [attempts addObject:@"render_server_display: could not copy rendered display"];
    }
    return result;
}

static UIImage * _Nullable lara_shot_capture_on_main(NSMutableArray<NSString *> *attempts,
                                                     NSMutableArray<NSString *> *strategyOut) {
    UIImage *captured = nil;
    NSString *strategy = nil;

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
        NSArray<NSString *> *displayNames = lara_shot_display_names();
        for (NSString *displayName in displayNames) {
            @try {
                CGImageRef cgImage = gRenderServerCaptureDisplay(0,
                                                                 (__bridge CFStringRef)displayName,
                                                                 NULL);
                if (cgImage) {
                    UIImage *image = lara_shot_image_from_cgimage(cgImage, @"render_server_capture_display", attempts);
                    CGImageRelease(cgImage);
                    if (image) {
                        captured = image;
                        strategy = @"render_server_capture_display";
                        break;
                    }
                }
            } @catch (NSException *exception) {
                [attempts addObject:[NSString stringWithFormat:@"render_server_capture_display: exception %@", exception.name]];
                break;
            }
        }
        if (!captured && !strategy) {
            [attempts addObject:@"render_server_capture_display: returned no image"];
        }
    }

    if (!captured && lara_shot_screen_surface_available()) {
        @try {
            Class windowClass = NSClassFromString(@"UIWindow");
            SEL sel = NSSelectorFromString(@"createScreenIOSurface");
            IMP imp = NULL;
            if (windowClass) {
                imp = class_getMethodImplementation(object_getClass((id)windowClass), sel);
            }
            if (imp) {
                const void *(*createSurface)(id, SEL) = (void *)imp;
                const void *surface = createSurface((id)windowClass, sel);
                if (surface) {
                    CGImageRef cgImage = gCreateCGImageFromIOSurface(surface);
                    CFRelease(surface);
                    if (cgImage) {
                        UIImage *image = lara_shot_image_from_cgimage(cgImage, @"screen_iosurface", attempts);
                        CGImageRelease(cgImage);
                        if (image) {
                            captured = image;
                            strategy = @"screen_iosurface";
                        }
                    } else {
                        [attempts addObject:@"screen_iosurface: UICreateCGImageFromIOSurface returned nil"];
                    }
                } else {
                    [attempts addObject:@"screen_iosurface: createScreenIOSurface returned nil"];
                }
            } else {
                [attempts addObject:@"screen_iosurface: selector unavailable"];
            }
        } @catch (NSException *exception) {
            [attempts addObject:[NSString stringWithFormat:@"screen_iosurface: exception %@", exception.name]];
        }
    }

    if (!captured && lara_shot_render_display_symbols_available()) {
        @try {
            CGImageRef cgImage = lara_shot_render_display_cgimage(attempts);
            if (cgImage) {
                UIImage *image = lara_shot_image_from_cgimage(cgImage, @"render_server_display", attempts);
                CGImageRelease(cgImage);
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
                                                                      NSError * _Nullable * _Nullable outError) {
    CGImageRef sourceCG = source.CGImage;
    if (!sourceCG) {
        lara_shot_set_error(outError, LaraScreenshotErrorCaptureFailed,
                            @"Captured image has no CGImage", nil);
        return nil;
    }
    size_t rawWidth = CGImageGetWidth(sourceCG);
    size_t rawHeight = CGImageGetHeight(sourceCG);
    if (rawWidth == 0 || rawHeight == 0 ||
        rawWidth > kLaraScreenshotMaxDimension || rawHeight > kLaraScreenshotMaxDimension) {
        lara_shot_set_error(outError, LaraScreenshotErrorCaptureFailed,
                            [NSString stringWithFormat:@"Captured image has invalid dimensions %zux%zu",
                             rawWidth, rawHeight], nil);
        return nil;
    }

    CGSize uprightSize = CGSizeZero;
    CGRect drawRect = lara_shot_draw_rect_for_image(source, &uprightSize);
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
    if (!(orientedSize.width >= 1.0 && orientedSize.height >= 1.0)) {
        lara_shot_set_error(outError, LaraScreenshotErrorRenderFailed,
                            @"Captured image has invalid oriented size", nil);
        return nil;
    }
    double orientedPixels = (double)orientedSize.width * (double)orientedSize.height;
    if (orientedPixels > kLaraScreenshotMaxPixels) {
        lara_shot_set_error(outError, LaraScreenshotErrorRenderFailed,
                            @"Captured image exceeds pixel budget", nil);
        return nil;
    }

    double scale = 1.0;
    if (maxWidth > 0.0 && (double)orientedSize.width > maxWidth) {
        scale = maxWidth / (double)orientedSize.width;
    }
    CGFloat targetWidth = (CGFloat)MAX(1.0, round((double)orientedSize.width * scale));
    CGFloat targetHeight = (CGFloat)MAX(1.0, round((double)orientedSize.height * scale));
    if ((double)targetWidth * (double)targetHeight > kLaraScreenshotMaxPixels) {
        lara_shot_set_error(outError, LaraScreenshotErrorRenderFailed,
                            @"Requested output image exceeds pixel budget", nil);
        return nil;
    }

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
        lara_shot_set_error(outError, LaraScreenshotErrorRenderFailed,
                            @"Could not redraw captured image", nil);
        return nil;
    }

    CGImageRef encodeCG = rendered.CGImage;
    CGImageRef copiedCG = NULL;
    if (CGImageGetBitsPerComponent(encodeCG) != 8 || CGImageGetBitsPerPixel(encodeCG) != 32) {
        copiedCG = lara_shot_copy_cgimage_8bit(encodeCG);
        if (copiedCG) {
            encodeCG = copiedCG;
        }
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
        lara_shot_set_error(outError, LaraScreenshotErrorEncodeFailed,
                            isJPEG ? @"JPEG encoding failed" : @"PNG encoding failed", nil);
        return nil;
    }
    if (encoded.length > kLaraScreenshotMaxEncodedBytes) {
        lara_shot_set_error(outError, LaraScreenshotErrorEncodeFailed,
                            @"Encoded screenshot exceeds 32 MiB limit", nil);
        return nil;
    }

    NSMutableDictionary<NSString *, id> *result = [NSMutableDictionary dictionary];
    result[@"data"] = encoded;
    result[@"format"] = isJPEG ? @"jpeg" : @"png";
    result[@"mimeType"] = isJPEG ? @"image/jpeg" : @"image/png";
    result[@"width"] = @((long long)finalWidth);
    result[@"height"] = @((long long)finalHeight);
    result[@"bytes"] = @((unsigned long long)encoded.length);
    result[@"strategy"] = strategy ?: @"unknown";
    result[@"orientation"] = lara_shot_orientation_name(screenOrientation);
    if (isJPEG) {
        result[@"quality"] = @(quality);
    }
    return [result copy];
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
        status[@"formats"] = @[@"png", @"jpeg"];
        status[@"defaultFormat"] = @"png";
        status[@"supportsQuality"] = @YES;
        status[@"supportsMaxWidth"] = @YES;
        status[@"maxWidthRange"] = @[@16, @8192];
        status[@"strategies"] = [strategies copy];
        status[@"uikitScreenImageAvailable"] = @(uikit);
        status[@"uikitScreenImageWithRotationAvailable"] = @(uikitRotation);
        status[@"renderServerCaptureDisplayAvailable"] = @(renderCapture);
        status[@"screenIOSurfaceAvailable"] = @(screenSurface);
        status[@"renderServerDisplayAvailable"] = @(renderDisplay);

        NSString *lastError = nil;
        NSString *lastStrategy = nil;
        @synchronized(gScreenshotStateLock) {
            lastError = gScreenshotLastError;
            lastStrategy = gScreenshotLastStrategy;
        }
        status[@"lastError"] = lastError ? (id)lastError : (id)[NSNull null];
        status[@"lastStrategy"] = lastStrategy ? (id)lastStrategy : (id)[NSNull null];

        NSData *data = [NSJSONSerialization dataWithJSONObject:status options:0 error:nil];
        if (data) {
            NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (json) { return json; }
        }
        return @"{\"available\":false,\"supported\":false}";
    }
}

NSDictionary<NSString *, id> * _Nullable lara_screenshot_capture(NSString * _Nullable format,
                                                                 double quality,
                                                                 double maxWidth,
                                                                 NSError * _Nullable * _Nullable error) {
    @autoreleasepool {
        lara_screenshot_init();
        if (error) { *error = nil; }

        NSString *normalizedFormat = format ? format.lowercaseString : @"png";
        if ([normalizedFormat isEqualToString:@"jpg"]) { normalizedFormat = @"jpeg"; }
        if (![normalizedFormat isEqualToString:@"png"] && ![normalizedFormat isEqualToString:@"jpeg"]) {
            lara_shot_set_error(error, LaraScreenshotErrorInvalidParameters,
                                @"format must be 'png' or 'jpeg'", nil);
            return nil;
        }
        if (!isfinite(quality) || quality < 0.0 || quality > 1.0) {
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

        @synchronized(gScreenshotLock) {
            NSMutableArray<NSString *> *attempts = [NSMutableArray array];
            NSMutableArray<NSString *> *strategyOut = [NSMutableArray array];
            __block UIImage *captured = nil;
            __block NSString *naturalStrategy = nil;
            __block UIInterfaceOrientation screenOrientation = UIInterfaceOrientationPortrait;

            void (^captureBlock)(void) = ^{
                @autoreleasepool {
                    screenOrientation = lara_shot_screen_orientation_on_main();
                    captured = lara_shot_capture_on_main(attempts, strategyOut);
                    naturalStrategy = strategyOut.firstObject;
                }
            };
            if ([NSThread isMainThread]) {
                captureBlock();
            } else {
                dispatch_sync(dispatch_get_main_queue(), captureBlock);
            }

            if (!captured) {
                NSString *detail = attempts.count > 0
                    ? [attempts componentsJoinedByString:@"; "]
                    : @"no supported capture API found";
                NSString *message = [NSString stringWithFormat:@"Screenshot capture failed: %@", detail];
                @synchronized(gScreenshotStateLock) {
                    gScreenshotLastError = message;
                    gScreenshotLastStrategy = nil;
                }
                lara_shot_set_error(error, LaraScreenshotErrorCaptureFailed, message, attempts);
                return nil;
            }

            NSError *encodeError = nil;
            NSDictionary<NSString *, id> *result = lara_shot_encode_image(captured,
                                                                           normalizedFormat,
                                                                           quality,
                                                                           maxWidth,
                                                                           screenOrientation,
                                                                           naturalStrategy ?: @"unknown",
                                                                           &encodeError);
            if (!result) {
                NSString *message = encodeError.localizedDescription ?: @"Screenshot encoding failed";
                @synchronized(gScreenshotStateLock) {
                    gScreenshotLastError = message;
                    gScreenshotLastStrategy = nil;
                }
                if (error) { *error = encodeError; }
                return nil;
            }
            @synchronized(gScreenshotStateLock) {
                gScreenshotLastError = nil;
                gScreenshotLastStrategy = naturalStrategy;
            }
            return result;
        }
    }
}

NS_ASSUME_NONNULL_END
