//
//  LaraScreenshot.h
//  lara-f2
//
//  Native screen capture primitives used by the daemon JSON-RPC bridge.
//  Private UIKit / QuartzCore / IOSurface symbols are resolved dynamically so
//  the app still links cleanly against the public SDK, and capability status is
//  reported honestly instead of claiming success from symbol loading alone.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// JSON snapshot describing which capture strategies are available at runtime.
/// `available`/`supported` are true when at least one strategy's symbols exist
/// (symbol-only preconditions); an actual capture can still fail (for example
/// while the screen is locked or backgrounded). Extra fields report the
/// availability basis, last capture result, output limits and color contract.
NSString *lara_screenshot_status_json(void);

/// Capture the current screen and encode it as PNG (default) or JPEG.
///
/// @param format      `png` or `jpeg` (`jpg` is accepted as an alias); nil -> png.
/// @param quality     JPEG quality in 0...1. Ignored for PNG (and only validated
///                    for JPEG by this C API; the Swift RPC layer validates both).
/// @param maxWidth    Optional maximum output pixel width (0 = native size);
///                    images wider than this are downscaled proportionally.
/// @param error       On failure, receives an NSError whose userInfo may contain
///                    an `attempts` array describing each strategy that failed
///                    (populated for capture and encoding failures).
/// @return Dictionary with `data` (NSData), `format`, `mimeType`, `width`,
///         `height`, `bytes`, `strategy`, `orientation` (interface orientation
///         metadata), `rotationApplied`, `colorSpace` (`sRGB`) and, for JPEG,
///         `quality`, or nil on failure.
///
/// Output is always converted to an 8-bit standard-range sRGB bitmap before
/// encoding. `orientation` uses UIKit UIInterfaceOrientation names (the same
/// convention as uiAutomation.geometry.orientation / device.state).
/// Capture uses the active foreground screen/window scene when available and
/// falls back to the main screen; the render_server_display tier supports only
/// the main display.
NSDictionary<NSString *, id> * _Nullable lara_screenshot_capture(NSString * _Nullable format,
                                                                 double quality,
                                                                 double maxWidth,
                                                                 NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
