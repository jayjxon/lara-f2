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
/// `available`/`supported` are true when at least one strategy's symbols exist;
/// an actual capture can still fail (for example while the screen is locked).
NSString *lara_screenshot_status_json(void);

/// Capture the current screen and encode it as PNG (default) or JPEG.
///
/// @param format      `png` or `jpeg` (`jpg` is accepted as an alias); nil -> png.
/// @param quality     JPEG quality in 0...1 (ignored for PNG).
/// @param maxWidth    Optional maximum output pixel width (0 = native size);
///                    images wider than this are downscaled proportionally.
/// @param error       On failure, receives an NSError whose userInfo may contain
///                    an `attempts` array describing each strategy that failed.
/// @return Dictionary with `data` (NSData), `format`, `mimeType`, `width`,
///         `height`, `bytes`, `strategy` and `orientation`, or nil on failure.
NSDictionary<NSString *, id> * _Nullable lara_screenshot_capture(NSString * _Nullable format,
                                                                 double quality,
                                                                 double maxWidth,
                                                                 NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
