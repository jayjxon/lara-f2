//
//  lara-Bridging-Header.h
//  lara
//

@import UIKit;
#import <Foundation/Foundation.h>

#import "krw_bridge.h"
#import "offsets.h"
#import "offsets_profile.h"
#import "utils.h"
#import "vnode.h"
#import "apfs.h"
#import "vfs.h"
#import "sbx.h"
#import "IconServices.h"
#import "rc.h"
#import "RemoteCall.h"
#import "rctest.h"
#import "decrypt.h"
#import "persistence.h"
#import "ota.h"
#import "screentime.h"
#import "classes/cyanide_home/CHome.h"
#import "classes/TweakLoader.h"
void cy_clear_external_proc(void);
void cy_clear_external_proc_preserving_theme(bool preserveTheme);
void cy_clear_external_proc_if_matches(RemoteCall * _Nullable proc, bool preserveTheme);
void cy_quiesce_external_proc(void);
void cy_resume_external_proc(void);
void cy_stop_all_status_overlays(void);
bool ch_remote_begin_operation(void);
void ch_remote_end_operation(void);
void ch_remote_begin_drain(void);
void ch_remote_wait_drain(void);
bool ch_remote_session_is_broken(void);

#import <zlib.h>

void lara_usdbg_xpc_wake(const char *service);
void lara_usdbg_notify_post(const char *name);
void lara_usdbg_js_set_timeout(void *ctxObj, double seconds);
bool lara_usdbg_safe_mem_read(uint64_t addr, void *buf, uint64_t len);
bool lara_usdbg_safe_mem_write(uint64_t addr, const void *buf, uint64_t len);

// Experimental UI automation primitives (see classes/LaraAutomation.h).
#import "classes/LaraAutomation.h"
// Native screenshot capture primitives (see classes/LaraScreenshot.h).
#import "classes/LaraScreenshot.h"
// SpringBoard UI automation state/app helpers (see classes/LaraUIAutomationSupport.h).
#import "classes/LaraUIAutomationSupport.h"
// Shared RemoteCall/ObjC bridge (for UI automation overlay helpers).
#import "classes/cyanide_status/CYRemoteCompatBridge.h"

long findcachedataoff(const char *mgkey);
void LaraClearIconCache(void);

@interface UIDevice(Private)
+ (BOOL)_hasHomeButton;
@end

void test(NSString *path);

NS_ASSUME_NONNULL_BEGIN

@interface VarCleanBridge : NSObject

+ (NSDictionary *)loadRulesNamed:(NSString *)resourceName
                        inBundle:(NSBundle *)bundle
                           error:(NSError * _Nullable * _Nullable)error;

+ (BOOL)probePathExists:(NSString *)path
            isDirectory:(BOOL *)isDirectory
              isSymlink:(BOOL *)isSymlink;

@end

NS_ASSUME_NONNULL_END
