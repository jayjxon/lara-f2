//
//  LaraOverlayBridge.h
//  lara-f2
//
//  Minimal CHRemote declarations for the Swift UI overlay/state bridges.
//  Importing the full CYRemoteCompatBridge.h here conflicts with CHRemote.h's
//  macro-renamed r_perf_snapshot declaration in the Swift bridging header.
//

#ifndef LaraOverlayBridge_h
#define LaraOverlayBridge_h

#import <stdint.h>
#import <stdbool.h>
#import <stddef.h>

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import "../kexploit/TaskRop/RemoteCall.h"
void ch_remote_set_session(RemoteCall * _Nullable proc);
RemoteCall * _Nullable ch_remote_get_session(void);
bool ch_remote_begin_operation(void);
void ch_remote_end_operation(void);
bool ch_remote_is_quiesced(void);
void ch_remote_lock_rc(void);
void ch_remote_unlock_rc(void);
#endif

int remote_call_current_pid(void);

uint64_t ch_r_class(const char *name);
uint64_t ch_r_sel(const char *name);
uint64_t ch_r_msg2_main(uint64_t obj, const char *selName,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t ch_r_msg2_main_raw(uint64_t obj, const char *selName,
                            const void * _Nullable a0, size_t a0Size,
                            const void * _Nullable a1, size_t a1Size,
                            const void * _Nullable a2, size_t a2Size,
                            const void * _Nullable a3, size_t a3Size);
bool ch_r_responds(uint64_t obj, const char *selName);
uint64_t ch_r_nsstr_retained(const char *s);
void ch_r_release(uint64_t obj);

#endif /* LaraOverlayBridge_h */
