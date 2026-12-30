//
//  CHRemote.m
//  lara-f2 — Cyanide Home/SpringBoard port
//
//  Adapted from Cyanide's remote_objc.m (AGPL-3.0, kolbicz/Cyanide) and
//  rewired onto lara's RemoteCall primitive (no Cyanide exploit/offsets).
//

#import "CHRemote.h"
#import <dlfcn.h>
#import <pthread.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#include <stdio.h>

static uint64_t r_side_raw_zero_arg_msg(uint64_t obj, uint64_t sel, bool retainTarget, bool *okOut);
static uint64_t r_side_retain_checked(uint64_t obj, bool *callCompleted);
static uint64_t r_runtime_method_signature(uint64_t obj, uint64_t sel);

static RemoteCall *gCHRemoteProc = nil;
static int gCHRemotePid = 0;
static uint64_t gCHRemoteTask = 0;
static int gCHRemoteLastPid = 0;
static uint64_t gCHRemoteLastTask = 0;
static uint64_t gCHRemoteGeneration = 0;
static pthread_mutex_t gCHRemoteLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t gOpLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gOpCond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t gRemoteCallLock;

__attribute__((constructor)) static void ch_remote_init_recursive_locks(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&gRemoteCallLock, &attr);
    pthread_mutexattr_destroy(&attr);
}
static int gOpActiveCount = 0;
static bool gOpDraining = false;
static void (*gCHLogCallback)(const char *message) = NULL;
static int gCHDebugCalls = 0;
static int gCHDebugBudget = 0;

void ch_remote_set_debug_calls(int on) {
    gCHDebugCalls = on ? 1 : 0;
    gCHDebugBudget = on ? 300 : 0;
}

static void ch_debug_call(const char *kind, const char *selName, uint64_t obj, uint64_t a0) {
    if (!gCHDebugCalls || gCHDebugBudget <= 0) return;
    gCHDebugBudget--;
    char buf[220];
    snprintf(buf, sizeof(buf), "[RC] %s %s obj=0x%llx a0=0x%llx (%d left)\n",
             kind, selName ? selName : "?", (unsigned long long)obj,
             (unsigned long long)a0, gCHDebugBudget);
    fputs(buf, stdout);
    fflush(stdout);
}

void ch_set_log_callback(void (*cb)(const char *message)) {
    gCHLogCallback = cb;
}

void ch_logf(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (gCHLogCallback) {
        gCHLogCallback(buf);
    } else {
        fputs(buf, stdout);
        fflush(stdout);
    }
}

void ch_remote_set_session(RemoteCall *proc) {
    pthread_mutex_lock(&gRemoteCallLock);
    int pid = proc ? (int)proc.pid : 0;
    uint64_t task = proc ? proc.taskAddr : 0;
    pthread_mutex_lock(&gCHRemoteLock);
    // Rebinding the identical session must be idempotent so caches, retained
    // invocations, keep ring and scratch buffer are not leaked on every action.
    if (gCHRemoteProc == proc && gCHRemotePid == pid && gCHRemoteTask == task) {
        pthread_mutex_unlock(&gCHRemoteLock);
        pthread_mutex_unlock(&gRemoteCallLock);
        return;
    }
    if (!proc) {
        // Detach the destroyed/lifecycle session but keep the last target
        // identity + generation: if the same SpringBoard process comes back
        // (background/foreground), its retained invocation cache and scratch
        // memory are still valid in that process and can be reused. A new
        // SpringBoard (respring) changes pid/task and gets a new generation.
        gCHRemoteProc = nil;
        gCHRemotePid = 0;
        gCHRemoteTask = 0;
        pthread_mutex_unlock(&gCHRemoteLock);
        pthread_mutex_unlock(&gRemoteCallLock);
        return;
    }
    bool sameTarget = (pid > 0 && task != 0 &&
                       pid == gCHRemoteLastPid && task == gCHRemoteLastTask);
    if (!sameTarget) gCHRemoteGeneration++;
    gCHRemoteLastPid = pid;
    gCHRemoteLastTask = task;
    gCHRemoteProc = proc;
    gCHRemotePid = pid;
    gCHRemoteTask = task;
    pthread_mutex_unlock(&gCHRemoteLock);
    pthread_mutex_unlock(&gRemoteCallLock);
}

void ch_remote_lock_rc(void) {
    pthread_mutex_lock(&gRemoteCallLock);
}

void ch_remote_unlock_rc(void) {
    pthread_mutex_unlock(&gRemoteCallLock);
}

RemoteCall *ch_remote_get_session(void) {
    pthread_mutex_lock(&gRemoteCallLock);
    pthread_mutex_lock(&gCHRemoteLock);
    RemoteCall *p = gCHRemoteProc;
    pthread_mutex_unlock(&gCHRemoteLock);
    pthread_mutex_unlock(&gRemoteCallLock);
    return p;
}

bool ch_remote_session_is_broken(void) {
    RemoteCall *p = ch_remote_get_session();
    return p ? (p.isBroken != NO) : false;
}

int remote_call_current_pid(void) {
    RemoteCall *p = ch_remote_get_session();
    return p ? (int)p.pid : 0;
}

uint64_t remote_call_current_process_generation(void) {
    pthread_mutex_lock(&gCHRemoteLock);
    uint64_t gen = gCHRemoteGeneration;
    pthread_mutex_unlock(&gCHRemoteLock);
    return gen;
}

bool remote_call_uses_vphone_bridge(void) {
    return false;
}

bool ch_remote_read(uint64_t src, void *dst, uint64_t size) {
    RemoteCall *p = ch_remote_get_session();
    if (!p || !dst || p.isBroken) return false;
    return [p remoteRead:src to:dst size:size];
}

uint64_t ch_remote_read64(uint64_t src) {
    RemoteCall *p = ch_remote_get_session();
    if (!p || p.isBroken) return 0;
    uint64_t v = 0;
    if (![p remoteRead:src to:&v size:sizeof(v)]) return 0;
    return v;
}

bool ch_remote_write(uint64_t dst, const void *src, uint64_t size) {
    RemoteCall *p = ch_remote_get_session();
    if (!p || !src || p.isBroken) return false;
    return [p remote_write:dst from:src size:size];
}

bool ch_remote_write64(uint64_t dst, uint64_t value) {
    RemoteCall *p = ch_remote_get_session();
    if (!p || p.isBroken) return false;
    return [p remote_write64:dst value:value];
}

bool ch_remote_writeStr(uint64_t dst, const char *str) {
    RemoteCall *p = ch_remote_get_session();
    if (!p || !str || p.isBroken) return false;
    return [p remote_write:dst string:str];
}

// Blanket delay paid before every remote ObjC interaction. It exists to give
// SpringBoard a moment to finish whatever the previous call kicked off, but it
// was applied unconditionally — including to pure queries that have no side
// effects at all. At 50ms a tweak issuing a few hundred messages spends most of
// its wall-clock time asleep here. r_settle_us() tunes it at runtime.
static useconds_t gSettleUS = 50000;

// Settle policy. The default reproduces the historical behaviour exactly.
//   RSettleCompatible - 50 ms before every mutating message (as shipped).
//   RSettleFast       - same rule, 5 ms.
//   RSettleAsyncOnly  - only settle when work is genuinely still in flight,
//                       i.e. after an r_msg2_main_async() dispatch made with
//                       waitUntilDone:NO. Every other path goes through
//                       do_remote_call_stable(), which does not return until
//                       the target has finished running the selector, so there
//                       is nothing left to wait for.
static int gSettleMode = 0;
static bool gSettleOwed = false;
// Review F-25: settle policy (mode/delay), the async settle debt and the
// counters below are shared by every thread that sends remote messages.
// gSettleLock makes each read-modify-write atomic (in particular the
// read-and-clear of the debt, so concurrent callers can't both skip or both
// lose it). The sleep itself happens outside the lock, as before.
static pthread_mutex_t gSettleLock = PTHREAD_MUTEX_INITIALIZER;

// Rough accounting so the cost is visible in the log instead of guessed at.
static uint64_t gRemoteMsgCount = 0;
static uint64_t gSettleCount = 0;
static uint64_t gSettleSleptUS = 0;
// Every RemoteCall made through this file (r_msg, r_msg_main's internals,
// malloc/free, ...), not just the settled messages counted above.
static uint64_t gRoundTripCount = 0;
// Synchronous main-thread dispatches and the time spent blocked in them
// (round trip + SpringBoard main-queue wait + the selector itself).
static uint64_t gMainCallCount = 0;
static uint64_t gMainWaitUS = 0;

// Per-thread call status (see r_last_call_ok / r_last_main_ok).
static __thread bool t_r_last_ok = false;
// Whether the most recent r_call_stable/ch_r_call_addr actually reached the
// target call (true) or was refused in preflight (false).
static __thread bool t_r_call_sent = false;
static __thread bool t_r_main_ok = false;
// Whether the last main-thread dispatch got as far as handing the call to the
// target queue: false means it failed during setup and nothing can have run.
static __thread bool t_r_main_sent = false;
static __thread bool t_r_async_maybe_ran = false;

// Thread-local off-main dispatch mode. AX / accessibility queries can block
// for a long time in AX IPC while the inspected app is launching/unresponsive.
// Running them on SpringBoard's main thread freezes SpringBoard; running them
// on the RemoteCall synthetic worker blocks that worker inside a single RC
// call until the hard 10s timeout and quarantines the session until respring.
// Instead, AX operations run as NSOperationQueue work items on a private
// worker thread (or mainQueue for APIs that require the main thread) and the
// synthetic worker polls isFinished in short calls with an overall deadline.
// A stuck call therefore only abandons its invocation/worker and never breaks
// the RemoteCall session.
static __thread int t_r_side_dispatch = 0;
static __thread const char *t_r_main_sel_name = NULL;

void r_begin_side_dispatch(void) { t_r_side_dispatch++; }
void r_end_side_dispatch(void) { if (t_r_side_dispatch > 0) t_r_side_dispatch--; }
bool r_side_dispatch_active(void) { return t_r_side_dispatch > 0; }

enum {
    R_MAIN_EXEC_NOT_SENT = 0,
    R_MAIN_EXEC_OK,
    R_MAIN_EXEC_TIMEOUT,
    R_MAIN_EXEC_BUSY,
    R_MAIN_EXEC_FAILED,
};

#define R_MAIN_DISPATCH_TIMEOUT_MS 5000
#define R_SIDE_QUEUE_POISON_LIMIT 4
#define R_SIDE_QUEUE_POISON_COOLDOWN_NS (30ULL * 1000ULL * 1000ULL * 1000ULL)

static pthread_mutex_t gMainExecLock = PTHREAD_MUTEX_INITIALIZER;
static int gMainExecPid = 0;
static uint64_t gMainExecGen = 0;
static uint64_t gMainExecOpCls = 0;
static uint64_t gMainExecQueueCls = 0;
static uint64_t gMainExecMainQueue = 0;
static uint64_t gMainExecSideQueue = 0;
static int gMainExecSidePoisonCount = 0;
static uint64_t gMainExecSidePoisonLastNs = 0;
// Second side lane (selected when side dispatch nesting >= 2, used by the
// state _accessibilityFrontMostApplication probe) so it does not queue behind
// a long AX tree walk on lane 0.
static uint64_t gMainExecSideQueueAlt = 0;
static int gMainExecSidePoisonCountAlt = 0;
static uint64_t gMainExecSidePoisonLastNsAlt = 0;
static uint64_t gMainExecSelAlloc = 0;
static uint64_t gMainExecSelInit = 0;
static uint64_t gMainExecSelInitWithInvocation = 0;
static uint64_t gMainExecSelAddOperation = 0;
static uint64_t gMainExecSelIsFinished = 0;
static uint64_t gMainExecSelRetain = 0;
static uint64_t gMainExecSelRelease = 0;
static uint64_t gMainExecSelMainQueue = 0;
static uint64_t gMainExecSelMaxConcurrent = 0;
static int gMainExecPendingPid = 0;
static uint64_t gMainExecPendingGen = 0;
static uint64_t gMainExecPendingOp = 0;
static uint64_t gMainExecPendingInv = 0;

static void r_main_exec_reset_if_needed(int pid, uint64_t gen)
{
    if (gMainExecPid == pid && gMainExecGen == gen) return;
    // Old target process is gone; its remote references died with it. Do not
    // message those objects; intentionally leak a stuck side queue/worker.
    gMainExecPid = pid;
    gMainExecGen = gen;
    gMainExecOpCls = 0;
    gMainExecQueueCls = 0;
    gMainExecMainQueue = 0;
    gMainExecSideQueue = 0;
    gMainExecSidePoisonCount = 0;
    gMainExecSidePoisonLastNs = 0;
    gMainExecSideQueueAlt = 0;
    gMainExecSidePoisonCountAlt = 0;
    gMainExecSidePoisonLastNsAlt = 0;
    gMainExecSelAlloc = 0;
    gMainExecSelInit = 0;
    gMainExecSelInitWithInvocation = 0;
    gMainExecSelAddOperation = 0;
    gMainExecSelIsFinished = 0;
    gMainExecSelRetain = 0;
    gMainExecSelRelease = 0;
    gMainExecSelMainQueue = 0;
    gMainExecSelMaxConcurrent = 0;
    gMainExecPendingPid = 0;
    gMainExecPendingGen = 0;
    gMainExecPendingOp = 0;
    gMainExecPendingInv = 0;
}

static bool r_main_exec_resolve_locked(void)
{
    if (!gMainExecOpCls) gMainExecOpCls = r_class("NSInvocationOperation");
    if (!gMainExecQueueCls) gMainExecQueueCls = r_class("NSOperationQueue");
    if (!gMainExecSelAlloc) gMainExecSelAlloc = r_sel("alloc");
    if (!gMainExecSelInit) gMainExecSelInit = r_sel("init");
    if (!gMainExecSelInitWithInvocation) gMainExecSelInitWithInvocation = r_sel("initWithInvocation:");
    if (!gMainExecSelAddOperation) gMainExecSelAddOperation = r_sel("addOperation:");
    if (!gMainExecSelIsFinished) gMainExecSelIsFinished = r_sel("isFinished");
    if (!gMainExecSelRetain) gMainExecSelRetain = r_sel("retain");
    if (!gMainExecSelRelease) gMainExecSelRelease = r_sel("release");
    if (!gMainExecSelMainQueue) gMainExecSelMainQueue = r_sel("mainQueue");
    if (!gMainExecSelMaxConcurrent) gMainExecSelMaxConcurrent = r_sel("setMaxConcurrentOperationCount:");
    return gMainExecOpCls && gMainExecQueueCls &&
           gMainExecSelAlloc && gMainExecSelInit &&
           gMainExecSelInitWithInvocation && gMainExecSelAddOperation &&
           gMainExecSelIsFinished && gMainExecSelRetain &&
           gMainExecSelRelease && gMainExecSelMainQueue &&
           gMainExecSelMaxConcurrent;
}

// Returns OK when no pending main-queue operation remains (after cleanup),
// BUSY when the previous timed-out operation is still running, or FAILED
// when the session reply was lost.
static int r_main_exec_reap_pending_locked(void)
{
    if (!gMainExecPendingOp) return R_MAIN_EXEC_OK;
    uint64_t op = gMainExecPendingOp;
    uint64_t inv = gMainExecPendingInv;
    uint64_t fin = r_msg(op, gMainExecSelIsFinished, 0, 0, 0, 0);
    if (!r_last_call_ok()) return R_MAIN_EXEC_FAILED;
    if ((fin & 0xff) == 0) return R_MAIN_EXEC_BUSY;
    gMainExecPendingPid = 0;
    gMainExecPendingGen = 0;
    gMainExecPendingOp = 0;
    gMainExecPendingInv = 0;
    r_msg(op, gMainExecSelRelease, 0, 0, 0, 0);
    if (inv) r_msg(inv, gMainExecSelRelease, 0, 0, 0, 0);
    return R_MAIN_EXEC_OK;
}

// Dispatches a prepared NSInvocation through NSOperationQueue as an
// NSInvocationOperation and polls -isFinished with bounded short RemoteCall
// calls. Never sends a long blocking performSelectorOnMainThread:waitUntilDone:
// so a slow/stuck target can never wedge the synthetic worker or quarantine
// the session. *sentOut is true once addOperation: may have run.
static int r_invoke_on_queue(uint64_t inv, const char *selName, bool side, bool *sentOut)
{
    if (sentOut) *sentOut = false;
    if (!r_is_objc_ptr(inv)) return R_MAIN_EXEC_NOT_SENT;
    int pid = remote_call_current_pid();
    uint64_t gen = remote_call_current_process_generation();
    if (pid <= 0 || !gen) return R_MAIN_EXEC_NOT_SENT;

    uint64_t callStartNs = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    pthread_mutex_lock(&gMainExecLock);
    int result = R_MAIN_EXEC_NOT_SENT;
    bool opCreated = false;
    bool invRetained = false;
    bool dispatched = false;
    uint64_t op = 0;
    bool altLane = side && t_r_side_dispatch >= 2;
    int *sidePoison = altLane ? &gMainExecSidePoisonCountAlt : &gMainExecSidePoisonCount;
    uint64_t *sideLastPoison = altLane ? &gMainExecSidePoisonLastNsAlt : &gMainExecSidePoisonLastNs;
    uint64_t *sideQueue = altLane ? &gMainExecSideQueueAlt : &gMainExecSideQueue;
    do {
        r_main_exec_reset_if_needed(pid, gen);
        if (!r_main_exec_resolve_locked()) break;
        if (!side) {
            int reap = r_main_exec_reap_pending_locked();
            if (reap != R_MAIN_EXEC_OK) { result = reap; break; }
        } else if (*sidePoison >= R_SIDE_QUEUE_POISON_LIMIT) {
            uint64_t nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            if (*sideLastPoison != 0 &&
                nowNs > *sideLastPoison &&
                (nowNs - *sideLastPoison) >= R_SIDE_QUEUE_POISON_COOLDOWN_NS) {
                // Re-enable side dispatch after a cooldown instead of
                // disabling it permanently for this SpringBoard process.
                *sidePoison = 0;
                *sideLastPoison = 0;
                *sideQueue = 0;
            }
        }
        if (side && *sidePoison >= R_SIDE_QUEUE_POISON_LIMIT) {
            result = R_MAIN_EXEC_BUSY;
            break;
        }
        uint64_t queue = 0;
        if (side) {
            if (!*sideQueue) {
                uint64_t qAlloc = r_msg(gMainExecQueueCls, gMainExecSelAlloc, 0, 0, 0, 0);
                if (!r_last_call_ok() || !r_is_objc_ptr(qAlloc)) break;
                uint64_t q = r_msg(qAlloc, gMainExecSelInit, 0, 0, 0, 0);
                if (!r_last_call_ok() || !r_is_objc_ptr(q)) {
                    if (r_is_objc_ptr(qAlloc)) {
                        r_msg(qAlloc, gMainExecSelRelease, 0, 0, 0, 0);
                    }
                    break;
                }
                r_msg(q, gMainExecSelMaxConcurrent, 1, 0, 0, 0);
                if (!r_last_call_ok()) {
                    r_msg(q, gMainExecSelRelease, 0, 0, 0, 0);
                    break;
                }
                *sideQueue = q;
            }
            queue = *sideQueue;
        } else {
            if (!gMainExecMainQueue) {
                uint64_t q = r_msg(gMainExecQueueCls, gMainExecSelMainQueue, 0, 0, 0, 0);
                if (!r_last_call_ok() || !r_is_objc_ptr(q)) break;
                gMainExecMainQueue = q;
            }
            queue = gMainExecMainQueue;
        }
        uint64_t retained = r_msg(inv, gMainExecSelRetain, 0, 0, 0, 0);
        if (!r_last_call_ok() || !r_is_objc_ptr(retained)) break;
        invRetained = true;
        uint64_t opAlloc = r_msg(gMainExecOpCls, gMainExecSelAlloc, 0, 0, 0, 0);
        if (!r_last_call_ok() || !r_is_objc_ptr(opAlloc)) break;
        op = r_msg(opAlloc, gMainExecSelInitWithInvocation, inv, 0, 0, 0);
        if (!r_last_call_ok() || !r_is_objc_ptr(op)) {
            if (r_is_objc_ptr(opAlloc)) {
                r_msg(opAlloc, gMainExecSelRelease, 0, 0, 0, 0);
            }
            op = 0;
            break;
        }
        opCreated = true;
        r_msg(queue, gMainExecSelAddOperation, op, 0, 0, 0);
        bool addOK = r_last_call_ok();
        bool addSent = t_r_call_sent;
        if (!addOK) {
            if (addSent) {
                dispatched = true;
                if (sentOut) *sentOut = true;
                result = R_MAIN_EXEC_TIMEOUT;
            } else {
                // Preflight refused before sending: nothing was queued, so do
                // not leave a pending NSInvocationOperation behind.
                result = R_MAIN_EXEC_NOT_SENT;
            }
            break;
        }
        dispatched = true;
        if (sentOut) *sentOut = true;
        uint64_t deadlineNs = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) +
                              (uint64_t)R_MAIN_DISPATCH_TIMEOUT_MS * 1000000ULL;
        uint64_t sleepUS = 500;
        bool finished = false;
        bool pollFailed = false;
        for (;;) {
            uint64_t fin = r_msg(op, gMainExecSelIsFinished, 0, 0, 0, 0);
            if (!r_last_call_ok()) { pollFailed = true; break; }
            if ((fin & 0xff) != 0) { finished = true; break; }
            uint64_t nowNs = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            if (nowNs >= deadlineNs) break;
            uint64_t remainMs = (deadlineNs - nowNs) / 1000000ULL;
            uint64_t slMs = sleepUS / 1000ULL;
            if (slMs < 1) slMs = 1;
            if (slMs > remainMs) slMs = remainMs;
            if (slMs == 0) slMs = 1;
            usleep((useconds_t)(slMs * 1000ULL));
            if (sleepUS < 8000) {
                sleepUS = (sleepUS < 2000) ? sleepUS * 2 : 8000;
            }
        }
        if (finished) {
            if (side) *sidePoison = 0;
            r_msg(inv, gMainExecSelRelease, 0, 0, 0, 0);
            invRetained = false;
            r_msg(op, gMainExecSelRelease, 0, 0, 0, 0);
            op = 0;
            opCreated = false;
            result = R_MAIN_EXEC_OK;
            break;
        }
        result = pollFailed ? R_MAIN_EXEC_FAILED : R_MAIN_EXEC_TIMEOUT;
        break;
    } while (0);

    if (dispatched && result != R_MAIN_EXEC_OK) {
        // The selector may still run. Do not reuse the invocation; leave the
        // in-flight operation to finish (main) or leak it with the poisoned
        // side queue. The helper's extra invocation retain protects it.
        if (!side) {
            gMainExecPendingPid = pid;
            gMainExecPendingGen = gen;
            gMainExecPendingOp = op;
            gMainExecPendingInv = invRetained ? inv : 0;
        } else {
            *sideQueue = 0;
            (*sidePoison)++;
            *sideLastPoison = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        }
        opCreated = false;
        invRetained = false;
    }
    if (opCreated && op) {
        r_msg(op, gMainExecSelRelease, 0, 0, 0, 0);
    }
    if (invRetained) {
        r_msg(inv, gMainExecSelRelease, 0, 0, 0, 0);
    }
    pthread_mutex_unlock(&gMainExecLock);

    uint64_t elapsedNs = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - callStartNs;
    __atomic_fetch_add(&gMainCallCount, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&gMainWaitUS, elapsedNs / 1000, __ATOMIC_RELAXED);
    if (result != R_MAIN_EXEC_OK) {
        const char *why = result == R_MAIN_EXEC_TIMEOUT ? "timeout" :
                          (result == R_MAIN_EXEC_BUSY ? "busy" : "failed");
        ch_logf("[R_OBJC] main dispatch %s mode=%s sel=%s sent=%d after %llums\n",
                why, side ? "side" : "main",
                (selName && selName[0]) ? selName : "?",
                (sentOut && *sentOut) ? 1 : 0,
                (unsigned long long)(elapsedNs / 1000000ULL));
    }
    return result;
}

// Backwards-compatible boolean wrapper used by invocation/tweak helpers.
static bool r_invoke_on_main_wait(uint64_t inv, const char *selName)
{
    pthread_mutex_lock(&gRemoteCallLock);
    bool sent = false;
    int rc = r_invoke_on_queue(inv, selName, r_side_dispatch_active(), &sent);
    t_r_main_sent = sent;
    t_r_main_ok = (rc == R_MAIN_EXEC_OK);
    pthread_mutex_unlock(&gRemoteCallLock);
    return rc == R_MAIN_EXEC_OK;
}

#define R_OBJC_CACHE_CAP 192
#define R_OBJC_CACHE_NAME_MAX 96

typedef struct {
    int pid;
    uint64_t gen;   // remote_call_current_process_generation() (review F-25)
    char name[R_OBJC_CACHE_NAME_MAX];
    uint64_t value;
} RemoteObjCCacheEntry;

static pthread_mutex_t gObjCCacheLock = PTHREAD_MUTEX_INITIALIZER;
static bool gCHQuiesced = false;
static RemoteObjCCacheEntry gSelCache[R_OBJC_CACHE_CAP];
static RemoteObjCCacheEntry gClassCache[R_OBJC_CACHE_CAP];
static int gSelCacheNext = 0;
static int gClassCacheNext = 0;

static bool r_cacheable_name(const char *name)
{
    return name && name[0] && strlen(name) < R_OBJC_CACHE_NAME_MAX;
}

static uint64_t r_cache_lookup(RemoteObjCCacheEntry *cache, int pid, uint64_t gen, const char *name)
{
    if (pid <= 0 || !gen || !r_cacheable_name(name)) return 0;

    uint64_t value = 0;
    pthread_mutex_lock(&gObjCCacheLock);
    for (int i = 0; i < R_OBJC_CACHE_CAP; i++) {
        if (cache[i].pid == pid && cache[i].gen == gen && cache[i].value &&
            strcmp(cache[i].name, name) == 0) {
            value = cache[i].value;
            break;
        }
    }
    pthread_mutex_unlock(&gObjCCacheLock);
    return value;
}

static void r_cache_store(RemoteObjCCacheEntry *cache, int *nextSlot, int pid, uint64_t gen, const char *name, uint64_t value)
{
    if (pid <= 0 || !gen || !value || !r_cacheable_name(name)) return;

    pthread_mutex_lock(&gObjCCacheLock);
    for (int i = 0; i < R_OBJC_CACHE_CAP; i++) {
        if (cache[i].pid == pid && cache[i].gen == gen && strcmp(cache[i].name, name) == 0) {
            cache[i].value = value;
            pthread_mutex_unlock(&gObjCCacheLock);
            return;
        }
    }

    int slot = -1;
    for (int i = 0; i < R_OBJC_CACHE_CAP; i++) {
        // An entry of an older incarnation of this pid is dead: reuse it.
        if (cache[i].pid == 0 || cache[i].value == 0 ||
            (cache[i].pid == pid && cache[i].gen != gen)) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = *nextSlot;
        *nextSlot = (*nextSlot + 1) % R_OBJC_CACHE_CAP;
    }

    cache[slot].pid = pid;
    cache[slot].gen = gen;
    strncpy(cache[slot].name, name, sizeof(cache[slot].name) - 1);
    cache[slot].name[sizeof(cache[slot].name) - 1] = '\0';
    cache[slot].value = value;
    pthread_mutex_unlock(&gObjCCacheLock);
}

static void r_settle(void)
{
    useconds_t sleepUS = 0;
    bool report = false;
    uint64_t msgs = 0, settles = 0, slept = 0;
    pthread_mutex_lock(&gSettleLock);
    gRemoteMsgCount++;
    msgs = gRemoteMsgCount;
    // Async-only: pay the debt left by a fire-and-forget dispatch, nothing else.
    bool skip = false;
    if (gSettleMode == 2) {
        if (!gSettleOwed) skip = true;
        else gSettleOwed = false;
    }
    if (!skip) {
        if (gSettleUS) {
            sleepUS = gSettleUS;
            gSettleCount++;
            gSettleSleptUS += gSettleUS;
        }
        // Periodic cost report — a tweak that feels slow can be checked
        // against this instead of guessed at.
        if ((gRemoteMsgCount % 250) == 0) {
            report = true;
            settles = gSettleCount;
            slept = gSettleSleptUS;
        }
    }
    pthread_mutex_unlock(&gSettleLock);

    if (sleepUS) usleep(sleepUS);
    if (report) {
        ch_logf("[R_OBJC] %llu remote messages, %llu settles, %llu ms slept in settles\n",
               msgs, settles, slept / 1000);
    }
}

// respondsToSelector: and friends are pure queries: they mutate nothing, so
// there is nothing for SpringBoard to settle after — unless a fire-and-forget
// dispatch is still outstanding (r_settle_owe). In that case the query may
// depend on that dispatch, so pay the small settle to preserve ordering.
static void r_settle_query(void)
{
    useconds_t sleepUS = 0;
    bool report = false;
    uint64_t msgs = 0, settles = 0, slept = 0;
    pthread_mutex_lock(&gSettleLock);
    gRemoteMsgCount++;
    if (gSettleOwed) {
        gSettleOwed = false;
        if (gSettleUS) {
            sleepUS = gSettleUS;
            gSettleCount++;
            gSettleSleptUS += gSettleUS;
        }
        if ((gRemoteMsgCount % 250) == 0) {
            report = true;
            settles = gSettleCount;
            slept = gSettleSleptUS;
        }
    }
    msgs = gRemoteMsgCount;
    pthread_mutex_unlock(&gSettleLock);

    if (sleepUS) usleep(sleepUS);
    if (report) {
        ch_logf("[R_OBJC] %llu remote messages, %llu settles, %llu ms slept in settles\n",
               msgs, settles, slept / 1000);
    }
}

// Deliberately conservative allowlist of selectors that only read state.
// Enumerating an array or asking a view for its superview cannot leave
// SpringBoard with work in flight, so paying the settle for them is pure loss —
// and these are exactly the selectors that appear inside the per-page and
// per-window loops that make a tweak apply feel slow. Anything that allocates,
// mutates, or triggers layout must NOT be added here.
static bool r_selector_is_pure_query(const char *selName)
{
    static const char *const kPureQueries[] = {
        "count",
        "objectAtIndex:",
        "objectForKey:",
        "superview",
        "subviews",
        "windows",
        "isKindOfClass:",
        "respondsToSelector:",
        "isDock",
        // Property getters on SBIconListView / SBIconListModel. These are the
        // hottest selectors in the SBC arrange path -- every page_model_at() is
        // a "model" and every icon count is an "icons" -- and neither mutates
        // anything, so settling after them was pure loss.
        "model",
        "icons",
        "iconListViewCount",
        "iconListViewAtIndex:",
        "visibleIconListViews",
        "iconListViews",
        // SBApplication flags read for every app by Hide New App Dots.
        "_isNewlyInstalled",
        "_isRecentlyUpdated",
        // Read-only property/metadata getters used by UI automation state and
        // app enumeration (they must not leave target work in flight).
        "bundleIdentifier",
        "UTF8String",
        "localizedName",
        "displayName",
        "applicationType",
        "allApplications",
        "allObjects",
        "runningApplications",
        "sharedInstance",
        "defaultWorkspace",
        "lockScreenEnvironment",
        "isFrontmost",
        "isForeground",
        "isActive",
        "isUILocked",
        "isLockScreenVisible",
        "isLockScreenActive",
        "isInScreenOffMode",
        "isIdleTimerDisabled",
        "isEqualToString:",
        "isEqual:",
        "hasPrefix:",
        "length",
        // UI state / foreground app resolution getters.
        "sharedApplication",
        "name",
        "pid",
        "processState",
        "_accessibilityFrontMostApplication",
        "_shim_activeSwitcherController",
        "layoutStatePrimaryElement",
        "primaryElement",
        "workspaceEntity",
        "applicationSceneEntity",
        "application",
        "frontmostApplication",
        "_frontmostApplication",
        "foregroundApplication",
        "activeApplication",
        // Overlay window/view setup and inspection.
        "keyWindow",
        "windowScene",
        "connectedScenes",
        "anyObject",
        "mainWindowScene",
        "_mainWindowScene",
        "activeWindowScene",
        "clearColor",
        // Pasteboard reads.
        "generalPasteboard",
        "changeCount",
        "string",
        "items",
        "numberOfItems",
        // Accessibility tree reads (also called on SpringBoard's worker thread).
        "primaryApp",
        "explorerElements",
        "visibleElements",
        "nativeFocusableElements",
        "isAccessibleElement",
        "isValid",
        "isVisible",
        "traits",
        "label",
        "value",
        "identifier",
        "hint",
        "isNativeFocused",
        "frame",
        "stringValue",
        NULL,
    };
    for (int i = 0; kPureQueries[i]; i++) {
        if (strcmp(selName, kPureQueries[i]) == 0) return true;
    }
    return false;
}

// Settle unless the selector is a known read-only query.
static void r_settle_for(const char *selName)
{
    if (selName && r_selector_is_pure_query(selName)) {
        r_settle_query();
        return;
    }
    r_settle();
}

void r_perf_report(const char *label)
{
    pthread_mutex_lock(&gSettleLock);
    uint64_t msgs = gRemoteMsgCount, settles = gSettleCount, slept = gSettleSleptUS;
    pthread_mutex_unlock(&gSettleLock);
    ch_logf("[R_OBJC] %s: %llu remote messages, %llu settles, %llu ms slept\n",
           label ?: "totals", msgs, settles, slept / 1000);
}

void r_settle_set_mode(int mode)
{
    if (mode < 0 || mode > 2) mode = 0;
    pthread_mutex_lock(&gSettleLock);
    gSettleMode = mode;
    gSettleUS = (mode == 1) ? 5000 : 50000;
    gSettleOwed = false;
    useconds_t us = gSettleUS;
    pthread_mutex_unlock(&gSettleLock);
    ch_logf("[R_OBJC] settle mode=%d (%s), settle=%u us\n", mode,
           mode == 0 ? "compatible" : mode == 1 ? "fast" : "async-only",
           (unsigned)us);
}

int r_settle_get_mode(void)
{
    pthread_mutex_lock(&gSettleLock);
    int mode = gSettleMode;
    pthread_mutex_unlock(&gSettleLock);
    return mode;
}

// Records the settle debt of a successful fire-and-forget dispatch.
static void r_settle_owe(void)
{
    pthread_mutex_lock(&gSettleLock);
    gSettleOwed = true;
    pthread_mutex_unlock(&gSettleLock);
}

uint64_t r_perf_round_trips(void)
{
    return __atomic_load_n(&gRoundTripCount, __ATOMIC_RELAXED);
}

void r_perf_snapshot(RPerfSnapshot *out)
{
    if (!out) return;
    out->rcCalls = __atomic_load_n(&gRoundTripCount, __ATOMIC_RELAXED);
    out->mainCalls = __atomic_load_n(&gMainCallCount, __ATOMIC_RELAXED);
    out->mainWaitUS = __atomic_load_n(&gMainWaitUS, __ATOMIC_RELAXED);
    pthread_mutex_lock(&gSettleLock);
    out->settleSleptUS = gSettleSleptUS;
    pthread_mutex_unlock(&gSettleLock);
}

void r_perf_reset(void)
{
    pthread_mutex_lock(&gSettleLock);
    gRemoteMsgCount = 0;
    gSettleCount = 0;
    gSettleSleptUS = 0;
    pthread_mutex_unlock(&gSettleLock);
}

bool r_last_call_ok(void) { return t_r_last_ok; }
bool r_last_main_ok(void) { return t_r_main_ok; }
bool r_last_main_sent(void) { return t_r_main_sent; }
bool r_last_async_maybe_ran(void) { return t_r_async_maybe_ran; }

static uint64_t r_call_stable(int timeout, const char *fnName,
                              uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                              uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
    t_r_call_sent = false;
    pthread_mutex_lock(&gRemoteCallLock);
    __atomic_fetch_add(&gRoundTripCount, 1, __ATOMIC_RELAXED);
    RemoteCall *proc = ch_remote_get_session();
    if (!proc || !fnName || gCHQuiesced) {
        t_r_last_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    if (proc.isBroken) {
        // Preserve the first failure reason recorded in proc.lastError.
        t_r_last_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    void *fnPtr = dlsym(RTLD_DEFAULT, fnName);
    if (!fnPtr) {
        t_r_last_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    uint64_t args[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
    proc.lastError = nil;
    t_r_call_sent = true;
    uint64_t ret = (uint64_t)[proc doRemoteCallStableWithTimeout:timeout
                                                     functionName:(char *)fnName
                                                  functionPointer:fnPtr
                                                             args:args
                                                         argCount:8];
    t_r_last_ok = (proc.lastError == nil && !proc.isBroken);
    pthread_mutex_unlock(&gRemoteCallLock);
    return ret;
}

// Whole-operation admission/drain gate. gOpLock and gRemoteCallLock are
// never held at the same time by the quiesce path (a Swift caller may hold
// gRemoteCallLock while a C helper briefly enters the operation gate), so
// teardown cannot deadlock against an in-flight UI operation. Lifecycle
// teardown/suspend calls ch_remote_begin_drain() immediately on the main
// thread, then ch_remote_wait_drain()/quiesce(true) on cleanupQueue so
// teardown waits for the entire operation (not just one RPC).
bool ch_remote_begin_operation(void)
{
    pthread_mutex_lock(&gOpLock);
    bool admitted = (!gOpDraining && !__atomic_load_n(&gCHQuiesced, __ATOMIC_ACQUIRE));
    if (admitted) gOpActiveCount++;
    pthread_mutex_unlock(&gOpLock);
    return admitted;
}

void ch_remote_end_operation(void)
{
    pthread_mutex_lock(&gOpLock);
    if (gOpActiveCount > 0) {
        gOpActiveCount--;
        if (gOpActiveCount == 0) pthread_cond_broadcast(&gOpCond);
    }
    pthread_mutex_unlock(&gOpLock);
}

void ch_remote_begin_drain(void)
{
    pthread_mutex_lock(&gOpLock);
    gOpDraining = true;
    pthread_mutex_unlock(&gOpLock);
}

void ch_remote_wait_drain(void)
{
    pthread_mutex_lock(&gOpLock);
    gOpDraining = true;
    while (gOpActiveCount > 0) {
        pthread_cond_wait(&gOpCond, &gOpLock);
    }
    pthread_mutex_unlock(&gOpLock);
}

// Wait for any in-flight whole operation and remote call, then stop accepting
// new ones until the caller resumes.
void ch_remote_quiesce(bool on)
{
    if (on) {
        pthread_mutex_lock(&gOpLock);
        gOpDraining = true;
        while (gOpActiveCount > 0) {
            pthread_cond_wait(&gOpCond, &gOpLock);
        }
        pthread_mutex_unlock(&gOpLock);
        // No new operations are admitted (gOpDraining stays true). Wait for
        // any in-flight RemoteCall RPC holding gRemoteCallLock.
        pthread_mutex_lock(&gRemoteCallLock);
        __atomic_store_n(&gCHQuiesced, true, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&gRemoteCallLock);
    } else {
        pthread_mutex_lock(&gRemoteCallLock);
        __atomic_store_n(&gCHQuiesced, false, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&gRemoteCallLock);
        pthread_mutex_lock(&gOpLock);
        gOpDraining = false;
        pthread_cond_broadcast(&gOpCond);
        pthread_mutex_unlock(&gOpLock);
    }
}

// Re-enable RPCs after a newly-created session binds. Unlike quiesce(false)
// this never clears the lifecycle drain flag: creating a RemoteCall inside an
// admitted operation must not reopen admission while teardown is draining.
void ch_remote_clear_quiesced(void)
{
    pthread_mutex_lock(&gRemoteCallLock);
    __atomic_store_n(&gCHQuiesced, false, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&gRemoteCallLock);
}

bool ch_remote_is_quiesced(void)
{
    return __atomic_load_n(&gCHQuiesced, __ATOMIC_ACQUIRE);
}

uint64_t ch_r_call_addr(int timeout, uint64_t pcAddr, const char *fnName,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                        uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
    t_r_call_sent = false;
    pthread_mutex_lock(&gRemoteCallLock);
    __atomic_fetch_add(&gRoundTripCount, 1, __ATOMIC_RELAXED);
    RemoteCall *proc = ch_remote_get_session();
    if (!proc || !pcAddr || gCHQuiesced) {
        t_r_last_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    if (proc.isBroken) {
        t_r_last_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    uint64_t args[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
    proc.lastError = nil;
    t_r_call_sent = true;
    uint64_t ret = (uint64_t)[proc doRemoteCallStableWithTimeout:timeout
                                                     functionName:(char *)(fnName ?: "rc")
                                                  functionPointer:(void *)(uintptr_t)pcAddr
                                                             args:args
                                                         argCount:8];
    t_r_last_ok = (proc.lastError == nil && !proc.isBroken);
    pthread_mutex_unlock(&gRemoteCallLock);
    return ret;
}

uint32_t r_settle_us(uint32_t usec)
{
    pthread_mutex_lock(&gSettleLock);
    uint32_t old = (uint32_t)gSettleUS;
    gSettleUS = (useconds_t)usec;
    pthread_mutex_unlock(&gSettleLock);
    return old;
}

bool r_is_objc_ptr(uint64_t ptr)
{
    return ptr >= 0x100000000ULL;
}

uint64_t r_dlsym_call(int timeout, const char *fnName,
                      uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                      uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
    return r_call_stable(timeout, fnName, a0, a1, a2, a3, a4, a5, a6, a7);
}

uint64_t r_alloc_str(const char *s)
{
    if (!s) return 0;
    uint64_t len = strlen(s) + 1;
    uint64_t buf = r_call_stable(R_TIMEOUT, "malloc", len, 0, 0, 0, 0, 0, 0, 0);
    if (buf) ch_remote_writeStr(buf, s);
    return buf;
}

void r_free(uint64_t ptr)
{
    if (!ptr) return;
    r_call_stable(R_TIMEOUT, "free", ptr, 0, 0, 0, 0, 0, 0, 0);
}

uint64_t r_sel(const char *name)
{
    int pid = remote_call_current_pid();
    uint64_t gen = remote_call_current_process_generation();
    uint64_t cached = r_cache_lookup(gSelCache, pid, gen, name);
    if (cached) { t_r_last_ok = true; return cached; }

    uint64_t s = r_alloc_str(name);
    if (!s) return 0;
    uint64_t sel = r_call_stable(R_TIMEOUT, "sel_registerName", s, 0, 0, 0, 0, 0, 0, 0);
    r_free(s);
    r_cache_store(gSelCache, &gSelCacheNext, pid, gen, name, sel);
    return sel;
}

uint64_t r_class(const char *name)
{
    int pid = remote_call_current_pid();
    uint64_t gen = remote_call_current_process_generation();
    uint64_t cached = r_cache_lookup(gClassCache, pid, gen, name);
    if (cached) { t_r_last_ok = true; return cached; }

    uint64_t s = r_alloc_str(name);
    if (!s) return 0;
    uint64_t c = r_call_stable(R_TIMEOUT, "objc_getClass", s, 0, 0, 0, 0, 0, 0, 0);
    r_free(s);
    r_cache_store(gClassCache, &gClassCacheNext, pid, gen, name, c);
    return c;
}

uint64_t r_msg(uint64_t obj, uint64_t sel,
               uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    if (!obj || !sel) { t_r_last_ok = false; return 0; }
    return r_call_stable(R_TIMEOUT, "objc_msgSend",
                         obj, sel, a0, a1, a2, a3, 0, 0);
}

// A retain result is usable only when the RPC completed and returned an
// Objective-C pointer. If completion is unknown, the retain may or may not
// have run; callers must not hand the autoreleased object to later code or
// attempt a compensating release that could over-release it.
static uint64_t r_retain_checked(uint64_t obj, bool *callCompleted)
{
    if (callCompleted) *callCompleted = false;
    if (!r_is_objc_ptr(obj)) return 0;
    uint64_t retainSel = r_sel("retain");
    if (!retainSel) return 0;

    uint64_t retained = r_msg(obj, retainSel, 0, 0, 0, 0);
    bool completed = r_last_call_ok();
    if (callCompleted) *callCompleted = completed;
    if (!completed || !r_is_objc_ptr(retained)) return 0;
    return retained;
}

static uint64_t r_msg_retained_return(uint64_t obj, uint64_t sel,
                                      uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    if (!obj || !sel) return 0;

    if (remote_call_uses_vphone_bridge()) {
        uint64_t retained = r_call_stable(R_TIMEOUT, "objc_msgSend_retain",
                                          obj, sel, a0, a1, a2, a3, 0, 0);
        return (r_last_call_ok() && r_is_objc_ptr(retained)) ? retained : 0;
    }

    uint64_t ret = r_msg(obj, sel, a0, a1, a2, a3);
    if (!r_last_call_ok() || !r_is_objc_ptr(ret)) return 0;

    bool retainCompleted = false;
    uint64_t retained = r_retain_checked(ret, &retainCompleted);
    if (!retained) {
        // Only compensate when the retain definitely completed. An unknown
        // retain outcome cannot be safely balanced without risking overrelease.
        if (retainCompleted) {
            r_msg(ret, r_sel("release"), 0, 0, 0, 0);
        }
        return 0;
    }
    return retained;
}

uint64_t r_msg2(uint64_t obj, const char *selName,
                uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    if (!obj || !selName) return 0;
    ch_debug_call("msg", selName, obj, a0);
    uint64_t sel = r_sel(selName);
    if (!sel) return 0;
    r_settle_for(selName);
    return r_msg(obj, sel, a0, a1, a2, a3);
}

static uint64_t r_runtime_method_signature(uint64_t obj, uint64_t sel)
{
    if (!r_is_objc_ptr(obj) || !sel) return 0;
    uint64_t cls = r_call_stable(R_TIMEOUT, "object_getClass",
                                 obj, 0, 0, 0, 0, 0, 0, 0);
    if (!r_is_objc_ptr(cls)) return 0;
    uint64_t method = r_call_stable(R_TIMEOUT, "class_getInstanceMethod",
                                    cls, sel, 0, 0, 0, 0, 0, 0);
    if (!method) return 0;
    uint64_t types = r_call_stable(R_TIMEOUT, "method_getTypeEncoding",
                                   method, 0, 0, 0, 0, 0, 0, 0);
    if (!types) return 0;
    uint64_t NSMethodSignature = r_class("NSMethodSignature");
    if (!r_is_objc_ptr(NSMethodSignature)) return 0;
    return r_msg_retained_return(NSMethodSignature,
                                 r_sel("signatureWithObjCTypes:"),
                                 types, 0, 0, 0);
}

static uint64_t r_side_raw_zero_arg_msg(uint64_t obj, uint64_t sel, bool retainTarget, bool *okOut)
{
    if (okOut) *okOut = false;
    if (!r_is_objc_ptr(obj) || !sel) return 0;
    uint64_t sig = r_runtime_method_signature(obj, sel);
    if (!r_is_objc_ptr(sig)) return 0;
    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(NSInvocation)) { r_msg(sig, r_sel("release"), 0, 0, 0, 0); return 0; }
    uint64_t inv = r_msg_retained_return(NSInvocation,
                                         r_sel("invocationWithMethodSignature:"),
                                         sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) { r_msg(sig, r_sel("release"), 0, 0, 0, 0); return 0; }
    bool setupOK = true;
    r_msg(inv, r_sel("setTarget:"), obj, 0, 0, 0);
    setupOK = setupOK && r_last_call_ok();
    r_msg(inv, r_sel("setSelector:"), sel, 0, 0, 0);
    setupOK = setupOK && r_last_call_ok();
    if (retainTarget) {
        // Retaining the target is needed for objects whose return value must
        // survive, but for -release it would move the final dealloc back onto
        // the synthetic worker when this invocation is released below.
        r_msg(inv, r_sel("retainArguments"), 0, 0, 0, 0);
        setupOK = setupOK && r_last_call_ok();
    }
    uint64_t ret = 0;
    if (setupOK) {
        bool sent = false;
        int exec = r_invoke_on_queue(inv, "side_zero_arg", true, &sent);
        if (exec == R_MAIN_EXEC_OK) {
            uint64_t retLen = r_msg(sig, r_sel("methodReturnLength"), 0, 0, 0, 0);
            if (r_last_call_ok() && retLen > 0) {
                uint64_t bufLen = (retLen > 8) ? retLen : 8;
                uint64_t buf = r_call_stable(R_TIMEOUT, "malloc", bufLen, 0, 0, 0, 0, 0, 0, 0);
                if (buf) {
                    r_msg(inv, r_sel("getReturnValue:"), buf, 0, 0, 0);
                    if (r_last_call_ok()) {
                        ret = ch_remote_read64(buf);
                        if (okOut) *okOut = true;
                    }
                    r_free(buf);
                }
            } else if (r_last_call_ok()) {
                if (okOut) *okOut = true;
            }
        }
    }
    r_msg(inv, r_sel("release"), 0, 0, 0, 0);
    r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    return ret;
}

static uint64_t r_side_retain_checked(uint64_t obj, bool *callCompleted)
{
    if (callCompleted) *callCompleted = false;
    if (!r_is_objc_ptr(obj)) return 0;
    uint64_t retainSel = r_sel("retain");
    if (!retainSel) return 0;
    if (r_side_dispatch_active()) {
        pthread_mutex_lock(&gRemoteCallLock);
        bool ok = false;
        uint64_t retained = r_side_raw_zero_arg_msg(obj, retainSel, true, &ok);
        pthread_mutex_unlock(&gRemoteCallLock);
        if (callCompleted) *callCompleted = ok;
        if (!ok || !r_is_objc_ptr(retained)) return 0;
        return retained;
    }
    uint64_t retained = r_msg(obj, retainSel, 0, 0, 0, 0);
    bool completed = r_last_call_ok();
    if (callCompleted) *callCompleted = completed;
    if (!completed || !r_is_objc_ptr(retained)) return 0;
    return retained;
}

static uint64_t r_method_signature(uint64_t obj, uint64_t sel)
{
    if (!r_is_objc_ptr(obj) || !sel) return 0;
    if (r_side_dispatch_active()) {
        return r_runtime_method_signature(obj, sel);
    }
    uint64_t sigSel = r_sel("methodSignatureForSelector:");
    uint64_t sig = r_msg_retained_return(obj, sigSel, sel, 0, 0, 0);
    if (r_is_objc_ptr(sig)) return sig;
    return r_runtime_method_signature(obj, sel);
}

static bool r_write_remote_arg(uint64_t remoteBuf, const void *arg, size_t argSize, size_t remoteSize)
{
    if (!remoteBuf || remoteSize == 0) return false;

    uint8_t stackBuf[64];
    void *localBuf = stackBuf;
    if (remoteSize > sizeof(stackBuf)) {
        localBuf = calloc(1, remoteSize);
        if (!localBuf) return false;
    } else {
        memset(stackBuf, 0, remoteSize);
    }

    if (arg && argSize) {
        size_t copySize = (argSize < remoteSize) ? argSize : remoteSize;
        memcpy(localBuf, arg, copySize);
    }

    bool ok = ch_remote_write(remoteBuf, localBuf, remoteSize);
    if (localBuf != stackBuf) free(localBuf);
    return ok;
}

// Cached main-thread invocations.
//
// The slow path below builds a fresh NSInvocation for every main-thread
// message: signature, invocation, numberOfArguments, setTarget, setSelector,
// a malloc/write/setArgument/free per argument, retainArguments, the perform,
// methodReturnLength, a malloc/getReturnValue/free, release -- ~23 RemoteCall
// round trips. Here one retained invocation is kept per (process, class,
// selector) with its argument count and return length, and a call only
// retargets it, copies the arguments in from a per-process scratch buffer and
// performs it: object_getClass + setTarget + one setArgument per argument +
// perform + getReturnValue, 4-8 round trips.
//
// Safe to reuse because the perform waits for completion (waitUntilDone:YES)
// and gInvLock is held for the whole call, so no two calls share an
// invocation at once.
//
// Object lifetimes must match the slow path, which callers were written
// against. That path's invocation had retainArguments, so it retained the
// returned object INSIDE -invoke on the main thread, and then leaked (its
// worker-thread autorelease pool never drains), keeping that object alive for
// good. Callers rely on it: r_msg2_main_retained fetches -windows / -subviews
// and only retains the autoreleased array on a SECOND main-thread hop; with
// nothing holding it, SpringBoard's run loop drained its pool in between and
// the retain hop's object_getClass PAC-faulted on the freed array (SpringBoard
// crash 2026-10-09 11:43:55, Double Tap to Lock). So each cached invocation
// has retainArguments too (target, object arguments and the return value are
// retained as they are set), and every returned object gets one more retain
// held in gInvKeep and released, on the main thread, only after
// R_INV_KEEP_CAP newer returns. Keyed by class (not object), because a
// freed object's address can be reused by another class with a different
// signature; a class object is keyed by its metaclass. A new SpringBoard
// (respring) has a new pid, so its entries never match. Anything unusual --
// an argument larger than a slot, a return value larger than the return
// slot, a failed build -- falls back to the slow path.
//
// Review F-25: "a new pid" is not enough — a pid can be reused by an
// unrelated process. Every entry, the scratch buffer and the keep ring are
// also tagged with remote_call_current_process_generation(); entries of an
// older incarnation of the same pid are dropped locally and never messaged.
#define R_INV_CACHE_CAP 128
#define R_INV_ARG_SLOT  64
#define R_INV_RET_SLOT  64
#define R_INV_SCRATCH   (4 * R_INV_ARG_SLOT + R_INV_RET_SLOT)
#define R_INV_KEEP_CAP  512

typedef struct {
    int pid;
    uint64_t gen;
    uint64_t cls;
    uint64_t sel;
    uint64_t inv;        // retained; 0 = this (class, selector) uses the slow path
    uint64_t numUserArgs;
    uint64_t retLen;
    bool retIsObject;    // return type '@': kept alive in gInvKeep
    uint64_t lastUse;
} RemoteInvocationEntry;

static pthread_mutex_t gInvLock = PTHREAD_MUTEX_INITIALIZER;
static RemoteInvocationEntry gInvCache[R_INV_CACHE_CAP];
static uint64_t gInvClock = 0;
static int gInvScratchPid = 0;
static uint64_t gInvScratchGen = 0;
static uint64_t gInvScratch = 0;   // 4 argument slots, then the return slot
static int gInvKeepPid = 0;
static uint64_t gInvKeepGen = 0;
static uint64_t gInvKeep[R_INV_KEEP_CAP];
static int gInvKeepNext = 0;

// Release on SpringBoard's main thread, async: a release can be the last one,
// and a UIView (or an array of them) must not be deallocated on our worker.
static void r_release_on_main_async(uint64_t obj)
{
    if (!obj) return;
    if (r_side_dispatch_active()) {
        r_release(obj);
        return;
    }
    r_msg(obj, r_sel("performSelectorOnMainThread:withObject:waitUntilDone:"),
          r_sel("release"), 0, 0, 0);
}

static void r_inv_keep(int pid, uint64_t gen, uint64_t obj)
{
    if (gInvKeepPid != pid || gInvKeepGen != gen) {   // new process: the old entries died with it
        memset(gInvKeep, 0, sizeof(gInvKeep));
        gInvKeepNext = 0;
        gInvKeepPid = pid;
        gInvKeepGen = gen;
    }
    if (r_side_dispatch_active()) {
        bool retainOK = false;
        uint64_t kept = r_side_retain_checked(obj, &retainOK);
        if (!retainOK || !r_is_objc_ptr(kept)) return;
    } else {
        uint64_t kept = r_msg(obj, r_sel("retain"), 0, 0, 0, 0);
        if (!r_last_call_ok() || !r_is_objc_ptr(kept)) return;
    }
    uint64_t old = gInvKeep[gInvKeepNext];
    gInvKeep[gInvKeepNext] = obj;
    gInvKeepNext = (gInvKeepNext + 1) % R_INV_KEEP_CAP;
    if (r_side_dispatch_active()) {
        r_release(old);
    } else {
        r_release_on_main_async(old);
    }
}

static RemoteInvocationEntry *r_inv_entry(int pid, uint64_t gen, uint64_t obj, uint64_t cls, uint64_t sel)
{
    RemoteInvocationEntry *victim = &gInvCache[0];
    for (int i = 0; i < R_INV_CACHE_CAP; i++) {
        RemoteInvocationEntry *e = &gInvCache[i];
        if (e->pid == pid && e->gen == gen && e->cls == cls && e->sel == sel) {
            e->lastUse = ++gInvClock;
            return e;
        }
        if (e->pid == 0) { victim = e; break; }
        if (e->lastUse < victim->lastUse) victim = e;
    }
    // Evict (an invocation from a dead process is just dropped).
    if (victim->pid == pid && victim->gen == gen && victim->inv) r_release_on_main_async(victim->inv);
    memset(victim, 0, sizeof(*victim));

    uint64_t inv = 0, numUserArgs = 0, retLen = 0;
    bool retIsObject = false;
    // Every setup call must verifiably complete. A lost reply would cache a
    // wrong shape for good: numberOfArguments read as 0 runs every later call
    // with zeroed arguments (e.g. removeIconAtIndex:0), and a retainArguments
    // that didn't run reopens the freed-return-value window the cache exists
    // to close. On any failure nothing is cached: this call takes the slow
    // path, and the next one tries to build the entry again.
    bool setupOK = true;
    uint64_t sig = r_method_signature(obj, sel);   // retained
    uint64_t NSInvocation = r_class("NSInvocation");
    if (r_is_objc_ptr(sig) && r_is_objc_ptr(NSInvocation)) {
        uint64_t numArgs = r_msg(sig, r_sel("numberOfArguments"), 0, 0, 0, 0);
        setupOK = setupOK && r_last_call_ok() && numArgs >= 2;
        numUserArgs = (numArgs > 2) ? (numArgs - 2) : 0;
        if (numUserArgs > 4) setupOK = false;
        retLen = r_msg(sig, r_sel("methodReturnLength"), 0, 0, 0, 0);
        setupOK = setupOK && r_last_call_ok();
        // Is the return type '@'? Not via remote_read: the type string lives
        // in the dyld shared cache, which the shmem page mapping cannot map
        // (each attempt logged 3 errors and wiped the whole shmem cache).
        // strchr(t, '@') == t exactly when t[0] == '@': one call, no read.
        uint64_t retType = r_msg(sig, r_sel("methodReturnType"), 0, 0, 0, 0);
        setupOK = setupOK && r_last_call_ok();
        retIsObject = retType &&
            r_call_stable(R_TIMEOUT, "strchr", retType, '@', 0, 0, 0, 0, 0, 0) == retType;
        setupOK = setupOK && (!retType || r_last_call_ok());
        if (setupOK && retLen <= R_INV_RET_SLOT) {
            inv = r_msg_retained_return(NSInvocation, r_sel("invocationWithMethodSignature:"),
                                        sig, 0, 0, 0);
            if (r_is_objc_ptr(inv) && r_last_call_ok()) {
                r_msg(inv, r_sel("setSelector:"), sel, 0, 0, 0);
                setupOK = setupOK && r_last_call_ok();
                // Before any target/argument is set, so every later setter and
                // -invoke's return value are retained as they happen.
                r_msg(inv, r_sel("retainArguments"), 0, 0, 0, 0);
                setupOK = setupOK && r_last_call_ok();
            } else {
                setupOK = false;
            }
        }
    }
    if (r_is_objc_ptr(sig)) r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    if (!setupOK) {
        if (r_is_objc_ptr(inv)) r_release_on_main_async(inv);
        ch_logf("[R_OBJC] invocation cache: setup reply lost — not cached, slow path this call\n");
        return victim;   // zeroed (pid 0, inv 0): the caller falls back, nothing is remembered
    }

    victim->pid = pid;
    victim->gen = gen;
    victim->cls = cls;
    victim->sel = sel;
    victim->inv = inv;
    victim->numUserArgs = numUserArgs;
    victim->retLen = retLen;
    victim->retIsObject = retIsObject;
    victim->lastUse = ++gInvClock;
    return victim;
}

// Outcome of the cached fast path. Only NOT_DISPATCHED may fall back to the
// slow path: once the invoke has been sent, the selector may already have run,
// and replaying a mutator would run it twice.
typedef enum {
    R_CACHED_NOT_DISPATCHED = 0,   // nothing ran; caller may use the slow path
    R_CACHED_OK,                   // ran, *retOut is its return value
    R_CACHED_FAILED,               // dispatch or result failed; *retOut = 0
} RCachedResult;

static RCachedResult r_msg_main_cached(uint64_t obj, uint64_t sel,
                                       const void *const args[4], const size_t sizes[4],
                                       uint64_t *retOut)
{
    int pid = remote_call_current_pid();
    uint64_t gen = remote_call_current_process_generation();
    if (pid <= 0 || !gen) return R_CACHED_NOT_DISPATCHED;
    for (int i = 0; i < 4; i++) if (sizes[i] > R_INV_ARG_SLOT) return R_CACHED_NOT_DISPATCHED;

    pthread_mutex_lock(&gInvLock);
    // Entries of an older incarnation of this pid point into a dead process
    // (or, after pid reuse, into an unrelated one): forget them locally.
    for (int i = 0; i < R_INV_CACHE_CAP; i++) {
        if (gInvCache[i].pid == pid && gInvCache[i].gen != gen) {
            memset(&gInvCache[i], 0, sizeof(gInvCache[i]));
        }
    }
    RCachedResult result = R_CACHED_NOT_DISPATCHED;
    do {
        if (gInvScratchPid != pid || gInvScratchGen != gen || !gInvScratch) {
            gInvScratch = r_call_stable(R_TIMEOUT, "calloc", 1, R_INV_SCRATCH, 0, 0, 0, 0, 0, 0);
            gInvScratchPid = gInvScratch ? pid : 0;
            gInvScratchGen = gInvScratch ? gen : 0;
            if (!gInvScratch) break;
        }
        uint64_t cls = r_call_stable(R_TIMEOUT, "object_getClass", obj, 0, 0, 0, 0, 0, 0, 0);
        if (!r_is_objc_ptr(cls)) break;
        RemoteInvocationEntry *e = r_inv_entry(pid, gen, obj, cls, sel);
        if (!e->inv) break;

        if (e->numUserArgs) {
            uint8_t local[4 * R_INV_ARG_SLOT];
            memset(local, 0, sizeof(local));
            for (uint64_t i = 0; i < e->numUserArgs; i++) {
                if (args[i] && sizes[i]) memcpy(local + i * R_INV_ARG_SLOT, args[i], sizes[i]);
            }
            if (!ch_remote_write(gInvScratch, local, (size_t)(e->numUserArgs * R_INV_ARG_SLOT))) break;
        }
        uint64_t retSlot = gInvScratch + 4 * R_INV_ARG_SLOT;
        if (e->retLen && !ch_remote_write64(retSlot, 0)) break;

        // The invocation is reused: a target or argument that failed to set
        // would leave the previous call's in place, and invoking would hit
        // the wrong object. Every setter must land before the invoke.
        r_msg(e->inv, r_sel("setTarget:"), obj, 0, 0, 0);
        if (!t_r_last_ok) break;
        uint64_t selSetArg = r_sel("setArgument:atIndex:");
        bool argsSet = true;
        for (uint64_t i = 0; i < e->numUserArgs && argsSet; i++) {
            r_msg(e->inv, selSetArg, gInvScratch + i * R_INV_ARG_SLOT, i + 2, 0, 0);
            argsSet = t_r_last_ok;
        }
        if (!argsSet) break;

        // From here on the selector may have run: never fall back to the slow
        // path. Poll the NSOperation state in short calls instead of blocking
        // the RemoteCall synthetic worker on SpringBoard's main queue.
        result = R_CACHED_FAILED;
        *retOut = 0;
        bool sent = false;
        int exec = r_invoke_on_queue(e->inv, t_r_main_sel_name,
                                     r_side_dispatch_active(), &sent);
        t_r_main_sent = sent;
        if (exec != R_MAIN_EXEC_OK) {
            // The invocation may still be pending/in flight. Evict it so a
            // later call can never retarget it; the helper keeps its own
            // invocation retain for a pending operation.
            uint64_t badInv = e->inv;
            memset(e, 0, sizeof(*e));
            if (badInv) r_release_on_main_async(badInv);
            t_r_last_ok = false;
            break;
        }
        t_r_last_ok = true;

        uint64_t ret = 0;
        if (e->retLen) {
            // Without a confirmed getReturnValue:, the invocation's buffer
            // (or the zeroed slot) says nothing about this call.
            r_msg(e->inv, r_sel("getReturnValue:"), retSlot, 0, 0, 0);
            if (!t_r_last_ok) break;
            ret = ch_remote_read64(retSlot);
            // The invocation already holds it (retainArguments); this keeps it
            // alive past the next call on the same invocation, as the slow
            // path's leaked invocations did.
            if (e->retIsObject && ret) r_inv_keep(pid, gen, ret);
        }
        *retOut = ret;
        result = R_CACHED_OK;
    } while (0);
    pthread_mutex_unlock(&gInvLock);
    return result;
}

uint64_t r_msg_main_raw(uint64_t obj, uint64_t sel,
                        const void *a0, size_t a0Size,
                        const void *a1, size_t a1Size,
                        const void *a2, size_t a2Size,
                        const void *a3, size_t a3Size)
{
    t_r_main_sent = false;
    if (!r_is_objc_ptr(obj) || !sel) { t_r_main_ok = false; return 0; }

    const void *const cachedArgs[4] = { a0, a1, a2, a3 };
    const size_t cachedSizes[4] = { a0Size, a1Size, a2Size, a3Size };
    uint64_t cachedRet = 0;
    RCachedResult cached = r_msg_main_cached(obj, sel, cachedArgs, cachedSizes, &cachedRet);
    if (cached != R_CACHED_NOT_DISPATCHED) {
        t_r_main_ok = (cached == R_CACHED_OK);
        return cachedRet;
    }
    t_r_main_ok = false;

    uint64_t sig = r_method_signature(obj, sel);
    if (!r_is_objc_ptr(sig) || !r_last_call_ok()) {
        if (r_is_objc_ptr(sig)) r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }

    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(NSInvocation)) {
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }

    uint64_t inv = r_msg_retained_return(NSInvocation,
                                         r_sel("invocationWithMethodSignature:"),
                                         sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv) || !r_last_call_ok()) {
        if (r_is_objc_ptr(inv)) r_msg(inv, r_sel("release"), 0, 0, 0, 0);
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }

    uint64_t numArgs = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
    if (!r_last_call_ok() || numArgs < 2 || numArgs > 6) {
        r_msg2(inv, "release", 0, 0, 0, 0);
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }
    uint64_t maxUserArgs = (numArgs > 2) ? (numArgs - 2) : 0;

    r_msg2(inv, "setTarget:", obj, 0, 0, 0);
    bool argsOK = t_r_last_ok;
    r_msg2(inv, "setSelector:", sel, 0, 0, 0);
    argsOK = argsOK && t_r_last_ok;

    const void *argData[4] = { a0, a1, a2, a3 };
    size_t argSizes[4] = { a0Size, a1Size, a2Size, a3Size };
    for (uint64_t i = 0; i < maxUserArgs; i++) {
        size_t argBufLen = (argSizes[i] > 8) ? argSizes[i] : 8;
        uint64_t argBuf = r_call_stable(R_TIMEOUT, "malloc",
                                        argBufLen, 0, 0, 0, 0, 0, 0, 0);
        if (!argBuf) {
            argsOK = false;
            continue;
        }
        if (r_write_remote_arg(argBuf, argData[i], argSizes[i], argBufLen)) {
            r_msg2(inv, "setArgument:atIndex:", argBuf, i + 2, 0, 0);
            if (!t_r_last_ok) argsOK = false;
        } else {
            argsOK = false;
        }
        r_free(argBuf);
    }

    if (!argsOK) {
        r_msg2(inv, "release", 0, 0, 0, 0);
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }

    r_msg2(inv, "retainArguments", 0, 0, 0, 0);
    if (!r_last_call_ok()) {
        r_msg2(inv, "release", 0, 0, 0, 0);
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }

    bool sent = false;
    t_r_main_sent = false;
    int exec = r_invoke_on_queue(inv, t_r_main_sel_name,
                                 r_side_dispatch_active(), &sent);
    t_r_main_sent = sent;
    if (exec != R_MAIN_EXEC_OK) {
        // The selector may or may not have run; report failure, don't retry.
        r_msg2(inv, "release", 0, 0, 0, 0);
        r_msg(sig, r_sel("release"), 0, 0, 0, 0);
        return 0;
    }
    t_r_last_ok = true;

    uint64_t ret = 0;
    bool retOK = true;
    uint64_t retLen = r_msg2(sig, "methodReturnLength", 0, 0, 0, 0);
    if (!t_r_last_ok) retOK = false;
    if (retLen > 0) {
        uint64_t retBufLen = (retLen > 8) ? retLen : 8;
        uint64_t retBuf = r_call_stable(R_TIMEOUT, "malloc",
                                        retBufLen, 0, 0, 0, 0, 0, 0, 0);
        retOK = retOK && retBuf && ch_remote_write64(retBuf, 0);
        if (retOK) {
            r_msg2(inv, "getReturnValue:", retBuf, 0, 0, 0);
            retOK = t_r_last_ok;
            if (retOK) ret = ch_remote_read64(retBuf);
        }
        if (retBuf) r_free(retBuf);
    }

    r_msg2(inv, "release", 0, 0, 0, 0);
    r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    t_r_main_ok = retOK;
    return ret;
}

uint64_t r_msg_main(uint64_t obj, uint64_t sel,
                    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    t_r_main_sent = false;
    // Keep the RemoteCall session pinned and serialize with the invocation
    // cache / main-exec queue (lock order: gRemoteCallLock -> gInvLock ->
    // gMainExecLock).
    pthread_mutex_lock(&gRemoteCallLock);
    uint64_t ret = 0;
    if (remote_call_uses_vphone_bridge()) {
        ret = r_call_stable(R_TIMEOUT, "objc_msgSend_main",
                            obj, sel, a0, a1, a2, a3, 0, 0);
        t_r_main_ok = t_r_last_ok;
    } else {
        uint64_t args[4] = { a0, a1, a2, a3 };
        ret = r_msg_main_raw(obj, sel,
                             &args[0], sizeof(args[0]),
                             &args[1], sizeof(args[1]),
                             &args[2], sizeof(args[2]),
                             &args[3], sizeof(args[3]));
    }
    pthread_mutex_unlock(&gRemoteCallLock);
    return ret;
}

uint64_t r_msg2_main(uint64_t obj, const char *selName,
                     uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    t_r_main_sent = false;
    if (!obj || !selName) { t_r_main_ok = false; return 0; }
    pthread_mutex_lock(&gRemoteCallLock);
    ch_debug_call("main", selName, obj, a0);
    t_r_main_sel_name = selName;
    uint64_t sel = r_sel(selName);
    if (!sel) {
        t_r_main_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    r_settle_for(selName);
    uint64_t ret = r_msg_main(obj, sel, a0, a1, a2, a3);
    pthread_mutex_unlock(&gRemoteCallLock);
    return ret;
}

// Fire-and-forget variant: dispatches the call to main thread with
// waitUntilDone:NO and skips the return-value plumbing. Use this when the
// selector returns void and we don't need to wait — main thread retains the
// NSInvocation for the duration of the call, so it's safe to release here.
// Returns false when the invocation couldn't be built or the dispatch didn't
// complete; on a setter failure nothing is dispatched. A false after the
// perform itself means the selector may or may not run — never blindly retry.
static bool r_msg2_main_async_args(uint64_t obj, const char *selName,
                                   const void *const argData[4], const size_t argSizes[4])
{
    t_r_async_maybe_ran = false;
    if (!r_is_objc_ptr(obj) || !selName) return false;
    pthread_mutex_lock(&gRemoteCallLock);
    bool result = false;
    uint64_t sig = 0, inv = 0;
    uint64_t sel = r_sel(selName);
    if (!sel) goto out;
    r_settle_for(selName);

    sig = r_method_signature(obj, sel);
    if (!r_is_objc_ptr(sig)) { sig = 0; goto out; }

    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(NSInvocation)) goto out;
    inv = r_msg_retained_return(NSInvocation,
                                r_sel("invocationWithMethodSignature:"),
                                sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) { inv = 0; goto out; }

    {
        uint64_t numArgs = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
        bool argsOK = t_r_last_ok && numArgs >= 2;
        uint64_t maxUserArgs = (numArgs > 2) ? (numArgs - 2) : 0;
        if (maxUserArgs > 4) argsOK = false;

        r_msg2(inv, "setTarget:", obj, 0, 0, 0);
        argsOK = argsOK && t_r_last_ok;
        r_msg2(inv, "setSelector:", sel, 0, 0, 0);
        argsOK = argsOK && t_r_last_ok;

        for (uint64_t i = 0; argsOK && i < maxUserArgs; i++) {
            size_t argBufLen = (argSizes[i] > 8) ? argSizes[i] : 8;
            uint64_t argBuf = r_call_stable(R_TIMEOUT, "malloc",
                                            argBufLen, 0, 0, 0, 0, 0, 0, 0);
            if (!argBuf) {
                argsOK = false;
                continue;
            }
            if (r_write_remote_arg(argBuf, argData[i], argSizes[i], argBufLen)) {
                r_msg2(inv, "setArgument:atIndex:", argBuf, i + 2, 0, 0);
                if (!t_r_last_ok) argsOK = false;
            } else {
                argsOK = false;
            }
            r_free(argBuf);
        }

        if (argsOK) {
            r_msg2(inv, "retainArguments", 0, 0, 0, 0);
            argsOK = t_r_last_ok;
        }

        uint64_t performSel = r_sel("performSelectorOnMainThread:withObject:waitUntilDone:");
        uint64_t invokeSel = r_sel("invoke");
        if (!argsOK || !performSel || !invokeSel) goto out;

        r_msg(inv, performSel, invokeSel, 0, 0, 0);
        bool ok = t_r_last_ok;
        bool wasSent = t_r_call_sent;
        t_r_async_maybe_ran = (wasSent && !ok);
        if (!ok) {
            ch_logf("[R_OBJC] async main-thread dispatch %s\n",
                    wasSent ? "reply lost (completion unknown)" : "not sent");
        }
        result = ok;
    }
out:
    if (inv) r_msg2(inv, "release", 0, 0, 0, 0);
    if (sig) r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    pthread_mutex_unlock(&gRemoteCallLock);

    if (result || t_r_async_maybe_ran) {
        // performSelectorOnMainThread: retains the receiver until it has run;
        // a lost reply may still leave the call queued on the main thread.
        r_settle_owe();
    }
    return result;
}
bool r_msg2_main_async(uint64_t obj, const char *selName,
                       uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    const uint64_t args[4] = { a0, a1, a2, a3 };
    const void *const data[4] = { &args[0], &args[1], &args[2], &args[3] };
    const size_t sizes[4] = { 8, 8, 8, 8 };
    return r_msg2_main_async_args(obj, selName, data, sizes);
}

bool r_msg2_main_raw_async(uint64_t obj, const char *selName,
                           const void *a0, size_t a0Size,
                           const void *a1, size_t a1Size,
                           const void *a2, size_t a2Size,
                           const void *a3, size_t a3Size)
{
    const void *const data[4] = { a0, a1, a2, a3 };
    const size_t sizes[4] = { a0Size, a1Size, a2Size, a3Size };
    return r_msg2_main_async_args(obj, selName, data, sizes);
}

uint64_t r_msg2_main_raw(uint64_t obj, const char *selName,
                         const void *a0, size_t a0Size,
                         const void *a1, size_t a1Size,
                         const void *a2, size_t a2Size,
                         const void *a3, size_t a3Size)
{
    t_r_main_sent = false;
    if (!obj || !selName) { t_r_main_ok = false; return 0; }
    pthread_mutex_lock(&gRemoteCallLock);
    ch_debug_call("main_raw", selName, obj, a0Size);
    t_r_main_sel_name = selName;
    uint64_t sel = r_sel(selName);
    if (!sel) {
        t_r_main_ok = false;
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    r_settle_for(selName);
    uint64_t ret = r_msg_main_raw(obj, sel, a0, a0Size, a1, a1Size, a2, a2Size, a3, a3Size);
    pthread_mutex_unlock(&gRemoteCallLock);
    return ret;
}

// Same flow as r_msg_main_raw, but copies the full method return buffer back
// into outBuf instead of truncating to 8 bytes. Used for selectors that return
// a struct larger than a register pair (e.g. CGRect from -convertRect:toView:).
bool r_msg2_main_struct_ret(uint64_t obj, const char *selName,
                            void *outBuf, size_t outSize,
                            const void *a0, size_t a0Size,
                            const void *a1, size_t a1Size,
                            const void *a2, size_t a2Size,
                            const void *a3, size_t a3Size)
{
    t_r_main_ok = false;
    t_r_main_sent = false;
    if (!r_is_objc_ptr(obj) || !selName || !outBuf || outSize == 0) return false;
    pthread_mutex_lock(&gRemoteCallLock);
    uint64_t sel = r_sel(selName);
    if (!sel) { pthread_mutex_unlock(&gRemoteCallLock); return false; }
    r_settle_for(selName);

    uint64_t sig = r_method_signature(obj, sel);   // retained
    if (!r_is_objc_ptr(sig)) { pthread_mutex_unlock(&gRemoteCallLock); return false; }

    bool ok = false;
    uint64_t inv = 0;
    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(NSInvocation)) goto out;

    inv = r_msg_retained_return(NSInvocation,
                                r_sel("invocationWithMethodSignature:"),
                                sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) { inv = 0; goto out; }

    {
        uint64_t numArgs = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
        if (!t_r_last_ok || numArgs < 2) goto out;
        uint64_t maxUserArgs = (numArgs > 2) ? (numArgs - 2) : 0;
        if (maxUserArgs > 4) goto out;

        r_msg2(inv, "setTarget:", obj, 0, 0, 0);
        bool argsOK = t_r_last_ok;
        r_msg2(inv, "setSelector:", sel, 0, 0, 0);
        argsOK = argsOK && t_r_last_ok;

        const void *argData[4] = { a0, a1, a2, a3 };
        size_t argSizes[4] = { a0Size, a1Size, a2Size, a3Size };
        for (uint64_t i = 0; argsOK && i < maxUserArgs; i++) {
            size_t argBufLen = (argSizes[i] > 8) ? argSizes[i] : 8;
            uint64_t argBuf = r_call_stable(R_TIMEOUT, "malloc",
                                            argBufLen, 0, 0, 0, 0, 0, 0, 0);
            if (!argBuf) {
                argsOK = false;
                continue;
            }
            if (r_write_remote_arg(argBuf, argData[i], argSizes[i], argBufLen)) {
                r_msg2(inv, "setArgument:atIndex:", argBuf, i + 2, 0, 0);
                if (!t_r_last_ok) argsOK = false;
            } else {
                argsOK = false;
            }
            r_free(argBuf);
        }
        if (!argsOK) goto out;

        r_msg2(inv, "retainArguments", 0, 0, 0, 0);
        if (!t_r_last_ok) goto out;

        bool sent = false;
        t_r_main_sent = false;
        int exec = r_invoke_on_queue(inv, selName, r_side_dispatch_active(), &sent);
        t_r_main_sent = sent;
        if (exec != R_MAIN_EXEC_OK) {
            // The selector may or may not have run; report failure, don't retry.
            goto out;
        }
        t_r_last_ok = true;

        uint64_t retLen = r_msg2(sig, "methodReturnLength", 0, 0, 0, 0);
        if (!t_r_last_ok || retLen < outSize) goto out;
        // calloc: a getReturnValue: that doesn't fill the buffer must not
        // hand back stale heap bytes as a valid result.
        uint64_t retBuf = r_call_stable(R_TIMEOUT, "calloc",
                                        1, retLen, 0, 0, 0, 0, 0, 0);
        if (!t_r_last_ok || !retBuf) goto out;
        r_msg2(inv, "getReturnValue:", retBuf, 0, 0, 0);
        if (t_r_last_ok) ok = ch_remote_read(retBuf, outBuf, outSize);
        r_free(retBuf);
    }

out:
    if (inv) r_msg2(inv, "release", 0, 0, 0, 0);
    r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    t_r_main_ok = ok;
    pthread_mutex_unlock(&gRemoteCallLock);
    return ok;
}

// [obj selName:a0] on the target's main run loop, `delay` seconds from now:
// an NSInvocation (arguments retained) whose -invoke is scheduled with
// performSelector:withObject:afterDelay: -- unlike that call alone, this
// passes non-object arguments such as a BOOL. The timer keeps the invocation
// alive; ours is released right away. Returns R_DELAY_NOT_SCHEDULED when
// nothing can fire, R_DELAY_SCHEDULED, or R_DELAY_UNKNOWN when the
// scheduling call was sent but its result was lost (treat as scheduled).
int r_invoke_after_delay(uint64_t obj, const char *selName, const void *a0, size_t a0Size, double delay)
{
    if (!r_is_objc_ptr(obj) || !selName || a0Size > 8) return R_DELAY_NOT_SCHEDULED;
    uint64_t sel = r_sel(selName);
    uint64_t invokeSel = r_sel("invoke");
    if (!sel || !invokeSel) return R_DELAY_NOT_SCHEDULED;
    uint64_t sig = r_method_signature(obj, sel);   // retained
    if (!r_is_objc_ptr(sig)) return R_DELAY_NOT_SCHEDULED;

    int result = R_DELAY_NOT_SCHEDULED;
    uint64_t inv = 0;
    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(NSInvocation)) goto out;
    inv = r_msg_retained_return(NSInvocation, r_sel("invocationWithMethodSignature:"), sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv)) { inv = 0; goto out; }
    {
        uint64_t numArgs = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
        if (!t_r_last_ok || numArgs != (a0 ? 3u : 2u)) goto out;   // exactly the arguments we pass
        r_msg2(inv, "setTarget:", obj, 0, 0, 0);
        if (!t_r_last_ok) goto out;
        r_msg2(inv, "setSelector:", sel, 0, 0, 0);
        if (!t_r_last_ok) goto out;
        if (a0) {
            uint64_t argBuf = r_call_stable(R_TIMEOUT, "calloc", 1, 8, 0, 0, 0, 0, 0, 0);
            if (!t_r_last_ok || !argBuf) goto out;
            bool argOK = r_write_remote_arg(argBuf, a0, a0Size, 8);
            if (argOK) {
                r_msg2(inv, "setArgument:atIndex:", argBuf, 2, 0, 0);
                argOK = t_r_last_ok;
            }
            r_free(argBuf);
            if (!argOK) goto out;
        }
        r_msg2(inv, "retainArguments", 0, 0, 0, 0);
        if (!t_r_last_ok) goto out;
        // On the main thread: afterDelay: uses the calling thread's run loop,
        // and our synthetic call thread has none.
        uint64_t nilObject = 0;
        r_msg2_main_raw(inv, "performSelector:withObject:afterDelay:",
                        &invokeSel, sizeof(invokeSel), &nilObject, sizeof(nilObject),
                        &delay, sizeof(delay), NULL, 0);
        // A setup failure before the dispatch means no timer exists.
        result = r_last_main_ok() ? R_DELAY_SCHEDULED : r_last_main_sent() ? R_DELAY_UNKNOWN : R_DELAY_NOT_SCHEDULED;
    }
out:
    if (inv) r_msg2(inv, "release", 0, 0, 0, 0);
    r_msg(sig, r_sel("release"), 0, 0, 0, 0);
    return result;
}

uint64_t r_perform_main(uint64_t obj, uint64_t sel, uint64_t object, bool wait)
{
    if (!r_is_objc_ptr(obj) || !sel) return 0;
    if (remote_call_uses_vphone_bridge()) {
        return r_msg_main(obj, sel, object, 0, 0, 0);
    }

    uint64_t performSel = r_sel("performSelectorOnMainThread:withObject:waitUntilDone:");
    if (!performSel) return 0;
    uint64_t ret = r_msg(obj, performSel, sel, object, wait ? 1 : 0, 0);
    if (!wait) {
        // No-wait is fire-and-forget (r_msg2_main_async without the
        // invocation): the selector may run after we return — even when the
        // reply was lost — so the next remote interaction owes a settle.
        r_settle_owe();
    }
    return ret;
}

uint64_t r_cfstr(const char *s)
{
    if (!s) return 0;
    uint64_t buf = r_alloc_str(s);
    if (!buf) return 0;
    // CFStringCreateWithCString(alloc=NULL, cstr, encoding=kCFStringEncodingUTF8=0x08000100)
    uint64_t cf = r_call_stable(R_TIMEOUT, "CFStringCreateWithCString",
                                0, buf, 0x08000100, 0, 0, 0, 0, 0);
    r_free(buf);
    return cf;
}

uint64_t r_nsstr_retained(const char *s)
{
    if (!s) return 0;
    uint64_t buf = r_alloc_str(s);
    if (!buf) return 0;
    uint64_t NSString = r_class("NSString");
    if (!r_is_objc_ptr(NSString)) { r_free(buf); return 0; }
    uint64_t allocated = r_msg2(NSString, "alloc", 0, 0, 0, 0);
    if (!r_is_objc_ptr(allocated)) { r_free(buf); return 0; }
    uint64_t ns = r_msg2(allocated, "initWithUTF8String:", buf, 0, 0, 0);
    r_free(buf);
    return ns;
}

bool r_responds(uint64_t obj, const char *selName)
{
    if (!r_is_objc_ptr(obj)) return false;
    uint64_t sel = r_sel(selName);
    if (!sel) return false;
    uint64_t respondsSel = r_sel("respondsToSelector:");
    if (!respondsSel) return false;
    r_settle_query();  // pure query: nothing to settle
    uint64_t r = r_msg(obj, respondsSel, sel, 0, 0, 0);
    return (r & 0xff) != 0;
}

bool r_responds_main(uint64_t obj, const char *selName)
{
    if (!r_is_objc_ptr(obj)) return false;
    uint64_t sel = r_sel(selName);
    if (!sel) return false;
    uint64_t respondsSel = r_sel("respondsToSelector:");
    if (!respondsSel) return false;
    r_settle_query();  // pure query: nothing to settle
    uint64_t r = r_msg_main(obj, respondsSel, sel, 0, 0, 0);
    return (r & 0xff) != 0;
}

uint64_t r_ivar_value(uint64_t obj, const char *ivarName)
{
    if (!r_is_objc_ptr(obj)) return 0;
    uint64_t cls = r_call_stable(R_TIMEOUT, "object_getClass", obj, 0, 0, 0, 0, 0, 0, 0);
    if (!cls) return 0;
    uint64_t nameBuf = r_alloc_str(ivarName);
    if (!nameBuf) return 0;
    uint64_t ivar = r_call_stable(R_TIMEOUT, "class_getInstanceVariable",
                                  cls, nameBuf, 0, 0, 0, 0, 0, 0);
    r_free(nameBuf);
    if (!ivar) return 0;
    uint64_t offset = r_call_stable(R_TIMEOUT, "ivar_getOffset",
                                    ivar, 0, 0, 0, 0, 0, 0, 0);
    return ch_remote_read64(obj + offset);
}

uint64_t r_msg2_main_retained(uint64_t obj, const char *selName)
{
    t_r_main_sent = false;
    pthread_mutex_lock(&gRemoteCallLock);
    uint64_t value = r_msg2_main(obj, selName, 0, 0, 0, 0);
    if (!r_last_main_ok() || !r_is_objc_ptr(value)) {
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    bool retainCompleted = false;
    uint64_t retained = r_side_retain_checked(value, &retainCompleted);
    if (!retained) {
        if (retainCompleted) {
            r_release(value);
        }
        pthread_mutex_unlock(&gRemoteCallLock);
        return 0;
    }
    pthread_mutex_unlock(&gRemoteCallLock);
    return retained;
}

void r_release(uint64_t obj)
{
    if (!r_is_objc_ptr(obj)) return;
    uint64_t sel = r_sel("release");
    if (!sel) return;
    // While side dispatch is active (accessibility queries), destroy AX
    // objects on the disposable side worker too: AXElement/NSString teardown
    // can re-enter AX IPC and must never block the RemoteCall synthetic worker.
    if (r_side_dispatch_active()) {
        pthread_mutex_lock(&gRemoteCallLock);
        bool ok = false;
        (void)r_side_raw_zero_arg_msg(obj, sel, false, &ok);
        pthread_mutex_unlock(&gRemoteCallLock);
    } else {
        r_msg(obj, sel, 0, 0, 0, 0);
    }
}

int r_array_items_of_class(uint64_t array, uint64_t cls, uint64_t *out, int cap)
{
    if (!r_is_objc_ptr(array) || cap <= 0) return 0;
    uint64_t n = r_msg(array, r_sel("count"), 0, 0, 0, 0);
    if (n > 512) n = 512;
    uint64_t selObjAt = r_sel("objectAtIndex:");
    uint64_t selKind  = r_sel("isKindOfClass:");
    int found = 0;
    for (uint64_t i = 0; i < n && found < cap; i++) {
        uint64_t v = r_msg(array, selObjAt, i, 0, 0, 0);
        if (!r_is_objc_ptr(v)) continue;
        if (cls && !r_msg(v, selKind, cls, 0, 0, 0)) continue;
        out[found++] = v;
    }
    return found;
}

uint64_t r_invocation_retained(uint64_t sample, const char *selName,
                               const void *arg, size_t argSize)
{
    uint64_t sel = r_sel(selName);
    uint64_t NSInvocation = r_class("NSInvocation");
    if (!r_is_objc_ptr(sample) || !sel || !r_is_objc_ptr(NSInvocation)) return 0;
    uint64_t sig = r_msg(sample, r_sel("methodSignatureForSelector:"), sel, 0, 0, 0);
    if (!r_is_objc_ptr(sig)) return 0;
    uint64_t inv = r_msg(NSInvocation, r_sel("invocationWithMethodSignature:"), sig, 0, 0, 0);
    if (!r_is_objc_ptr(inv) || !r_last_call_ok()) return 0;
    bool retainCompleted = false;
    uint64_t retained = r_retain_checked(inv, &retainCompleted);
    if (!retained) {
        if (retainCompleted) {
            r_msg(inv, r_sel("release"), 0, 0, 0, 0);
        }
        return 0;   // not retained: don't hand out an autoreleased pointer
    }
    inv = retained;
    r_msg(inv, r_sel("setSelector:"), sel, 0, 0, 0);
    bool ok = r_last_call_ok();
    // NSInvocation copies the argument bytes, so the buffer is freed here.
    uint64_t mem = ok ? r_call_stable(R_TIMEOUT, "calloc", 1, argSize < 8 ? 8 : argSize,
                                      0, 0, 0, 0, 0, 0) : 0;
    ok = ok && mem && ch_remote_write(mem, arg, argSize);
    if (ok) {
        r_msg(inv, r_sel("setArgument:atIndex:"), mem, 2, 0, 0);
        ok = r_last_call_ok();   // a lost reply here could leave the argument unset
    }
    if (mem) r_free(mem);
    if (!ok) {
        r_release(inv);
        return 0;
    }
    return inv;
}

bool r_invocation_invoke_main(uint64_t inv, uint64_t target)
{
    if (!r_is_objc_ptr(inv) || !r_is_objc_ptr(target)) return false;
    r_msg(inv, r_sel("setTarget:"), target, 0, 0, 0);
    // A lost setTarget: reply may mean the target is still the PREVIOUS one;
    // invoking now could re-run the call on that object. Don't.
    if (!r_last_call_ok()) return false;
    return r_invoke_on_main_wait(inv, "invoke");
}

bool r_read_nsstring(uint64_t str, char *out, size_t outLen)
{
    if (!r_is_objc_ptr(str) || !out || outLen == 0) return false;
    memset(out, 0, outLen);

    uint64_t buf = r_dlsym_call(R_TIMEOUT, "malloc", outLen, 0, 0, 0, 0, 0, 0, 0);
    if (!buf) return false;
    r_dlsym_call(R_TIMEOUT, "memset", buf, 0, outLen, 0, 0, 0, 0, 0);

    bool copied = false;
    if (r_responds(str, "getCString:maxLength:encoding:")) {
        uint64_t ok = r_msg2(str, "getCString:maxLength:encoding:", buf, outLen, 4, 0);
        if ((ok & 0xff) && ch_remote_read(buf, out, outLen - 1)) {
            out[outLen - 1] = '\0';
            copied = out[0] != '\0';
        }
    }

    r_free(buf);
    return copied;
}

