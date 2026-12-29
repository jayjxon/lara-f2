# Research Toolkit (`lara.x`)

Script-side "one-stop research shop" bundled into every `/script` run.

| File | Role |
|---|---|
| `lara/classes/USBDebugToolkit.js` | Bundled copy auto-loaded by `USBDebugServer.swift` after the script prelude. |
| `tools/research/lara_research_toolkit.js` | Byte-for-byte mirror for reference / manual staging. |
| `docs/RESEARCH_TOOLKIT.md` | This API reference and examples. |

Version string: `lara.x.__toolkit === '2026-12-28.2'`.

The toolkit only calls primitives exported by `USBDebugServer.swift`'s script
runtime (`lara.*` and `lara.rc.*` in the prelude). It does not invent new native
FFI. It is a research library with raw memory, kernel, and RemoteCall access:
the `/script` Allow Dangerous Writes gate remains the security boundary.

---

## Loading

`POST /script` already evaluates the bundled toolkit after the prelude, so use
`lara.x` directly:

```js
JSON.stringify(lara.x.diagnostics())
```

The bundled copy lives at `lara/classes/USBDebugToolkit.js`; the repository
mirror at `tools/research/lara_research_toolkit.js` is kept byte-identical but
is not automatically staged onto the device. For a non-USB/manual context (e.g.
quick staging) the mirror can be evaluated explicitly when `lara.x` is absent:

```js
if (!lara.x) eval(lara.readFile(lara.home() + '/Documents/lara_research_toolkit.js'));
```

The guarded IIFE only sets `lara.x` on first evaluation; do not overwrite an
already-loaded `lara.x` unless you intend to reload.

### Prelude/runtime assumptions

* `lara.b64decode`, `lara.rc.readFile`, and `lara.x.mach` string helpers decode
  UTF-8 correctly. `lara.b64decode` and `lara.rc.readFile` throw on invalid
  base64 or invalid UTF-8 instead of silently returning an empty string; use
  `lara.rc.readBase64` / `lara.rc.readBytesFile` / `lara.x.fs.readBytes` for
  binary target files.
* Call argument helpers accept BigInt, integer numbers, and signed decimal/hex
  strings. Negative values are encoded as unsigned two's-complement 64-bit
  words, so sentinels such as `-1` and `-2n` work with `lara.callAddr`,
  `lara.callNative`, `lara.rc.call`, `lara.rc.callAddr`, and `kwrite*`.
* Zero-length reads return `[]`/`''` without issuing an invalid native read;
  omitted dispatch context pointers default to `0`.
* C-string helpers no longer decode as Latin-1: they stop at the first NUL and
  decode UTF-8 (invalid byte sequences become U+FFFD).

### Conventions and safety

* `X = lara.x`. All addresses are `BigInt` unless noted; use `X.hx(v)` to print.
* `X.util`/`X.crypto`/`X.mach`/codec helpers are pure JS and can run without the
  exploit or RemoteCall.
* Toolkit filesystem/plist writes (`fs.write*`, `fs.plist*`, `fs.remove`, and
  target `rc.file*`) require `{ force: true }` when the target already exists.
  They back up existing files first under
  `lara.home() + '/Documents/USBDebugBackups/'` and abort the overwrite if the
  backup fails (pass `{ ignoreBackup: true }` only if you accept that risk).
  Target-process deletes take a best-effort backup up to 16 MiB by default.
* Low-level escape hatches (`fs.raw`, `host`, `kernel`, `rc.callAddr`, etc.) do
  not add extra policy beyond native caps; in particular `fs.raw.*` and direct
  HTTP writes do not perform the toolkit's force/backup guard.
* Loops are bounded: scan caps (default 64 MiB kernel/host, 16 MiB target
  region scans), item counts, region counts, thread counts, method/class lists,
  and Objective-C recursion depth. Pass explicit options to raise within caps.
* Target sessions live for the script run. `withPool` is available for
  autorelease hygiene; returned autoreleased objects remain valid only while
  their pool is alive. Swizzle handles carry a `restore()` closure, but it only
  works while the same target process/session is still alive.
* `rc.objc.invoke*` uses `method_getTypeEncoding` → `NSMethodSignature` →
  `NSInvocation` in the target process. This is the safe workaround for the
  lara RC `LR = 0x401` / `objc_autoreleaseReturnValue` fault seen with direct
  object-returning `objc_msgSend` calls in Screen Time scripts.

---

## Namespace reference

### `X` / `X.util` / `X.crypto`

Existing top-level helpers are preserved: `big`, `u64`, `i64`, `hx`, `dec`,
`num`, `add`, `sub`, `off`, `alignDown`, `alignUp`, `bytesFromString`,
`stringFromBytes`, `cstrBytes`, `bytesToCString`, `bytesToHex`, `hexToBytes`,
`bytesToBase64`, `base64ToBytes`, `concatBytes`, `findBytes`, `bytesEqual`,
`hexdump`, `padHex`, `rd*`/`wr*` endian helpers, `sha1`, `sha256`,
`status`, `ready`, `selfTest`.

Added:

* Endian/signed/float: `rdU16BE`, `rdU32BE`, `rdU64BE`, `rdS8/16/32/64`,
  `wrU16`, `wrU16BE`, `wrU32BE`, `wrU64BE`, `wrI8/16/32/64`, `rdF32/64`,
  `wrF32/64`.
* Bytes: `bytesSlice`, `bytesPad`, `compareBytes`, `findAllBytes`,
  `randomHex(n)`, `scanBytes(reader, start, len, needle, opts)` (generic chunked
  scanner), `assert`, `capNumber`.
* Crypto: `hmacSha256Bytes`, `hmacSha256`; `X.crypto` exposes SHA-1/SHA-256,
  HMAC-SHA256, and `randomHex`.
* `X.util` aliases the pure helpers and adds `deepClone`, `deepEqual`,
  `diffBytes(a,b,opts)`, `diffObjects(a,b,opts)`, `tryCall(fn)`,
  `attempt(fn, fallback)`, `withRestore(get, set, fn)`.
* `X.diagnostics()` returns toolkit version, `diag`, `ready`, and loaded
  namespace names.

### `X.fs` — host filesystem / plists

Wraps `lara.readFile*`, `lara.writeFile*`, `lara.listdir/stat`, `lara.plist*`
and adds JSON/hex/base64/backup/diff helpers.

* Raw/native pass-through: `fs.raw.*` (`readBase64`, `readText`,
  `writeBase64`, `writeText`, `plistRead/Write/Set/Remove`, `listdir`, `stat`,
  `remove`, `mkdir`, `rename`, `copy`).
* Paths/listing: `home`, `backupDir`, `exists`, `stat`, `isDir`, `listdir`,
  `ls`/`entries`, `tree(root, {depth,max})`, `find(root, string|RegExp, opts)`.
* Read: `readBase64`, `readText`, `readBytes(path, maxBytes)`,
  `readRange(path, offset, length, maxBytes)`, `readJSON`,
  `hexdump(path, offset, length)`, `checksums(path)` → `{size,sha1,sha256}`.
* Write (existing target requires `{force:true}`; backs up by default):
  `writeBase64(path,b64,opts)`, `writeBytes(path,bytes,opts)`,
  `writeText(path,text,opts)`, `writeJSON(path,value,opts)`,
  `plistWrite(path,value,opts)`, `plistSet(path,keyPath,value,opts)`,
  `plistRemove(path,keyPath,opts)`, `plistGet(path,keyPath,{default})`.
* Backup/restore/diff: `backup(path,opts)`, `backups()`,
  `restore(backupPath,targetPath,{force,backup})`,
  `diff(pathA,pathB)`, `diffBytes(a,b,opts)`, `rcBackup(process,path,opts)`.
* Mutations: `mkdir`, `copy(from,to,opts)`, `rename(from,to,opts)`,
  `remove(path,opts)` — all destructive/overwrite paths require `opts.force`.
* `opts` for writes: `force`, `backup` (default true), `ignoreBackup`;
  `writeJSON` also supports `pretty:false`.

### `X.host` — lara process helpers

Existing APIs preserved: `dlsym`, `dlsymSigned`, `call`, `callPtr`,
`callNamed`, `getpid`, `alloc`, `allocString`, `allocBytes`, `free`,
`read`, `write`, `readCString`, `withString`, `withBytes`, `read/writeU8..U64`,
`objcClass`, `sel`, `msgSend`, `nsString`, `makeNSString`, `dladdr`, `images`,
`dispatchAfter`, `delayNotify`, `delayCallback`.

Added:

* Symbols/modules: `tryDlsym`, `tryDlsymSigned`, `dlopen(path,flags)`,
  `dlclose(handle)`, `dlsymHandle(handle,name)`, `stripPtr`, `macho(match)`
  (parsed own-image segments/sections/symbols; lazy `symbols()`/`findSymbol()`).
* Typed memory: `readPtr/readPtrRaw`, `writePtr`, `readI8/16/32/64`,
  `writeI8/16/32/64`, `readF32/64`, `writeF32/64`, `readPtrArray`,
  `readCStringArray`.
* Scanning: `findBytes(start,length,needle,opts)` / `scan`, using safe host
  reads (chunked, capped; set `ignoreErrors` if desired).
* `host.objc`: `getClass/classExists/className/objectClass/objectClassName/
  superclass/classChain/classes(filter)`; `methods/classMethods/properties/
  ivars/methodImp/findMethod`; `ivar`, `getIvar`, `setIvar` (typed via the
  codec); `makeNSData`, `readNSData`, `description`, `makeNSArray`, `responds`;
  `setMethodImplementation`/`swizzle` (returns a restore handle; host runtime),
  `exchangeImplementations`. String creation is `host.makeNSString` (also
  aliased as `host.objc.makeNSString` for convenience).
* `host.cf`: `string/stringValue/boolean/number/release/typeName/
  description/toJSValue/get/set/remove` and aliases `host.cfprefGet/Set/Remove`
  for `CFPreferencesCopyAppValue` / `CFPreferencesSetAppValue` /
  `CFPreferencesAppSynchronize`. Supports bool, integer number, string, null
  (remove). **Needs on-device verification** (see device notes).

### `X.mach` — pure Mach-O parser

* `mach.parse(bytes, runtimeBase?, {slide?})` → Mach-O 64 little-endian model:
  header fields, `segments`, `sections`, `dylibs`, `uuid`, `symtab`, `entry`,
  `slide`, `fileOffToAddr`, `addrToFileOff`, `vmAddrToRuntime`,
  `segmentNamed`, `segmentContaining`, `sectionContaining`.
* `mach.readSymbols(reader, macho, opts)` reads `LC_SYMTAB` through a callback
  `reader(addr, len)` and returns `name → runtime address` (used by
  `host.macho`; capped at 2,000,000 symbols by default).

### `X.kernel` — kernel R/W helpers

Existing APIs preserved: `info`, `base`, `slide`, `addr`, `read64Raw`,
`read32/16/8`, `read`, `write64/32/16/8`, `write`, `readPtrRaw`, `readPtr`,
`writePtr`, `readCString`, `hexdump`, `ownProc`, `procTask`, `taskVmMap`,
`vmFirstEntry`, `ownTextBase`, `ownFlagAddr`, `procForName`, `procForPid`,
`findBytes`.

Added:

* Aliases: `kbase`, `kslide`, `kaddr`, `readU64/32/16/8`, `readI8/16/32/64`,
  `readU8N/16N/32N`, `readFloat32/64`, `writeI8/16/32/64`,
  `writeFloat32/64`, `writeBytes`, `readBuf`, `stripPtr`.
* Kernel pointer/string/arrays: `isKernelPtr(v)`, `cstring`/`readString`,
  `readArray(addr,count,type,opts)` (`u8/i8/u16/i16/u32/i32/u64/i64/ptr/ptrRaw/
  f32/f64`), `readPtrArray`, `readCStringArray`.
* Structs/chains: `readStruct(addr, layout)` (`u*`, `i*`, `ptr`, `ptrRaw`,
  `f32/f64`, `cstr`, `bytes`, `pad`). Layout entries may be
  `[name, type, count]`, `{name, type, count, align}`, or a bare type string;
  scalar/pointer fields are naturally aligned, and `count > 1` reads an array
  of that many elements (for `bytes`/`raw`/`cstr`/`pad`, `count` is the byte
  length/max). `ptrChain(base, offsets)` / `readPtrChain`.
* Scans: `findBytes(start,length,needle,opts)` (now uses generic chunk scanner;
  `opts.count`/`all` return arrays, `opts.maxBytes` cap default 64 MiB,
  `opts.results` preserved), `findBytesAll`, `scan`.
* Processes: `processes(search)`/`listProcesses`, `procByName`, `procByPid`,
  `procInfo(nameOrPid)` → `proc/procRo/task/vmMap/textBase`.
* VM/threads: `vmMapRegions(vmMap,opts)` (walks `vm_map` entries using known
  `vm_map_entry` offsets `next:+0x08`, `start:+0x10`, `end:+0x18`,
  `object:+0x28`, `flags:+0x38`; exposes raw `flags`/`protBits`),
  `taskRegions(task)`, `processRegions(nameOrPid)`,
  `taskThreads(task,{taskThreadsOffset=0x50, threadNextOffset=0x408, max})` /
  `threadList` (walk is cycle-checked; override offsets for other builds).

### `X.rc` — target-process RemoteCall helpers

Existing APIs preserved: session control (`pid`, `exists`, `initSpringboard`,
`initDaemon`, `initProcess`, `destroy`, `slide`, `strip`, `presets`, `init`,
`attach`), symbol calls (`symRaw`, `sym`, `dlsym`, `dlsymRaw`, `callRaw`,
`callAddr`, `callSymbol`, `call`, `callSymbolOffset`, `callRawOffset`,
`sharedAddr`, `callShared`, `dlopen`, `dlsymHandle`), ObjC basics (`cls`,
`sel`, `msg`, `msgSend`, `responds`), allocation/memory, string helpers,
target files, ObjC introspection, images/Mach-O (`images`, `image`, `macho`,
`imageCallOffset`, `imageCallSymbol`).

Added session/attach:

* Presets include `SpringBoard`, `ScreenTimeAgent`, `ScreenTimeSettingsAgent`,
  `remotemanagementd` (preset service/notify/original-thread metadata).
* `processExists`, `waitForProcess`, `ensureProcess` (native
  `notify`+wait), `sessionInfo`, `attachPreset`/`attachAndSpawn`.
* Original-thread flag (lara's own `__TEXT+0x805140`):
  `originalThreadFlagAddr`, `originalThreadFlag`, `setOriginalThreadFlag`,
  `withOriginalThread(fn)`.
* `withPool(process, fn)`, `poolPush`, `poolPop`.
* `callOnThread(process, fnAddr, arg)` — `pthread_create` + `pthread_join`
  helper with target buffers; useful for 0-arg methods that otherwise hit the
  fake-LR fault.
* Target Mach/Mach-O/memory/scan:
  `machTaskSelf(process)` (reads `mach_task_self_`), `vmRegions(process,opts)` /
  `maps` (uses `mach_vm_region`), `regionAt`, `vmGaps`,
  `taskThreads`/`threadPorts`/`threads` (uses `task_threads`, deallocates by
  default; `{deallocate:false}` keeps ports), `threadInfo`,
  `threadIdentifier`, `findBytes(process,start,len,needle,opts)`,
  `scanRegions(process,needle,{protMask=1,maxBytes=16MiB,maxResults=256})`.
* Target memory/typed helpers: `copyOut(process,ptr,n)` / `readCopied`
  (target `memcpy` into scratch malloc → safe for shared-cache/const pages),
  `readI8/16/32/64`, `writeI8/16/32/64`, `readFloat32/64`,
  `writeFloat32/64`, `writePtr`, `readTyped(process,ptr,typeEncoding)`,
  `writeTyped(process,ptr,typeEncoding,value)`, `readU64Array`,
  `readPtrArrayRaw`, `readPtrArray`, `readCString`/`cstring`, `copyOut`.
* Target files: `fileReadText` (throws on binary/invalid UTF-8; use
  `fileReadBytes`/`readBase64` for binary), `fileReadBytes`, `fileWriteBase64`,
  `fileWriteText`/`fileWriteBytes` (require `force` if existing; native writes
  back up+verify), `fileDelete` (requires `force`; backs up via
  `fs.rcBackup` unless `{backup:false}`), `fileMkdir`, `fileStat`.
  `rc.readRange` / `rc.readAll` remain the chunked `open/pread` readers.
  `rc.macho` uses `rc.copyOut` (target `memcpy`) instead of `remote_read` and
  caps load-command size/count and symbol/string table sizes (overridable with
  `opts` on `rc.macho(process, match, opts)`).
* Reference counting: `retain`, `release`, `autorelease` (via
  `objc_retain`/`objc_release`/`objc_autorelease`).
* Convenience aliases: `rc.invoke`, `invokeInstance`, `invokeClass`,
  `getIvar`, `setIvar`, `getProperty`, `setProperty`, `description`,
  `objectClassName`, `makeNSString`, `makeNSData`, `readNSData`, `nsArray`,
  `nsDictionary`, `toJS`, `readArray`, `readCStringArray`, `swizzle`,
  `setMethodImplementation`, `exchangeImplementations`, `invokeOnThread`, etc.

`rc.objc` (`X.rc.objc` and `X.objc`) is the advanced Objective-C surface:

* Pure encoding/codec: `parseEncoding`, `sanitizeEncoding`, `parseType`,
  `encode`, `decode` (handles objects, selectors, pointers, primitives, signed
  64-bit, floats/doubles, structs/unions with field layout, arrays, bitfields;
  opaque/unknown types return raw bytes/8-byte values). `parseEncoding` and
  `sanitizeEncoding` accept an optional leading `+`/`-` method sign and
  surrounding whitespace.
* Introspection: `getClass`/`classIfExists`, `className`, `objectClass`,
  `objectClassName`, `metaClass`, `superclass`, `classChain`,
  `methods`/`instanceMethods`/`classMethods`/`allMethods`,
  `findMethod`/`methodInfo`, `methodImp`, `methodEncoding`/`typeEncoding`,
  `properties`, `ivars`, `ivar`.
* Typed ivars: `getIvar(process,obj,clsOrName,ivarName,opts)` and
  `setIvar(process,obj,clsOrName,ivarName,value,opts)` (also 4-arg
  `(process,obj,ivarName,value)` shortcut).
* Safe invocation: `signature(process,classOrName,selector,isClass,opts)`,
  `invoke(process,target,selector,args,opts)` (auto class vs instance),
  `invokeInstance`, `invokeClass`. Returns
  `{ok, kind, value, num/bool, raw, ptr, cstr, value/struct, bytes, enc,
  rawEncoding, method}`. Supports `opts.encoding`, `opts.allowNil`,
  `opts.cstrMax`, `opts.lenient`, `opts.readCStrings`.
* Object helpers: `makeNSString`/`nsString`, `stringFromNSString`,
  `makeNSData`/`nsData`, `readNSData`/`nsDataBytes`, `nsArray`, `nsDictionary`,
  `toNSObject`/`nsObject`, `toJS` (bounded recursive NSString/NSNumber/NSData/
  NSArray/NSDictionary conversion), `readArray` (NSArray → pointers),
  `readPtrArray`, `readCStringArray`, `readCString`, `readNSString`.
* Properties/classes: `getProperty(process,obj,name,{isClass,getter})`,
  `setProperty(process,obj,name,value,{isClass,setter})`,
  `respondsToSelector`/`responds`, `isKindOf`, `description`.
* Hooking: `setMethodImplementation`/`swizzle`/`hookMethod` (returns handle
  with `{original, replacement, method, restore()}`),
  `replaceMethod` (`class_replaceMethod`), `addMethod` (`class_addMethod`),
  `exchangeImplementations` (returns `{restore()}`). Class methods use
  `{isClass:true}` (metaclass), and methods are looked up through the chain;
  pass `{typeEncoding}` to `setMethodImplementation` only when adding.
* Thread fallback: `invokeOnThread(process,obj,selector,opts)`,
  `invokeClassOnThread(process,className,selector,opts)` via
  `pthread_create/join` for 0-arg methods.

### `X.sys` / `X.apps`

* `sys`: `diag`, `status`, `ready`, `backups`, `uptime`, `time`, `pid`/`getpid`,
  `getuid/geteuid/getgid/getegid`, `hostname`, `getenv`, `setenv`, `unsetenv`,
  `sleep` (60 s cap), `waitFor(fn,opts)`, `retry(fn,opts)`, `cmd(action,
  params)` (native allowlist), `os()`.
* `apps`: `list`/`processes`, `names`, `exists`, `pidOf`, `find(nameOrPid)`,
  `notify(name)`, `waitFor(name,opts)`, `ensureRunning(name,opts)` / `spawn`
  (uses preset notify names when available; bounded wait).

---

## Copy-paste examples

### 1. Safe `NSInvocation` call pattern (recommended for object returns)

Toolkit form:

```js
var X = lara.x, rc = X.rc;
var process = 'ScreenTimeAgent'; // attach/init this process first (see example 2)
// Then, with process already attached:
var res = rc.objc.invokeClass(process, 'Demo', 'makeDaemon', []);
// res.kind === 'object', res.raw/res.value is the object pointer, res.isNil

var boolRes = rc.objc.invokeInstance(process, daemon, 'writeEyeReliefState:', [true]);
// boolRes.kind === 'bool', boolRes.value === true/false

var strRes = rc.objc.invokeInstance(process, obj, 'description', []);
if (strRes.raw) print(rc.readNSString(process, strRes.raw));
```

Equivalent low-level pattern inside the toolkit (use this if you need custom
argument/return handling):

```js
function safeInvoke(process, target, selector, args, isClass) {
  var X = lara.x, rc = X.rc;
  var cls = isClass ? (typeof target === 'string' ? rc.cls(process, target) : target)
                    : rc.objc.objectClass(process, target);
  var info = rc.objc.findMethod(process, cls, selector, isClass);
  if (!info) throw new Error('no method ' + selector);
  var enc = rc.objc.sanitizeEncoding(info.encoding);          // strip leading r*/qualifiers
  var msCls = rc.cls(process, 'NSMethodSignature');
  var types = rc.allocString(process, enc);
  var sig = rc.msg(process, msCls, 'signatureWithObjCTypes:', [types]);
  rc.free(process, types);
  if (!sig) throw new Error('bad signature: ' + enc);
  var invCls = rc.cls(process, 'NSInvocation');
  var inv = rc.msg(process, invCls, 'invocationWithMethodSignature:', [sig]);
  rc.msg(process, inv, 'setTarget:', [target]);
  rc.msg(process, inv, 'setSelector:', [rc.sel(process, selector)]);
  // ... encode args with rc.objc.parseEncoding(enc).args.slice(2) + rc.objc.encode
  // ... allocate a target buffer, write bytes, setArgument:atIndex:(buf, 2+i)
  rc.msg(process, inv, 'invoke', []);
  var outLen = Number(rc.msg(process, sig, 'methodReturnLength', []));
  var out = rc.alloc(process, Math.max(16, outLen));
  rc.msg(process, inv, 'getReturnValue:', [out]);
  return rc.readBytes(process, out, Math.max(8, outLen));
}
```

Why: direct `objc_msgSend` object-returning calls from RemoteCall can execute
`objc_autoreleaseReturnValue` with lara's `LR = 0x401` and fault at `0x401`.
`NSInvocation` returns through valid runtime frames. Use `rc.withPool(process,
function(){ ... })` around batches of object creation/use so autoreleased
objects are drained before leaving the script; don't pop the pool while still
holding a returned autoreleased object.

`rc.objc.invoke*` also handles primitives (`B`, `c/C`, `s/S`, `i/I`, `q/Q`,
`f/d`), `void`, `*` cstrings (read into `.cstr`), pointers, selectors, and
structs (`.value` decoded fields plus `.bytes` for exact raw layout; pass a
JS object or byte array to struct/array args). Use `rc.invoke(process, target,
selector, args)` to auto-select class vs instance.

### 2. Process attach presets and spawn/wake helpers

```js
var X = lara.x, rc = X.rc;

// SpringBoard session first (required before any daemon RC init).
rc.initSpringboard();

// remotemanagementd exits when idle; spawn via notify + wait, then attach in
// original-thread mode (preset sets original:true).
if (!rc.attachPreset('remotemanagementd', { timeoutMs: 8000 })) {
  throw new Error('attach failed');
}
// ... work in remotemanagementd ...
// rc.destroy() tears down daemon sessions and the SpringBoard session (optional:
// /script automatically destroys daemon sessions created by the script unless
// keeprc=1; preexisting daemon sessions survive that auto-cleanup).
rc.destroy();
```

ScreenTimeAgent needs a delayed PAC-signed notify wake; `rc.init` / `rc.attach`
schedules this automatically for the preset, or call `ensureProcess` first:

```js
rc.initSpringboard();
rc.attachPreset('ScreenTimeAgent', { notify: 'com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification' });
// Inside the same script:
rc.withPool('ScreenTimeAgent', function () {
  var r = rc.objc.invokeClass('ScreenTimeAgent', '_TtC15ScreenTimeAgent13DaemonFactory', 'makeDaemon', []);
  print('daemon', X.hx(r.raw));
});
```

Original-thread mode can also be scoped explicitly:

```js
var r = rc.withOriginalThread(function (flagAddr) {
  return rc.initDaemon(); // flag is 1 only during init; restored afterwards
});
```

If a 0-arg method still faults through the normal call path, try the
`pthread_create`/`pthread_join` fallback (valid LR) on its implementation:

```js
var r = rc.objc.invokeOnThread('ScreenTimeAgent', someObj, 'someZeroArgGetter', {});
print(r.ret);
```

### 3. Target Mach VM maps, memory scan, and typed values

```js
var X = lara.x, rc = X.rc, p = 'SpringBoard';

var port = rc.machTaskSelf(p);
var maps = rc.vmRegions(p, { maxRegions: 1024 });
print('task port', port, 'regions', maps.length);
// maps: [{start,end,size,prot,maxProt,read,write,execute,...}]

var hit = rc.regionAt(p, X.u64('0x100000000'));
print('region', hit && hit.prot);

// Chunked copy-out/scan (uses target memcpy; safer on shared-cache pages).
var bytes = rc.copyOut(p, somePtr, 64);
var found = rc.findBytes(p, hit.start, hit.size, X.bytesFromString('__TEXT'), {
  all: true, maxResults: 16
});
// Returns BigInt addresses; pass ignoreErrors:true for holes.
var hits = rc.scanRegions(p, X.bytesFromString('hello'), {
  maxBytes: 4 * 1024 * 1024, maxResults: 32, withRegions: false
});

// Typed pointer reads/writes:
rc.writeU32(p, ptr, 0x41424344);
print(X.hx(rc.readU32(p, ptr)), rc.readI64(p, ptr), rc.readFloat64(p, ptr));
var typed = rc.readTyped(p, ptr, '@');
rc.writeTyped(p, ptr, 'q', 123n);

// Threads via task_threads (ports deallocated by default):
var ports = rc.taskThreads(p, { max: 64 });
var info = ports.length ? rc.threadInfo(p, ports[0]) : null;
print('threads', ports.length, JSON.stringify(info));
```

Target file operations with backup/verify:

```js
var r = rc.fileReadText('remotemanagementd', path, 64 * 1024 * 1024);
rc.fileWriteBytes('remotemanagementd', path, newBytes, { force: true }); // native backup+verify
var backup = rc.fileDelete('remotemanagementd', oldPath, { force: true }); // backs up via fs
```

### 4. Kernel scanning, structs, pointer chains, regions, threads

```js
var X = lara.x, k = X.kernel;
if (X.ready().ds) {
  print('slide', X.hx(k.slide()), 'base', X.hx(k.base()));

  // Chunked kernel scan (default cap 64 MiB; use maxBytes to extend/limit):
  var needle = X.bytesFromString('com.apple.ScreenTimeAgent');
  var hits = k.findBytes(k.base(), 0x4000000, needle, { count: true, maxResults: 32 });
  print('hits', hits.length, hits.map(X.hx).join(','));

  // Process/task/vm_map info:
  var info = k.procInfo('SpringBoard');
  print(JSON.stringify({ pid: info.pid, task: X.hx(info.task), vm: X.hx(info.vmMap), text: X.hx(info.textBase) }));

  // Read a layout once. Fields are naturally aligned:
  // taskRef (u32[2]) at +0 (8 bytes), threads ptr at +8, map ptr at +16, flag at +24.
  var s = k.readStruct(info.task, [
    ['taskRef', 'u32', 2],
    ['threads', 'ptr'],
    ['map', 'ptr'],
    ['flag', 'u64']
  ]);
  // Object form with explicit count/alignment is also accepted:
  // k.readStruct(addr, [{name:'refs', type:'u32', count:2}, {name:'ptr', type:'ptr'}])

  // Walk pointer chain: readPtr(cur + off[0]) ...
  var chain = k.ptrChain(info.proc, [0x18, 0x8, 0x28]);

  // Walk vm_map entries and thread list (offsets overridable per build):
  var regs = k.vmMapRegions(info.vmMap, { max: 64 });
  var threads = k.taskThreads(info.task, { taskThreadsOffset: 0x50, threadNextOffset: 0x408 });
  print('regions', regs.length, 'threads', threads.length);
}
```

Always verify offsets for a new iOS build: `procTask`/`taskVmMap`/text base
use the same offsets as lara's `processInfo`; thread offsets default to the
observed `0x50` / `0x408` and are accepted as options because profiles vary.

### 5. Plists / filesystem with backup + force

```js
var X = lara.x, fs = X.fs;

// Read and inspect without writing:
var path = '/private/var/mobile/Library/Preferences/example.plist';
var root = fs.plistRead(path);
var val = fs.plistGet(path, 'some.nested.key', { default: null });
print(JSON.stringify(val));

// Existing files require explicit force; a backup is taken automatically:
var wr = fs.plistSet(path, 'some.nested.key', false, { force: true, backup: true });
print('backup:', wr.backup);

// Write/verify JSON, hash, diff:
fs.writeJSON(fs.home() + '/Documents/note.json', { ok: true }, { force: true });
print(fs.checksums(fs.home() + '/Documents/note.json'));
print(JSON.stringify(fs.diff(fileA, fileB)));
fs.restore(wr.backup, path, { force: true, backup: false });
```

`fs.raw.*` exposes direct `lara.*` calls (no extra force/backup policy) when
you need it. `fs.rcBackup(process, path)` copies a target-owned file into
`Documents/USBDebugBackups/`.

### 6. Swizzling / hooking with restore

```js
var X = lara.x, rc = X.rc, o = rc.objc;

// Find the target implementation pointer (e.g. from a target image symbol):
var img = rc.macho('ScreenTimeAgent', 'ScreenTimeAgent');
var replacement = img.findSymbol('_my_replacement_imp'); // or rc.dlsym(...)
if (replacement === null) throw new Error('replacement symbol missing');

var hook = o.setMethodImplementation('ScreenTimeAgent', 'SomeClass', 'someSelector:',
  replacement, { isClass: false });
try {
  // ... exercise the method ...
} finally {
  hook.restore(); // method_setImplementation back to original
}
// Class method: pass { isClass: true }.
// To add/replace (rather than hook an existing method), use o.replaceMethod(..., typeEncoding).
// To swap implementations: var sw = o.exchangeImplementations(p, 'Cls', 'selA', 'selB'); sw.restore();
```

`restore()` must run while the target process/session is still alive; if the
script ends or the target respawns, reattach before touching methods.

### 7. Host runtime ObjC / Mach-O / CFPreferences

```js
var X = lara.x, h = X.host;

// Own-process ObjC:
var cls = h.objc.getClass('NSString');
print(h.objc.className(cls), h.objc.classChain('NSMutableString').map(function (x) { return x.name; }));
var urls = h.objc.findMethod(cls, 'stringWithUTF8String:', true);
print(urls && urls.encoding);
var ns = h.makeNSString('hello');
print(h.nsString(ns));
var data = h.objc.makeNSData([1, 2, 3]);
print(h.objc.readNSData(data).join(','));

// Own Mach-O parse and symbol lookup:
var m = h.macho('lara');
print(X.hx(m.slide), m.segments.map(function (s) { return s.name; }).join(','));
print(m.findSymbol('_main') && X.hx(m.findSymbol('_main')));

// CFPreferences (best-effort; test on device before relying on it):
print(JSON.stringify(h.cfprefGet('com.example.app', 'someKey')));
h.cfprefSet('com.example.app', 'someKey', true);
h.cfprefRemove('com.example.app', 'someKey');
```

### 8. Self-test / diagnostics

```js
var X = lara.x;
print(JSON.stringify(X.diagnostics()));
print(JSON.stringify(X.selfTest()));
```

`selfTest()` checks pure helpers (SHA-1/256, HMAC, endian/signed/float, base64,
UTF-8, Objective-C encoding/codec, Mach-O parser, diff helpers) and, when the
exploit is ready, host alloc/read/call/dladdr plus kernel base/ownProc.

---

## Verification and device-test notes

Offline verification run in this branch:

* `node --check lara/classes/USBDebugToolkit.js`
* `node --check tools/research/lara_research_toolkit.js`
* `cmp` confirms both copies are identical.
* The prelude JS is extracted from `USBDebugScriptPrelude.swift` and evaluated
  under Node alongside the toolkit; checks cover two's-complement negative call
  arguments, UTF-8 C-strings, strict base64/UTF-8 decode errors, zero-length
  reads, omitted dispatch context pointers, `kernel.readStruct` array counts
  and natural alignment, `parseEncoding` method signs, `host.readPtrArray(0)`,
  and `rc.macho` caps/copyOut.
* Node mock harnesses load the toolkit, run `X.selfTest()` with mocked `lara.*`
  primitives (all pure checks + host alloc/call/dladdr pass; kernel/RC checks
  skip when `dsready:false`), exercise `X.fs`/`X.sys`/`X.apps` write guards,
  backup/restore, plist operations and tree/find, and exercise `rc.objc`
  `NSInvocation` invocation against a mocked target runtime
  (primitive/bool/void/struct/object/NSString returns).

Needs on-device validation (written against the exported runtime and existing
research scripts, but not executed against a live device in this change):

* `rc.objc.invoke*` / `signature` / all codec paths on real iOS 27 ObjC
  encodings (including unusual struct/union/bitfield/block encodings and
  `methodReturnLength` behavior for `long` vs `long long`).
* `rc.copyOut` (target `memcpy`-based copy) on shared-cache/const strings;
  `rc.cstr` now always sizes via target `strlen`.
* `rc.vmRegions` / `rc.vmGaps` / `rc.regionAt` (Mach `vm_region` flavor 9
  structure parse) and `rc.taskThreads`/`threadInfo`/`threadIdentifier`.
* `rc.findBytes` / `rc.scanRegions` cap behavior and error handling on holes.
* `rc.objc.getIvar`/`setIvar`/`getProperty`/`setProperty`, `toJS` object
  conversion, `makeNSData`/`nsArray`/`nsDictionary`, and retain/release helpers.
* Swizzling (`setMethodImplementation`, `replaceMethod`, `addMethod`,
  `exchangeImplementations`) and restore handles.
* `rc.withOriginalThread`/flag helpers and `rc.callOnThread` -
  `pthread_create`/`join` fallback on target processes.
* `kernel.vmMapRegions`, `kernel.taskThreads` default offsets, `kernel.readStruct`,
  `kernel.procInfo` field reads on other builds/profiles.
* `host.macho`, `host.objc.*`, and CFPreferences helpers (`host.cf*`).
* `fs` write/backup/restore and `rc.file*` wrappers across app container vs
  rootfs paths; `fs.rcBackup` size caps.
* `rc.fileDelete` backup default and `rc.fileWrite*` native verification paths.

Known caveats from the project notes still apply: use `NSInvocation` for
object-returning ObjC calls (fake LR `0x401`), use original-thread mode for
`remotemanagementd`/pinned-port daemons, use delayed PAC-signed notify wakes
for `ScreenTimeAgent`, and preserve rollback backups before any device write.
Backgrounding normally tears down RC sessions; persistent daemon mode
suppresses that teardown only while the audio KeepAlive is healthy and fails
closed when it dies (see `docs/DAEMON_AUTOMATION.md`). Also note that the JS
execution watchdog cannot preempt a native `lara.sleep()` call or other long
blocking native call (see `docs/USB_DEBUG.md`).
