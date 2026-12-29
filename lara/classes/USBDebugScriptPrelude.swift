//
//  USBDebugScriptPrelude.swift
//  lara-f2
//
//  JavaScript prelude evaluated in every /script JavaScriptCore context before
//  user code and the bundled research toolkit run. It wraps the native
//  __* FFI primitives in the public `lara` object.
//

enum USBDebugScriptPrelude {
    static let source = #"""
    var __logs = [];
    function print() { var parts = []; for (var i = 0; i < arguments.length; i++) parts.push(String(arguments[i])); __logs.push(parts.join(' ')); }
    var console = { log: print, info: print, warn: print, error: print };
    var __LISTDIR_DEFAULT_LIMIT = 1000;
    var __RC_READ_DEFAULT_BYTES = 16777216;
    var __CSTRING_DEFAULT_BYTES = 256;
    function __unwrap(raw) {
        var o;
        try { o = JSON.parse(raw); } catch (e) { throw new Error('native returned invalid JSON: ' + raw); }
        if (o && o.ok === false) throw new Error(o.error || 'native error');
        return o;
    }
    function __hexArg(a) {
        if (typeof a === 'string') return a;
        if (typeof a === 'number') { if (!isFinite(a)) throw new Error('bad number'); return '0x' + Math.trunc(a).toString(16); }
        if (typeof a === 'bigint') return '0x' + a.toString(16);
        throw new Error('bad arg type: ' + typeof a);
    }
    function __toBigInt(v) {
        if (typeof v === 'bigint') return v;
        if (typeof v === 'number') return BigInt(Math.trunc(v));
        if (typeof v === 'string') { var s = v.trim(); return BigInt(s); }
        throw new Error('bad integer: ' + typeof v);
    }
    function __bytesToB64(bytes) {
        var abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        var s = '';
        for (var i = 0; i < bytes.length; i += 3) {
            var a = bytes[i] & 255, b = (i + 1 < bytes.length) ? (bytes[i+1] & 255) : 0, c = (i + 2 < bytes.length) ? (bytes[i+2] & 255) : 0;
            var n = (a << 16) | (b << 8) | c;
            s += abc[(n >> 18) & 63] + abc[(n >> 12) & 63] + (i + 1 < bytes.length ? abc[(n >> 6) & 63] : '=') + (i + 2 < bytes.length ? abc[n & 63] : '=');
        }
        return s;
    }
    function __b64ToBytes(b64) {
        var abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        var s = String(b64).replace(/[\r\n\s=]+/g, '');
        var out = [];
        for (var i = 0; i < s.length; i += 4) {
            var c1 = abc.indexOf(s[i]), c2 = abc.indexOf(s[i+1]), c3 = abc.indexOf(s[i+2]), c4 = abc.indexOf(s[i+3]);
            var n = (c1 << 18) | (c2 << 12) | ((c3 < 0 ? 0 : c3) << 6) | (c4 < 0 ? 0 : c4);
            out.push((n >> 16) & 255);
            if (s[i+2] !== undefined) out.push((n >> 8) & 255);
            if (s[i+3] !== undefined) out.push(n & 255);
        }
        return out;
    }
    function __leBytes(v, len) {
        var b = __toBigInt(v);
        var out = [];
        for (var i = 0; i < len; i++) { out.push(Number(b & 255n)); b >>= 8n; }
        return out;
    }
    function __fromLeBytes(bytes) {
        var v = 0n;
        for (var i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i] & 255);
        return v;
    }
    function __bytesToCString(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) { if (bytes[i] === 0) break; s += String.fromCharCode(bytes[i]); }
        return s;
    }
    var lara = {
        log: print,
        sleep: function(ms) { __unwrap(__sleep(String(ms))); },
        readFileBase64: function(p) { return __unwrap(__readB64(p)).data; },
        readFile: function(p) { return __unwrap(__readText(p)).data; },
        readFileBytes: function(p) { return __b64ToBytes(__unwrap(__readB64(String(p))).data); },
        writeFileBase64: function(p, b64) { return __unwrap(__writeB64(p, b64)); },
        writeFileBytes: function(p, bytes) { return __unwrap(__writeB64(String(p), __bytesToB64(bytes))); },
        writeFile: function(p, text) { return __unwrap(__writeText(p, text)); },
        plistRead: function(p) { return __unwrap(__plistRead(p)).value; },
        plistSet: function(p, key, val) { return __unwrap(__plistSetJson(p, key, JSON.stringify(val))); },
        plistRemove: function(p, key) { return __unwrap(__plistRemove(p, key)); },
        listdir: function(p, limit) { return __unwrap(__listdir(p, String(limit === undefined ? __LISTDIR_DEFAULT_LIMIT : limit))); },
        stat: function(p) { return __unwrap(__stat(p)); },
        diag: function() { return __unwrap(__diag()); },
        backups: function() { return __unwrap(__backups()); },
        procExists: function(name) { return __unwrap(__procExists(name)).exists; },
        procList: function(search) { return __unwrap(__procList(search === undefined ? '' : String(search))).processes; },
        pidOf: function(name) {
            var r = __unwrap(__pidOf(String(name)));
            return r.exists ? r.pid : null;
        },
        wake: function(service) { return __unwrap(__wake(service)); },
        notify: function(name) { return __unwrap(__notify(name)); },
        b64encode: function(s) { return __b64enc(s); },
        b64decode: function(s) { return __b64dec(s); },
        bytesToBase64: function(bytes) { return __bytesToB64(bytes); },
        base64ToBytes: function(b64) { return __b64ToBytes(b64); },
        home: function() { return __unwrap(__home()).path; },
        fileExists: function(p) { return __unwrap(__fileExists(String(p))).exists; },
        mkdir: function(p) { return __unwrap(__mkdir(String(p))); },
        remove: function(p) { return __unwrap(__remove(String(p))); },
        rename: function(from, to) { return __unwrap(__rename(String(from), String(to))); },
        copy: function(from, to) { return __unwrap(__copy(String(from), String(to))); },
        plistWrite: function(p, value) { return __unwrap(__plistWriteJson(String(p), JSON.stringify(value))); },
        kernelBase: function() { return __unwrap(__kernelBase()); },
        ownProc: function() { return __unwrap(__ownProc()); },
        sharedSlideInfo: function(process) { return __unwrap(__sharedSlideInfo(String(process))); },
        sharedSlideDelta: function(process) { return this.sharedSlideInfo(process).delta; },
        processInfo: function(nameOrPid) {
            var procs = this.procList('');
            var hit = null;
            for (var i = 0; i < procs.length; i++) {
                var p = procs[i];
                if (typeof nameOrPid === 'number') { if (p.pid === nameOrPid) { hit = p; break; } }
                else if (p.name === String(nameOrPid)) { hit = p; break; }
            }
            if (!hit) return null;
            try {
                var proc = BigInt(lara.stripPtr(hit.kaddr));
                var readPtr = function(a) { return BigInt(lara.stripPtr(lara.kread64('0x' + a.toString(16)))); };
                var procRo = readPtr(proc + 24n);
                var task = readPtr(procRo + 8n);
                var vmMap = readPtr(task + 40n);
                return { pid: hit.pid, name: hit.name, proc: '0x' + proc.toString(16),
                         procRo: '0x' + procRo.toString(16), task: '0x' + task.toString(16),
                         vmMap: '0x' + vmMap.toString(16) };
            } catch (e) { return { pid: hit.pid, name: hit.name, error: String(e) }; }
        },
        readBytes: function(p, n) { return __b64ToBytes(__unwrap(__memRead(String(p), String(n))).data); },
        writeBytes: function(p, bytes) { return __unwrap(__memWrite(String(p), __bytesToB64(bytes))); },
        readCString: function(p, max) { return __bytesToCString(__b64ToBytes(__unwrap(__memRead(String(p), String(max === undefined ? __CSTRING_DEFAULT_BYTES : max))).data)); },
        readU8: function(p) { return this.readBytes(p, 1)[0]; },
        readU16: function(p) { return Number(__fromLeBytes(this.readBytes(p, 2))); },
        readU32: function(p) { return Number(__fromLeBytes(this.readBytes(p, 4))); },
        readU64: function(p) { return __fromLeBytes(this.readBytes(p, 8)); },
        writeU8: function(p, v) { return this.writeBytes(p, __leBytes(v, 1)); },
        writeU16: function(p, v) { return this.writeBytes(p, __leBytes(v, 2)); },
        writeU32: function(p, v) { return this.writeBytes(p, __leBytes(v, 4)); },
        writeU64: function(p, v) { return this.writeBytes(p, __leBytes(v, 8)); },
        cmd: function(action, params) { return __unwrap(__cmd(action, JSON.stringify(params || {}))); },
        rc: {
            initSpringboard: function() { return __unwrap(__rcInitSpringboard()); },
            initDaemon: function() { return __unwrap(__rcInitDaemon()); },
            initProcess: function(process, service, framework) { return __unwrap(__rcInitProcess(process, service || '', framework || '')); },
            readBase64: function(process, path, max) { return __unwrap(__rcReadB64(process, path, String(max === undefined ? __RC_READ_DEFAULT_BYTES : max))).data; },
            readFile: function(process, path, max) { return __b64dec(__unwrap(__rcReadB64(process, path, String(max === undefined ? __RC_READ_DEFAULT_BYTES : max))).data); },
            readBytesFile: function(process, path, max) { return __b64ToBytes(lara.rc.readBase64(process, path, max)); },
            readFileBytes: function(process, path, max) { return lara.rc.readBytesFile(process, path, max); },
            writeBase64: function(process, path, b64) { return __unwrap(__rcWriteB64(process, path, b64)); },
            writeFile: function(process, path, text) { return __unwrap(__rcWriteB64(process, path, __b64enc(text))); },
            writeFileBytes: function(process, path, bytes) { return lara.rc.writeBase64(process, path, __bytesToB64(bytes)); },
            writeBytesFile: function(process, path, bytes) { return lara.rc.writeFileBytes(process, path, bytes); },
            delete: function(process, path) { return __unwrap(__rcDelete(process, path)); },
            mkdir: function(process, path) { return __unwrap(__rcMkdir(process, path)); },
            call: function(process, symbol, args) {
                var hx = []; var a = args || [];
                for (var i = 0; i < a.length; i++) hx.push(__hexArg(a[i]));
                return __unwrap(__rcCall(process, symbol, JSON.stringify(hx))).result;
            },
            pid: function(process) {
                var r = __unwrap(__rcPid(process));
                return (r.pid === null || r.pid === undefined) ? null : r.pid;
            },
            memReadBase64: function(process, ptr, size) {
                return __unwrap(__rcMemRead(process, String(ptr), String(size))).data;
            },
            memWriteBase64: function(process, ptr, b64) {
                return __unwrap(__rcMemWrite(process, String(ptr), b64));
            },
            alloc: function(process, size) {
                return __unwrap(__rcAlloc(process, String(size))).ptr;
            },
            allocString: function(process, str) {
                return __unwrap(__rcAllocString(process, String(str))).ptr;
            },
            free: function(process, ptr) {
                return __unwrap(__rcFree(process, String(ptr)));
            },
            dlsym: function(process, symbol) {
                return __unwrap(__rcDlsym(process, String(symbol))).addr;
            },
            dlsymStripped: function(process, symbol) {
                return lara.stripPtr(this.dlsym(process, symbol));
            },
            callAddr: function(process, addr, args) {
                var hx = []; var a = args || [];
                for (var i = 0; i < a.length; i++) hx.push(__hexArg(a[i]));
                return __unwrap(__rcCallAddr(process, String(addr), JSON.stringify(hx))).result;
            },
            readBytes: function(process, ptr, size) {
                return __b64ToBytes(lara.rc.memReadBase64(process, ptr, size));
            },
            writeBytes: function(process, ptr, bytes) {
                return lara.rc.memWriteBase64(process, ptr, __bytesToB64(bytes));
            },
            readCString: function(process, ptr, max) {
                return __bytesToCString(lara.rc.readBytes(process, ptr, max === undefined ? __CSTRING_DEFAULT_BYTES : max));
            },
            readU8: function(process, ptr) { return lara.rc.readBytes(process, ptr, 1)[0]; },
            readU16: function(process, ptr) { return Number(__fromLeBytes(lara.rc.readBytes(process, ptr, 2))); },
            readU32: function(process, ptr) { return Number(__fromLeBytes(lara.rc.readBytes(process, ptr, 4))); },
            readU64: function(process, ptr) { return __fromLeBytes(lara.rc.readBytes(process, ptr, 8)); },
            writeU8: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 1)); },
            writeU16: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 2)); },
            writeU32: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 4)); },
            writeU64: function(process, ptr, v) { return lara.rc.writeBytes(process, ptr, __leBytes(v, 8)); },
            fileExists: function(process, path) { return __unwrap(__rcFileExists(process, String(path))).exists; },
            fileSize: function(process, path) { return __unwrap(__rcFileSize(process, String(path))).size; },
            classAddr: function(process, name) { return __unwrap(__rcClassAddr(process, String(name))).addr; },
            selAddr: function(process, name) { return __unwrap(__rcSelAddr(process, String(name))).addr; },
            msgSend: function(process, obj, sel, args) {
                var msg = lara.rc.dlsym(process, 'objc_msgSend');
                var a = [obj, sel].concat(args || []);
                return lara.rc.callAddr(process, msg, a);
            },
            slideDelta: function(process) { return lara.sharedSlideDelta(process); },
            destroy: function() { return __unwrap(__rcDestroy()); }
        },
        kread64: function(a) { return __unwrap(__kread64(String(a))).value; },
        kread32: function(a) { return __unwrap(__kread32(String(a))).value; },
        kread16: function(a) { return __unwrap(__kread16(String(a))).value; },
        kread8: function(a) { return __unwrap(__kread8(String(a))).value; },
        kwrite64: function(a, v) { return __unwrap(__kwrite64(String(a), String(v))); },
        kwrite32: function(a, v) { return __unwrap(__kwrite32(String(a), String(v))); },
        kwrite16: function(a, v) { return __unwrap(__kwrite16(String(a), String(v))); },
        kwrite8: function(a, v) { return __unwrap(__kwrite8(String(a), String(v))); },
        kreadBuf: function(a, n) { return __unwrap(__kreadBuf(String(a), String(n))).data; },
        kwriteBuf: function(a, b64) { return __unwrap(__kwriteBuf(String(a), b64)); },
        kreadBytes: function(a, n) { return __b64ToBytes(__unwrap(__kreadBuf(String(a), String(n))).data); },
        kwriteBytes: function(a, bytes) { return __unwrap(__kwriteBuf(String(a), __bytesToB64(bytes))); },
        readKernelCString: function(a, max) { return __bytesToCString(this.kreadBytes(a, max === undefined ? __CSTRING_DEFAULT_BYTES : max)); },
        readJSON: function(p) { return JSON.parse(this.readFile(String(p))); },
        dlsym: function(name) { return __unwrap(__dlsym(name)).addr; },
        dlsymSigned: function(name) { return __unwrap(__dlsymSigned(name)).addr; },
        stripPtr: function(ptr) { return __unwrap(__stripPtr(String(ptr))).addr; },
        callAddr: function(addr, args) {
            var hx = []; (args || []).forEach(function(x) { hx.push(__hexArg(x)); });
            return __unwrap(__callAddr(String(addr), JSON.stringify(hx))).result;
        },
        callNative: function(name, args) {
            var hx = []; (args || []).forEach(function(x) { hx.push(__hexArg(x)); });
            return __unwrap(__callNative(name, JSON.stringify(hx))).result;
        },
        alloc: function(n) { return __unwrap(__alloc(String(n))).ptr; },
        allocString: function(s) { return __unwrap(__allocString(s)).ptr; },
        free: function(p) { return __unwrap(__free(String(p))); },
        memRead: function(p, n) { return __unwrap(__memRead(String(p), String(n))).data; },
        memWrite: function(p, b64) { return __unwrap(__memWrite(String(p), b64)); },
        hexToBigInt: function(h) { return BigInt(h); },
        limits: {
            listdirDefault: __LISTDIR_DEFAULT_LIMIT,
            rcReadDefault: __RC_READ_DEFAULT_BYTES,
            cstringDefault: __CSTRING_DEFAULT_BYTES
        }
    };
    """#
}
