// lara_research_toolkit.js
// Script-side research toolkit for the CURRENT lara USB-debug build.
// It only uses primitives already present in build 47 / commit 4e4962d:
//   lara.*, lara.rc.*, lara.callNative/alloc/memRead/memWrite, lara.dlsymSigned,
//   lara.sharedSlideInfo, lara.kread/lara.kwrite, lara.procList, etc.
//
// Load inside any /script body with:
//   eval(lara.readFile(lara.home() + '/Documents/lara_research_toolkit.js'));
// Then use X = lara.x.
//
// WARNING: this is a research library with raw memory and kernel primitives.
// The /script endpoint's confirmation gate remains the safety boundary.

(function () {
    'use strict';

    if (typeof lara === 'undefined') {
        throw new Error('lara runtime object is not available');
    }
    if (lara.x && lara.x.__toolkit) {
        return;
    }

    var X = {};
    X.__toolkit = '2026-12-28.1';

    // ---------------------------------------------------------------------
    // Integers, addresses, bytes
    // ---------------------------------------------------------------------

    function parseBig(v) {
        if (typeof v === 'bigint') return v;
        if (typeof v === 'number') {
            if (!isFinite(v) || Math.floor(v) !== v) {
                throw new Error('not an integer: ' + v);
            }
            return BigInt(v);
        }
        if (typeof v === 'string') {
            var s = v.trim();
            if (!s) throw new Error('empty integer');
            var neg = false;
            if (s.charAt(0) === '-') { neg = true; s = s.slice(1); }
            else if (s.charAt(0) === '+') { s = s.slice(1); }
            var b = BigInt(s);
            return neg ? -b : b;
        }
        throw new Error('cannot convert to BigInt: ' + typeof v);
    }

    X.big = parseBig;
    var MASK64 = 0xFFFFFFFFFFFFFFFFn;
    var SIGN64 = 0x8000000000000000n;
    var TWO64 = 0x10000000000000000n;
    X.u64 = function (v) { return parseBig(v) & MASK64; };
    X.i64 = function (v) {
        var u = parseBig(v) & MASK64;
        return u >= SIGN64 ? u - TWO64 : u;
    };
    X.hx = function (v) { return '0x' + X.u64(v).toString(16); };
    X.dec = function (v) { return parseBig(v).toString(10); };
    X.num = function (v) { return Number(parseBig(v)); };
    X.add = function (a, b) { return X.u64(parseBig(a) + parseBig(b)); };
    X.sub = function (a, b) { return X.u64(parseBig(a) - parseBig(b)); };
    X.off = function (base, delta) { return X.u64(parseBig(base) + parseBig(delta)); };
    X.alignDown = function (v, a) {
        a = parseBig(a === undefined ? 16 : a);
        v = parseBig(v);
        return v - (v % a);
    };
    X.alignUp = function (v, a) {
        a = parseBig(a === undefined ? 16 : a);
        v = parseBig(v);
        return v + ((a - (v % a)) % a);
    };

    function bytesFromString(str) {
        str = String(str);
        var out = [];
        for (var i = 0; i < str.length; i++) {
            var c = str.charCodeAt(i);
            if (c >= 0xD800 && c <= 0xDBFF && i + 1 < str.length) {
                var c2 = str.charCodeAt(i + 1);
                if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
                    var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                    i++;
                    out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 63),
                             0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
                    continue;
                }
            }
            if (c < 0x80) {
                out.push(c);
            } else if (c < 0x800) {
                out.push(0xC0 | (c >> 6), 0x80 | (c & 63));
            } else {
                out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
            }
        }
        return out;
    }

    function stringFromBytes(bytes) {
        var out = '';
        var i = 0;
        while (i < bytes.length) {
            var b = bytes[i++] & 255;
            if (b < 0x80) {
                out += String.fromCharCode(b);
            } else if ((b & 0xE0) === 0xC0 && i < bytes.length) {
                var b2 = bytes[i++] & 255;
                out += String.fromCharCode(((b & 31) << 6) | (b2 & 63));
            } else if ((b & 0xF0) === 0xE0 && i + 1 < bytes.length) {
                var b3 = bytes[i++] & 255;
                var b4 = bytes[i++] & 255;
                out += String.fromCharCode(((b & 15) << 12) | ((b3 & 63) << 6) | (b4 & 63));
            } else if ((b & 0xF8) === 0xF0 && i + 2 < bytes.length) {
                var b5 = bytes[i++] & 255;
                var b6 = bytes[i++] & 255;
                var b7 = bytes[i++] & 255;
                var cp = ((b & 7) << 18) | ((b5 & 63) << 12) | ((b6 & 63) << 6) | (b7 & 63);
                if (cp >= 0x10000) {
                    cp -= 0x10000;
                    out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023));
                } else {
                    out += String.fromCharCode(cp);
                }
            } else {
                out += '\uFFFD';
            }
        }
        return out;
    }

    function toByteArray(x) {
        if (typeof x === 'string') return bytesFromString(x);
        var out = [];
        for (var i = 0; i < x.length; i++) out.push(x[i] & 255);
        return out;
    }

    function bytesToCString(bytes) {
        var i = 0;
        while (i < bytes.length && (bytes[i] & 255) !== 0) i++;
        return stringFromBytes(bytes.slice(0, i));
    }

    function bytesToHex(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) {
            var h = (bytes[i] & 255).toString(16);
            s += h.length === 1 ? '0' + h : h;
        }
        return s;
    }

    function hexToBytes(hex) {
        var s = String(hex).replace(/^0x/i, '').replace(/[^0-9a-fA-F]/g, '');
        if (s.length % 2) throw new Error('odd hex length');
        var out = [];
        for (var i = 0; i < s.length; i += 2) out.push(parseInt(s.substr(i, 2), 16));
        return out;
    }

    function bytesConcat(parts) {
        var out = [];
        for (var i = 0; i < parts.length; i++) {
            var p = parts[i];
            for (var j = 0; j < p.length; j++) out.push(p[j] & 255);
        }
        return out;
    }

    function findBytes(hay, needle, start) {
        start = start || 0;
        if (!needle.length) return start;
        for (var i = start; i <= hay.length - needle.length; i++) {
            var ok = true;
            for (var j = 0; j < needle.length; j++) {
                if ((hay[i + j] & 255) !== (needle[j] & 255)) { ok = false; break; }
            }
            if (ok) return i;
        }
        return -1;
    }

    X.bytesFromString = bytesFromString;
    X.stringFromBytes = stringFromBytes;
    X.cstrBytes = function (s) { var b = bytesFromString(s); b.push(0); return b; };
    X.bytesToCString = bytesToCString;
    X.bytesToHex = bytesToHex;
    X.hexToBytes = hexToBytes;
    X.bytesToBase64 = function (bytes) { return lara.bytesToBase64(toByteArray(bytes)); };
    X.base64ToBytes = function (b64) { return lara.base64ToBytes(String(b64)); };
    X.concatBytes = bytesConcat;
    X.findBytes = findBytes;
    X.bytesEqual = function (a, b) {
        if (a.length !== b.length) return false;
        for (var i = 0; i < a.length; i++) if ((a[i] & 255) !== (b[i] & 255)) return false;
        return true;
    };
    function padHex(s, width) {
        while (s.length < width) s = '0' + s;
        return s;
    }
    X.padHex = padHex;
    X.hexdump = function (bytes, baseAddr) {
        var lines = [];
        for (var off = 0; off < bytes.length; off += 16) {
            var line = (baseAddr !== undefined ? padHex(X.hx(X.add(baseAddr, off)).slice(2), 8) : padHex(off.toString(16), 8)) + '  ';
            var ascii = '';
            for (var i = 0; i < 16; i++) {
                if (off + i < bytes.length) {
                    var v = bytes[off + i] & 255;
                    line += (v < 16 ? '0' : '') + v.toString(16) + ' ';
                    ascii += (v >= 32 && v < 127) ? String.fromCharCode(v) : '.';
                } else {
                    line += '   ';
                }
            }
            lines.push(line + ' |' + ascii + '|');
        }
        return lines.join('\n');
    };

    // Little/big endian readers over JS byte arrays.
    X.rdU8 = function (b, o) { return b[o] & 255; };
    X.rdU16 = function (b, o) { return (b[o] & 255) | ((b[o + 1] & 255) << 8); };
    X.rdU32 = function (b, o) {
        return ((b[o] & 255) | ((b[o + 1] & 255) << 8) |
                ((b[o + 2] & 255) << 16) | ((b[o + 3] & 255) << 24)) >>> 0;
    };
    X.rdU64 = function (b, o) {
        var v = 0n;
        for (var i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i] & 255);
        return v;
    };
    X.wrU32 = function (v) {
        v = parseBig(v);
        return [Number(v & 255n), Number((v >> 8n) & 255n), Number((v >> 16n) & 255n), Number((v >> 24n) & 255n)];
    };
    X.wrU32BE = function (v) {
        v = parseBig(v);
        return [Number((v >> 24n) & 255n), Number((v >> 16n) & 255n), Number((v >> 8n) & 255n), Number(v & 255n)];
    };
    X.wrU64 = function (v) {
        v = parseBig(v);
        var b = [];
        for (var i = 0; i < 8; i++) { b.push(Number(v & 255n)); v >>= 8n; }
        return b;
    };

    // ---------------------------------------------------------------------
    // SHA-1 / SHA-256 (useful for plist/server hashes and backups)
    // ---------------------------------------------------------------------

    function rotr(v, n) { return ((v >>> n) | (v << (32 - n))) >>> 0; }
    function rotl(v, n) { return ((v << n) | (v >>> (32 - n))) >>> 0; }

    function sha1Bytes(data) {
        data = toByteArray(data);
        var h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
        var bitLen = data.length * 8;
        var msg = data.slice();
        msg.push(0x80);
        while ((msg.length % 64) !== 56) msg.push(0);
        var hi = Math.floor(bitLen / 0x100000000) >>> 0;
        var lo = bitLen >>> 0;
        msg.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
                 (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
        var w = new Array(80);
        for (var off = 0; off < msg.length; off += 64) {
            for (var i = 0; i < 16; i++) {
                w[i] = (((msg[off + i * 4] & 255) << 24) |
                        ((msg[off + i * 4 + 1] & 255) << 16) |
                        ((msg[off + i * 4 + 2] & 255) << 8) |
                        (msg[off + i * 4 + 3] & 255)) >>> 0;
            }
            for (i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
            var a = h0, b = h1, c = h2, d = h3, e = h4;
            for (i = 0; i < 80; i++) {
                var f, k;
                if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
                else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
                else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
                else { f = b ^ c ^ d; k = 0xCA62C1D6; }
                var t = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
                e = d; d = c; c = rotl(b, 30); b = a; a = t;
            }
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
            h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
        }
        return bytesConcat([X.wrU32BE(h0), X.wrU32BE(h1), X.wrU32BE(h2), X.wrU32BE(h3), X.wrU32BE(h4)]);
    }

    var SHA256_K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    function sha256Bytes(data) {
        data = toByteArray(data);
        var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        var bitLen = data.length * 8;
        var msg = data.slice();
        msg.push(0x80);
        while ((msg.length % 64) !== 56) msg.push(0);
        var hi = Math.floor(bitLen / 0x100000000) >>> 0;
        var lo = bitLen >>> 0;
        msg.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
                 (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
        var w = new Array(64);
        for (var off = 0; off < msg.length; off += 64) {
            var i;
            for (i = 0; i < 16; i++) {
                w[i] = (((msg[off + i * 4] & 255) << 24) |
                        ((msg[off + i * 4 + 1] & 255) << 16) |
                        ((msg[off + i * 4 + 2] & 255) << 8) |
                        (msg[off + i * 4 + 3] & 255)) >>> 0;
            }
            for (i = 16; i < 64; i++) {
                var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
            for (i = 0; i < 64; i++) {
                var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                var ch = (e & f) ^ ((~e) & g);
                var t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
                var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                var maj = (a & b) ^ (a & c) ^ (b & c);
                var t2 = (S0 + maj) >>> 0;
                h = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
            H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
        }
        var out = [];
        for (i = 0; i < 8; i++) out = out.concat(X.wrU32BE(H[i]));
        return out;
    }

    X.sha1Bytes = sha1Bytes;
    X.sha1 = function (data) { return bytesToHex(sha1Bytes(data)); };
    X.sha256Bytes = sha256Bytes;
    X.sha256 = function (data) { return bytesToHex(sha256Bytes(data)); };

    // ---------------------------------------------------------------------
    // Host (lara process) helpers
    // ---------------------------------------------------------------------

    var host = {};

    host.dlsym = function (name) { return X.u64(lara.dlsym(String(name))); };
    host.dlsymSigned = function (name) { return X.u64(lara.dlsymSigned(String(name))); };
    host.call = function (name, args) {
        var arr = (args || []).map(function (v) { return X.hx(v); });
        return X.u64(lara.callNative(String(name), arr));
    };
    // ONLY pass a PAC-signed pointer here (from host.dlsymSigned). lara's
    // compiled callAddr uses blraaz, so a stripped address will trap.
    host.callPtr = function (signedPtr, args) {
        var arr = (args || []).map(function (v) { return X.hx(v); });
        return X.u64(lara.callAddr(X.hx(signedPtr), arr));
    };
    host.callNamed = host.call;
    host.getpid = function () { return host.call('getpid', []); };

    host.alloc = function (n) { return X.u64(lara.alloc(String(parseBig(n)))); };
    host.allocString = function (s) { return X.u64(lara.allocString(String(s))); };
    host.allocBytes = function (bytes) {
        bytes = toByteArray(bytes);
        var n = Math.max(bytes.length, 1);
        var p = host.alloc(n);
        if (bytes.length) lara.writeBytes(X.hx(p), bytes);
        return p;
    };
    host.free = function (p) { lara.free(X.hx(p)); };
    host.read = function (p, n) { return lara.readBytes(X.hx(p), Number(parseBig(n))); };
    host.write = function (p, bytes) { lara.writeBytes(X.hx(p), toByteArray(bytes)); };
    host.readCString = function (p, max) {
        return lara.readCString(X.hx(p), max === undefined ? 256 : Number(max));
    };
    host.withString = function (s, fn) {
        var p = host.allocString(s);
        try { return fn(p); } finally { try { host.free(p); } catch (e) {} }
    };
    host.withBytes = function (bytes, fn) {
        var p = host.allocBytes(bytes);
        try { return fn(p); } finally { try { host.free(p); } catch (e) {} }
    };
    host.readU8 = function (p) { return host.read(p, 1)[0]; };
    host.readU16 = function (p) { return X.rdU16(host.read(p, 2), 0); };
    host.readU32 = function (p) { return X.rdU32(host.read(p, 4), 0); };
    host.readU64 = function (p) { return X.rdU64(host.read(p, 8), 0); };
    host.writeU8 = function (p, v) { host.write(p, [v & 255]); };
    host.writeU16 = function (p, v) { var b = [v & 255, (v >> 8) & 255]; host.write(p, b); };
    host.writeU32 = function (p, v) { host.write(p, X.wrU32(v)); };
    host.writeU64 = function (p, v) { host.write(p, X.wrU64(v)); };

    host.objcClass = function (name) {
        return host.withString(name, function (p) { return host.call('objc_getClass', [p]); });
    };
    host.sel = function (name) {
        return host.withString(name, function (p) { return host.call('sel_registerName', [p]); });
    };
    host.msgSend = function (obj, sel, args) {
        if (!host.__msgSendSigned) host.__msgSendSigned = host.dlsymSigned('objc_msgSend');
        var s = (typeof sel === 'string') ? host.sel(sel) : X.u64(sel);
        return host.callPtr(host.__msgSendSigned, [X.u64(obj), s].concat(args || []));
    };
    host.nsString = function (obj) {
        var p = host.msgSend(obj, 'UTF8String', []);
        return p ? host.readCString(p, 65536) : null;
    };
    host.makeNSString = function (s) {
        var cls = host.objcClass('NSString');
        return host.withString(s, function (p) {
            return host.msgSend(cls, 'stringWithUTF8String:', [p]);
        });
    };
    host.dladdr = function (addr) {
        var buf = host.alloc(32);
        try {
            var ok = host.call('dladdr', [X.u64(addr), buf]);
            var b = host.read(buf, 32);
            function ptr(o) { return X.rdU64(b, o); }
            function str(p) {
                if (!p) return null;
                try { return host.readCString(p, 512); } catch (e) { return null; }
            }
            return { ok: Number(ok) !== 0, fname: str(ptr(0)), fbase: ptr(8), sname: str(ptr(16)), saddr: ptr(24) };
        } finally { host.free(buf); }
    };
    host.images = function () {
        var count = Number(host.call('_dyld_image_count', []));
        var out = [];
        for (var i = 0; i < count; i++) {
            var header = host.call('_dyld_get_image_header', [i]);
            var namePtr = host.call('_dyld_get_image_name', [i]);
            var slide = host.call('_dyld_get_image_vmaddr_slide', [i]);
            out.push({ index: i, header: header, path: namePtr ? host.readCString(namePtr, 1024) : '',
                       slide: X.i64(slide) });
        }
        return out;
    };
    host.dispatchAfter = function (ms, signedWork, ctxPtr) {
        var q = host.call('dispatch_get_global_queue', [0, 0]);
        var when = host.call('dispatch_time', [0, parseBig(ms) * 1000000n]);
        lara.callNative('dispatch_after_f', [when, q, ctxPtr, signedWork]);
    };
    host.delayNotify = function (name, opts) {
        opts = opts || {};
        var intervalMs = opts.intervalMs === undefined ? 800 : Number(opts.intervalMs);
        var count = opts.count === undefined ? 80 : Number(opts.count);
        var startMs = opts.startMs === undefined ? 800 : Number(opts.startMs);
        var signed = opts.signed || host.dlsymSigned('notify_post');
        var ctx = lara.allocString(String(name));
        var q = host.call('dispatch_get_global_queue', [0, 0]);
        for (var i = 0; i < count; i++) {
            var ms = startMs + i * intervalMs;
            var when = host.call('dispatch_time', [0, parseBig(ms) * 1000000n]);
            lara.callNative('dispatch_after_f', [when, q, ctx, signed]);
        }
        return { name: String(name), count: count, intervalMs: intervalMs, ctx: ctx };
    };
    host.delayCallback = function (ms, symbolName, ctxPtr) {
        var signed = host.dlsymSigned(symbolName);
        host.dispatchAfter(ms, signed, ctxPtr);
    };

    X.host = host;

    // ---------------------------------------------------------------------
    // Kernel helpers
    // ---------------------------------------------------------------------

    var kernel = {};
    kernel.info = function () { return lara.kernelBase(); };
    kernel.base = function () { return X.u64(lara.kernelBase().base); };
    kernel.slide = function () { return X.u64(lara.kernelBase().slide); };
    kernel.addr = function (delta) { return X.off(kernel.base(), delta); };
    kernel.read64Raw = function (a) { return X.u64(lara.kread64(X.hx(a))); };
    kernel.read32 = function (a) { return X.u64(lara.kread32(X.hx(a))); };
    kernel.read16 = function (a) { return X.u64(lara.kread16(X.hx(a))); };
    kernel.read8 = function (a) { return X.u64(lara.kread8(X.hx(a))); };
    kernel.read = function (a, n) { return lara.kreadBytes(X.hx(a), Number(parseBig(n))); };
    kernel.write64 = function (a, v) { lara.kwrite64(X.hx(a), X.hx(v)); };
    kernel.write32 = function (a, v) { lara.kwrite32(X.hx(a), X.hx(v)); };
    kernel.write16 = function (a, v) { lara.kwrite16(X.hx(a), X.hx(v)); };
    kernel.write8 = function (a, v) { lara.kwrite8(X.hx(a), X.hx(v)); };
    kernel.write = function (a, bytes) { lara.kwriteBytes(X.hx(a), toByteArray(bytes)); };
    kernel.readPtrRaw = kernel.read64Raw;
    kernel.readPtr = function (a) {
        return X.u64(lara.stripPtr(X.hx(kernel.read64Raw(a))));
    };
    kernel.writePtr = kernel.write64;
    kernel.readCString = function (a, max) {
        return lara.readKernelCString(X.hx(a), max === undefined ? 256 : Number(max));
    };
    kernel.hexdump = function (a, n) { return X.hexdump(kernel.read(a, n), a); };
    kernel.ownProc = function () {
        var o = lara.ownProc();
        return { proc: X.u64(lara.stripPtr(o.proc)), task: X.u64(lara.stripPtr(o.task)) };
    };
    // Offsets used by lara's own processInfo() and the verified
    // original-thread flag path (iOS 27.0.1 build 24A446).
    kernel.procTask = function (procKaddr) {
        var ro = kernel.readPtr(X.add(procKaddr, 0x18));
        return kernel.readPtr(X.add(ro, 0x8));
    };
    kernel.taskVmMap = function (task) {
        return kernel.readPtr(X.add(task, 0x28));
    };
    kernel.vmFirstEntry = function (vmMap) {
        return kernel.readPtr(vmMap);
    };
    kernel.ownTextBase = function () {
        var t = kernel.ownProc().task;
        var vm = kernel.taskVmMap(t);
        var first = kernel.vmFirstEntry(vm);
        return kernel.read64Raw(X.add(first, 0x10));
    };
    kernel.ownFlagAddr = function () { return X.add(kernel.ownTextBase(), 0x805140); };
    kernel.procForName = function (name) {
        var list = lara.procList(String(name));
        if (!list || !list.length) return null;
        return { pid: list[0].pid, name: list[0].name,
                 kaddr: X.u64(lara.stripPtr(list[0].kaddr)) };
    };
    kernel.procForPid = function (pid) {
        var list = lara.procList('');
        for (var i = 0; i < list.length; i++) {
            if (list[i].pid === Number(pid)) {
                return { pid: list[i].pid, name: list[i].name,
                         kaddr: X.u64(lara.stripPtr(list[i].kaddr)) };
            }
        }
        return null;
    };
    kernel.findBytes = function (start, length, needle, opts) {
        opts = opts || {};
        var chunk = opts.chunk ? Number(opts.chunk) : 1048576;
        needle = toByteArray(needle);
        var overlap = Math.max(0, needle.length - 1);
        var carry = [];
        var off = 0;
        while (off < length) {
            var n = Math.min(chunk, length - off);
            var buf = bytesConcat([carry, kernel.read(X.add(start, off), n)]);
            var idx = findBytes(buf, needle, 0);
            if (idx >= 0) {
                var absolute = X.add(start, off - carry.length + idx);
                if (!opts.count) return absolute;
                if (!opts.results) opts.results = [];
                opts.results.push(absolute);
            }
            off += n;
            carry = buf.slice(Math.max(0, buf.length - overlap));
        }
        return opts.count ? (opts.results || []) : null;
    };

    X.kernel = kernel;

    // ---------------------------------------------------------------------
    // RemoteCall helpers (target processes)
    // ---------------------------------------------------------------------

    var rc = {};
    rc._symCache = {};
    rc._imgCache = null;

    rc.pid = function (process) { return lara.rc.pid(String(process)); };
    rc.exists = function (process) { return rc.pid(process) !== null; };
    rc.initSpringboard = function () { return lara.rc.initSpringboard(); };
    rc.initDaemon = function () { return lara.rc.initDaemon(); };
    rc.initProcess = function (process, service, framework) {
        return lara.rc.initProcess(String(process), service || '', framework || '');
    };
    rc.destroy = function () { return lara.rc.destroy(); };
    rc.slide = function (process) { return X.i64(lara.sharedSlideInfo(String(process)).delta); };
    rc.strip = function (p) { return X.u64(lara.stripPtr(X.hx(p))); };

    rc.presets = {
        ScreenTimeAgent: {
            service: 'com.apple.ScreenTimeAgent',
            notify: ['com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification']
        },
        ScreenTimeSettingsAgent: {
            service: 'com.apple.ScreenTimeSettingsAgent',
            notify: ['com.apple.managedconfiguration.effectivesettingschanged'],
            original: true
        },
        remotemanagementd: {
            service: 'com.apple.remotemanagementd',
            notify: ['com.apple.remotemanagement.accountsChanged'],
            original: true
        }
    };

    // Attach with delayed PAC-signed Darwin notifications and optional
    // original-thread mode (g_rc_disable_synthetic_next).
    rc.init = function (process, opts) {
        opts = opts || {};
        var preset = rc.presets[process] || {};
        var service = opts.service !== undefined ? opts.service : (preset.service || '');
        var framework = opts.framework !== undefined ? opts.framework : (preset.framework || '');
        var notify = opts.notify !== undefined ? opts.notify : (preset.notify || []);
        if (typeof notify === 'string') notify = [notify];
        var original = opts.original !== undefined ? opts.original : !!preset.original;
        var flagAddr = null, flagSaved = null;
        var notifyHandles = [];
        try {
            if (original) {
                flagAddr = kernel.ownFlagAddr();
                flagSaved = lara.readBytes(X.hx(flagAddr), 4);
                lara.writeBytes(X.hx(flagAddr), [1, 0, 0, 0]);
            }
            for (var i = 0; i < notify.length; i++) {
                notifyHandles.push(host.delayNotify(notify[i], {
                    intervalMs: opts.intervalMs === undefined ? 800 : opts.intervalMs,
                    count: opts.count === undefined ? 80 : opts.count,
                    startMs: opts.startMs === undefined ? 800 : opts.startMs
                }));
            }
            return lara.rc.initProcess(String(process), service, framework);
        } finally {
            if (flagAddr !== null && flagSaved) {
                try { lara.writeBytes(X.hx(flagAddr), flagSaved); } catch (e) {}
            }
        }
    };
    rc.attach = rc.init;

    rc._cacheKey = function (process, name) {
        return String(process) + '|' + String(rc.pid(process)) + '|' + String(name);
    };
    rc.symRaw = function (process, name) {
        var key = rc._cacheKey(process, name);
        if (rc._symCache[key] !== undefined) return rc._symCache[key].raw;
        var raw = X.u64(lara.rc.dlsym(String(process), String(name)));
        rc._symCache[key] = { raw: raw, canon: rc.strip(raw) };
        return raw;
    };
    rc.sym = function (process, name) {
        var key = rc._cacheKey(process, name);
        if (rc._symCache[key] === undefined) rc.symRaw(process, name);
        return rc._symCache[key].canon;
    };
    rc.symRawStripped = rc.sym;
    rc.dlsym = rc.sym;
    rc.dlsymRaw = rc.symRaw;

    rc.callRaw = function (process, name, args) {
        var a = (args || []).map(function (v) { return X.hx(v); });
        return X.u64(lara.rc.call(String(process), String(name), a));
    };
    rc.callAddr = function (process, addr, args) {
        var a = (args || []).map(function (v) { return X.hx(v); });
        return X.u64(lara.rc.callAddr(String(process), X.hx(addr), a));
    };
    // Target dlsym -> call (works even when lara's host process does not
    // have the symbol; lara.rc.call() checks host dlsym first).
    rc.callSymbol = function (process, name, args) {
        return rc.callAddr(process, rc.sym(process, name), args);
    };
    rc.call = rc.callSymbol;
    rc.callSymbolOffset = function (process, name, delta, args) {
        return rc.callAddr(process, X.off(rc.sym(process, name), delta), args);
    };
    rc.callRawOffset = function (process, rawAddr, delta, args) {
        return rc.callAddr(process, X.off(rawAddr, delta), args);
    };
    rc.sharedAddr = function (process, hostSymbol, delta) {
        var a = X.off(host.dlsym(hostSymbol), rc.slide(process));
        if (delta !== undefined) a = X.off(a, delta);
        return a;
    };
    rc.callShared = function (process, hostSymbol, delta, args) {
        return rc.callAddr(process, rc.sharedAddr(process, hostSymbol, delta), args);
    };
    rc.dlopen = function (process, path, flags) {
        flags = flags === undefined ? 2 : flags; // RTLD_NOW=2
        return rc.withString(process, path, function (p) {
            return rc.callSymbol(process, 'dlopen', [p, flags]);
        });
    };
    rc.dlsymHandle = function (process, handle, name) {
        return rc.withString(process, name, function (p) {
            return rc.callSymbol(process, 'dlsym', [handle, p]);
        });
    };

    rc.cls = function (process, name) {
        return X.u64(lara.rc.classAddr(String(process), String(name)));
    };
    rc.sel = function (process, name) {
        return X.u64(lara.rc.selAddr(String(process), String(name)));
    };
    rc.msg = function (process, obj, sel, args) {
        var s = (typeof sel === 'string') ? rc.sel(process, sel) : X.u64(sel);
        return rc.callAddr(process, rc.sym(process, 'objc_msgSend'),
                           [X.u64(obj), s].concat(args || []));
    };
    rc.msgSend = rc.msg;
    rc.responds = function (process, obj, sel) {
        var s = (typeof sel === 'string') ? rc.sel(process, sel) : X.u64(sel);
        return rc.msg(process, obj, 'respondsToSelector:', [s]) !== 0n;
    };

    rc.alloc = function (process, n) {
        return X.u64(lara.rc.alloc(String(process), String(parseBig(n))));
    };
    rc.allocString = function (process, s) {
        return X.u64(lara.rc.allocString(String(process), String(s)));
    };
    rc.allocBytes = function (process, bytes) {
        bytes = toByteArray(bytes);
        var n = Math.max(bytes.length, 1);
        var p = rc.alloc(process, n);
        if (bytes.length) rc.writeBytes(process, p, bytes);
        return p;
    };
    rc.free = function (process, p) { lara.rc.free(String(process), X.hx(p)); };
    rc.withString = function (process, s, fn) {
        var p = rc.allocString(process, s);
        try { return fn(p); } finally { try { rc.free(process, p); } catch (e) {} }
    };
    rc.withBytes = function (process, bytes, fn) {
        var p = rc.allocBytes(process, bytes);
        try { return fn(p); } finally { try { rc.free(process, p); } catch (e) {} }
    };
    rc.readBytes = function (process, ptr, n) { return lara.rc.readBytes(String(process), X.hx(ptr), Number(parseBig(n))); };
    rc.writeBytes = function (process, ptr, bytes) { lara.rc.writeBytes(String(process), X.hx(ptr), toByteArray(bytes)); };
    rc.readU8 = function (process, p) { return rc.readBytes(process, p, 1)[0]; };
    rc.readU16 = function (process, p) { return X.rdU16(rc.readBytes(process, p, 2), 0); };
    rc.readU32 = function (process, p) { return X.rdU32(rc.readBytes(process, p, 4), 0); };
    rc.readU64 = function (process, p) { return X.rdU64(rc.readBytes(process, p, 8), 0); };
    rc.readPtrRaw = function (process, p) { return rc.readU64(process, p); };
    rc.readPtr = function (process, p) { return rc.strip(rc.readU64(process, p)); };
    rc.writeU8 = function (process, p, v) { rc.writeBytes(process, p, [v & 255]); };
    rc.writeU16 = function (process, p, v) { rc.writeBytes(process, p, [v & 255, (v >> 8) & 255]); };
    rc.writeU32 = function (process, p, v) { rc.writeBytes(process, p, X.wrU32(v)); };
    rc.writeU64 = function (process, p, v) { rc.writeBytes(process, p, X.wrU64(v)); };

    rc.cstr = function (process, p, max) {
        p = X.u64(p);
        if (p === 0n) return null;
        var n;
        if (max !== undefined) {
            n = Number(max);
        } else {
            var len = rc.callSymbol(process, 'strlen', [p]);
            if (len > 1048576n) throw new Error('cstring too long: ' + len.toString());
            n = Number(len) + 1;
        }
        return bytesToCString(rc.readBytes(process, p, n));
    };
    rc.readNSString = function (process, nsstr, max) {
        if (!nsstr || X.u64(nsstr) === 0n) return null;
        var p = rc.msg(process, nsstr, 'UTF8String', []);
        return p ? rc.cstr(process, p, max) : null;
    };
    rc.cstringToNSString = function (process, s) {
        var cls = rc.cls(process, 'NSString');
        return rc.withString(process, s, function (p) {
            return rc.msg(process, cls, 'stringWithUTF8String:', [p]);
        });
    };

    // File helpers inside a target process (bypasses lara's sandbox for
    // files owned by that daemon, e.g. RMAdminStore).
    rc.fileExists = function (process, path) {
        return !!lara.rc.fileExists(String(process), String(path));
    };
    rc.fileSize = function (process, path) {
        return X.u64(lara.rc.fileSize(String(process), String(path)));
    };
    rc.readRange = function (process, path, offset, length, chunkSize) {
        offset = parseBig(offset || 0n);
        if (length === undefined) length = rc.fileSize(process, path) - offset;
        length = parseBig(length);
        var chunk = chunkSize ? Number(chunkSize) : 1048576;
        var pstr = rc.allocString(process, path);
        var buf = null;
        var fd = null;
        var parts = [];
        try {
            fd = X.i64(rc.callSymbol(process, 'open', [pstr, 0, 0]));
            if (fd < 0n) throw new Error('target open failed: ' + fd.toString());
            buf = rc.alloc(process, chunk);
            var off = offset, left = length;
            while (left > 0n) {
                var want = left < BigInt(chunk) ? Number(left) : chunk;
                var n = X.i64(rc.callSymbol(process, 'pread', [fd, buf, want, off]));
                if (n <= 0n) break;
                var bytes = rc.readBytes(process, buf, Number(n));
                for (var i = 0; i < bytes.length; i++) parts.push(bytes[i]);
                off += n;
                left -= n;
            }
        } finally {
            if (fd !== null && fd >= 0n) { try { rc.callSymbol(process, 'close', [fd]); } catch (e) {} }
            if (buf !== null) { try { rc.free(process, buf); } catch (e) {} }
            try { rc.free(process, pstr); } catch (e) {}
        }
        return bytesConcat(parts);
    };
    rc.readAll = function (process, path, chunkSize) {
        var size = rc.fileSize(process, path);
        return rc.readRange(process, path, 0, size, chunkSize);
    };

    // ObjC runtime introspection helpers inside a target process.
    rc.className = function (process, cls) {
        var p = rc.callSymbol(process, 'class_getName', [X.u64(cls)]);
        return p ? rc.cstr(process, p, 512) : null;
    };
    rc.metaClass = function (process, cls) {
        return rc.callSymbol(process, 'object_getClass', [X.u64(cls)]);
    };
    rc.objectClass = function (process, obj) {
        return rc.callSymbol(process, 'object_getClass', [X.u64(obj)]);
    };
    rc.superclass = function (process, cls) {
        return rc.callSymbol(process, 'class_getSuperclass', [X.u64(cls)]);
    };
    rc.methods = function (process, cls) {
        cls = X.u64(cls);
        var countPtr = rc.alloc(process, 8);
        var arr = 0n;
        var out = [];
        try {
            rc.writeU32(process, countPtr, 0);
            arr = rc.callSymbol(process, 'class_copyMethodList', [cls, countPtr]);
            var count = rc.readU32(process, countPtr);
            for (var i = 0; i < count; i++) {
                var m = rc.readPtr(process, X.add(arr, i * 8));
                if (!m) continue;
                var sel = rc.callSymbol(process, 'method_getName', [m]);
                var np = rc.callSymbol(process, 'sel_getName', [sel]);
                var name = np ? rc.cstr(process, np, 1024) : '';
                var imp = rc.callSymbol(process, 'method_getImplementation', [m]);
                var ep = rc.callSymbol(process, 'method_getTypeEncoding', [m]);
                var enc = ep ? rc.cstr(process, ep, 4096) : '';
                out.push({ name: name, sel: sel, imp: imp, encoding: enc });
            }
        } finally {
            if (arr) { try { rc.callSymbol(process, 'free', [arr]); } catch (e) {} }
            try { rc.free(process, countPtr); } catch (e) {}
        }
        return out;
    };
    rc.instanceMethods = function (process, clsOrName) {
        var c = (typeof clsOrName === 'string') ? rc.cls(process, clsOrName) : X.u64(clsOrName);
        return rc.methods(process, c);
    };
    rc.classMethods = function (process, clsOrName) {
        var c = (typeof clsOrName === 'string') ? rc.cls(process, clsOrName) : X.u64(clsOrName);
        return rc.methods(process, rc.metaClass(process, c));
    };
    rc.properties = function (process, clsOrName) {
        var c = (typeof clsOrName === 'string') ? rc.cls(process, clsOrName) : X.u64(clsOrName);
        var countPtr = rc.alloc(process, 8);
        var arr = 0n;
        var out = [];
        try {
            arr = rc.callSymbol(process, 'class_copyPropertyList', [c, countPtr]);
            var count = rc.readU32(process, countPtr);
            for (var i = 0; i < count; i++) {
                var prop = rc.readPtr(process, X.add(arr, i * 8));
                if (!prop) continue;
                var np = rc.callSymbol(process, 'property_getName', [prop]);
                var ap = rc.callSymbol(process, 'property_getAttributes', [prop]);
                out.push({ name: np ? rc.cstr(process, np, 512) : '',
                           attributes: ap ? rc.cstr(process, ap, 2048) : '' });
            }
        } finally {
            if (arr) { try { rc.callSymbol(process, 'free', [arr]); } catch (e) {} }
            try { rc.free(process, countPtr); } catch (e) {}
        }
        return out;
    };
    rc.ivars = function (process, clsOrName) {
        var c = (typeof clsOrName === 'string') ? rc.cls(process, clsOrName) : X.u64(clsOrName);
        var countPtr = rc.alloc(process, 8);
        var arr = 0n;
        var out = [];
        try {
            arr = rc.callSymbol(process, 'class_copyIvarList', [c, countPtr]);
            var count = rc.readU32(process, countPtr);
            for (var i = 0; i < count; i++) {
                var iv = rc.readPtr(process, X.add(arr, i * 8));
                if (!iv) continue;
                var np = rc.callSymbol(process, 'ivar_getName', [iv]);
                var tp = rc.callSymbol(process, 'ivar_getTypeEncoding', [iv]);
                var off = rc.callSymbol(process, 'ivar_getOffset', [iv]);
                out.push({ name: np ? rc.cstr(process, np, 512) : '',
                           type: tp ? rc.cstr(process, tp, 512) : '',
                           offset: X.i64(off) });
            }
        } finally {
            if (arr) { try { rc.callSymbol(process, 'free', [arr]); } catch (e) {} }
            try { rc.free(process, countPtr); } catch (e) {}
        }
        return out;
    };
    rc.findMethodOwner = function (process, clsName, selector, isClassMethod) {
        var c = rc.cls(process, clsName);
        if (isClassMethod) c = rc.metaClass(process, c);
        var methods = rc.methods(process, c);
        for (var i = 0; i < methods.length; i++) {
            if (methods[i].name === selector) return methods[i];
        }
        return null;
    };

    // Loaded images / Mach-O / symbol-offset helpers.
    rc.images = function (process) {
        var pid = rc.pid(process);
        var key = String(process) + '|' + String(pid);
        if (rc._imgCache && rc._imgCache.key === key) return rc._imgCache.value;
        function symAny(names) {
            var last = null;
            for (var i = 0; i < names.length; i++) {
                try { return rc.sym(process, names[i]); } catch (e) { last = e; }
            }
            throw last || new Error('dyld symbol not found');
        }
        var countFn = symAny(['_dyld_image_count', 'dyld_image_count']);
        var headerFn = symAny(['_dyld_get_image_header', 'dyld_get_image_header']);
        var nameFn = symAny(['_dyld_get_image_name', 'dyld_get_image_name']);
        var slideFn = symAny(['_dyld_get_image_vmaddr_slide', 'dyld_get_image_vmaddr_slide']);
        var count = Number(rc.callAddr(process, countFn, []));
        var out = [];
        for (var i = 0; i < count; i++) {
            var header = rc.callAddr(process, headerFn, [i]);
            var namePtr = rc.callAddr(process, nameFn, [i]);
            var slide = X.i64(rc.callAddr(process, slideFn, [i]));
            out.push({ index: i, header: header, namePtr: namePtr,
                       path: namePtr ? rc.cstr(process, namePtr, 1024) : '',
                       slide: slide });
        }
        rc._imgCache = { key: key, value: out };
        return out;
    };
    rc.image = function (process, match) {
        var imgs = rc.images(process);
        if (typeof match === 'number') return imgs[match] || null;
        for (var i = 0; i < imgs.length; i++) {
            if (imgs[i].path.indexOf(String(match)) >= 0) return imgs[i];
        }
        return null;
    };
    rc.macho = function (process, match) {
        var img = rc.image(process, match);
        if (!img) throw new Error('image not found in target: ' + match);
        var hdr = rc.readBytes(process, img.header, 32);
        var magic = X.rdU32(hdr, 0);
        if (magic !== 0xFEEDFACF) throw new Error('not a 64-bit little-endian Mach-O at ' + X.hx(img.header) + ': magic=' + X.hx(magic));
        var ncmds = X.rdU32(hdr, 16);
        var sizeofcmds = X.rdU32(hdr, 20);
        var cmds = rc.readBytes(process, X.add(img.header, 32), sizeofcmds);
        var segs = []; var sects = []; var symtab = null; var uuid = null;
        var off = 0;
        for (var i = 0; i < ncmds; i++) {
            if (off + 8 > cmds.length) break;
            var cmd = X.rdU32(cmds, off);
            var csize = X.rdU32(cmds, off + 4);
            if (csize < 8 || off + csize > cmds.length) break;
            if (cmd === 0x19) { // LC_SEGMENT_64
                var seg = {
                    name: bytesToCString(cmds.slice(off + 8, off + 24)),
                    vmaddr: X.rdU64(cmds, off + 24),
                    vmsize: X.rdU64(cmds, off + 32),
                    fileoff: X.rdU64(cmds, off + 40),
                    filesize: X.rdU64(cmds, off + 48),
                    maxprot: X.rdU32(cmds, off + 56),
                    initprot: X.rdU32(cmds, off + 60),
                    nsects: X.rdU32(cmds, off + 64),
                    flags: X.rdU32(cmds, off + 68)
                };
                segs.push(seg);
                var so = off + 72;
                for (var s = 0; s < seg.nsects && so + 80 <= off + csize; s++, so += 80) {
                    sects.push({
                        sectname: bytesToCString(cmds.slice(so, so + 16)),
                        segname: bytesToCString(cmds.slice(so + 16, so + 32)),
                        addr: X.rdU64(cmds, so + 32),
                        size: X.rdU64(cmds, so + 40),
                        offset: X.rdU32(cmds, so + 48),
                        flags: X.rdU32(cmds, so + 64)
                    });
                }
            } else if (cmd === 0x2) { // LC_SYMTAB
                symtab = { symoff: X.rdU32(cmds, off + 8), nsyms: X.rdU32(cmds, off + 12),
                           stroff: X.rdU32(cmds, off + 16), strsize: X.rdU32(cmds, off + 20) };
            } else if (cmd === 0x1b) { // LC_UUID
                uuid = bytesToHex(cmds.slice(off + 8, off + 24));
            }
            off += csize;
        }
        var m = {
            process: process, path: img.path, header: img.header, slide: img.slide,
            segments: segs, sections: sects, symtab: symtab, uuid: uuid
        };
        m.fileOffToAddr = function (fileOff) {
            fileOff = parseBig(fileOff);
            for (var j = 0; j < segs.length; j++) {
                var sg = segs[j];
                if (fileOff >= sg.fileoff && fileOff < sg.fileoff + sg.filesize) {
                    return X.u64(sg.vmaddr + m.slide + (fileOff - sg.fileoff));
                }
            }
            return null;
        };
        m.addrToFileOff = function (runtimeAddr) {
            runtimeAddr = parseBig(runtimeAddr);
            for (var j = 0; j < segs.length; j++) {
                var sg = segs[j];
                var lo = sg.vmaddr + m.slide;
                if (runtimeAddr >= lo && runtimeAddr < lo + sg.filesize) {
                    return sg.fileoff + (runtimeAddr - lo);
                }
            }
            return null;
        };
        m.vmAddrToRuntime = function (vmaddr) { return X.u64(parseBig(vmaddr) + m.slide); };
        m.symbols = function () {
            if (m._symMap) return m._symMap;
            var map = {};
            if (symtab && symtab.nsyms > 0) {
                var symAddr = m.fileOffToAddr(symtab.symoff);
                var strAddr = m.fileOffToAddr(symtab.stroff);
                if (symAddr !== null && strAddr !== null) {
                    var table = rc.readBytes(process, symAddr, symtab.nsyms * 16);
                    var strtab = rc.readBytes(process, strAddr, symtab.strsize);
                    for (var j = 0; j < symtab.nsyms; j++) {
                        var o = j * 16;
                        var strx = X.rdU32(table, o);
                        var ntype = table[o + 4] & 255;
                        var nval = X.rdU64(table, o + 8);
                        if (strx >= strtab.length) continue;
                        if ((ntype & 0xE0) !== 0) continue; // skip stab
                        var name = bytesToCString(strtab.slice(strx, Math.min(strtab.length, strx + 512)));
                        if (!name) continue;
                        if ((ntype & 0x0E) === 0 && nval === 0n) continue; // undefined
                        map[name] = X.u64(nval + m.slide);
                    }
                }
            }
            m._symMap = map;
            return map;
        };
        m.findSymbol = function (name) {
            var map = m.symbols();
            return map[name] === undefined ? null : map[name];
        };
        m.callOffset = function (fileOff, args) {
            var addr = m.fileOffToAddr(fileOff);
            if (addr === null) throw new Error('file offset not mapped: ' + X.hx(fileOff));
            return rc.callAddr(process, addr, args || []);
        };
        m.callSymbol = function (name, args) {
            var addr = m.findSymbol(name);
            if (addr === null) throw new Error('local symbol not found: ' + name);
            return rc.callAddr(process, addr, args || []);
        };
        return m;
    };
    rc.imageCallOffset = function (process, imageMatch, fileOff, args) {
        return rc.macho(process, imageMatch).callOffset(fileOff, args);
    };
    rc.imageCallSymbol = function (process, imageMatch, name, args) {
        return rc.macho(process, imageMatch).callSymbol(name, args);
    };

    X.rc = rc;

    // ---------------------------------------------------------------------
    // Status / self-test
    // ---------------------------------------------------------------------

    X.status = function () {
        try { return lara.diag(); } catch (e) { return { error: String(e) }; }
    };
    X.ready = function () {
        var d = X.status();
        return { ds: !!d.dsready, vfs: !!d.vfsready, sbx: !!d.sbxready,
                 rcSpringboard: !!d.rcready, rcDaemon: !!d.rcDaemonAlive };
    };
    X.selfTest = function () {
        var out = { ok: true, checks: {} };
        function check(name, cond, detail) {
            out.checks[name] = cond ? true : (detail || false);
            if (!cond) out.ok = false;
        }
        check('hx/u64', X.hx(X.u64('0xffffffffffffffff')) === '0xffffffffffffffff');
        check('sha1', X.sha1('abc') === 'a9993e364706816aba3e25717850c26c9cd0d89d', X.sha1('abc'));
        check('sha256', X.sha256('abc') === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', X.sha256('abc'));
        var rt = X.bytesFromString('hello \u2713 world');
        check('utf8', X.stringFromBytes(rt) === 'hello \u2713 world');
        check('base64', X.bytesToHex(X.base64ToBytes(X.bytesToBase64([0, 1, 2, 250, 255]))) === '000102faff');
        try {
            var p = host.allocString('lara-toolkit');
            var s = host.readCString(p, 64);
            host.free(p);
            check('host.allocString/readCString', s === 'lara-toolkit', s);
        } catch (e) { check('host.allocString/readCString', false, String(e)); }
        try {
            check('host.call(getpid)', host.call('getpid', []) === host.getpid());
        } catch (e) { check('host.call(getpid)', false, String(e)); }
        try {
            var pidAddr = host.dlsymSigned('getpid');
            check('host.callPtr(signed getpid)', host.callPtr(pidAddr, []) === host.getpid());
        } catch (e) { check('host.callPtr(signed getpid)', false, String(e)); }
        try {
            var di = host.dladdr(host.dlsym('getpid'));
            check('host.dladdr', !!di.ok && !!di.sname, di);
        } catch (e) { check('host.dladdr', false, String(e)); }
        try {
            var ds = lara.diag();
            out.status = { dsready: !!ds.dsready, vfsready: !!ds.vfsready,
                           sbxready: !!ds.sbxready, rcready: !!ds.rcready };
            if (ds.dsready) {
                var kb = kernel.base();
                check('kernel.base', kb !== 0n, X.hx(kb));
                var own = kernel.ownProc();
                check('kernel.ownProc', own.proc !== 0n && own.task !== 0n);
            } else {
                out.checks['kernel/RC'] = 'skipped (exploit not ready)';
            }
        } catch (e) { check('kernel/status', false, String(e)); }
        return out;
    };

    lara.x = X;
})();
