// lara_research_toolkit.js
// Script-side research toolkit bundled with the lara USB-debug script runtime.
// The USB debug server auto-loads this file as `lara.x` after the prelude on
// every /script run, so normal use is simply:
//   var X = lara.x;
// This file mirrors lara/classes/USBDebugToolkit.js byte-for-byte for reference;
// it is not auto-staged onto the device. If you evaluate a copy manually in a
// context where lara.x is not preloaded, evaluate it once after the prelude
// (the guarded IIFE below sets lara.x only if it is not already loaded).
//
// It only calls primitives exported by the prelude/runtime:
//   lara.*, lara.rc.*, lara.callNative/callAddr/alloc/memRead/memWrite,
//   lara.dlsymSigned, lara.sharedSlideInfo, lara.kread64/kwrite64 (and the
//   8/16/32 width variants), lara.kreadBytes/kwriteBytes, lara.procList, etc.
//
// WARNING: this is a research library with raw memory and kernel primitives.
// The /script endpoint's Allow Dangerous Writes gate remains the safety boundary.

(function () {
    'use strict';

    if (typeof lara === 'undefined') {
        throw new Error('lara runtime object is not available');
    }
    if (lara.x && lara.x.__toolkit) {
        return;
    }

    var X = {};
    X.__toolkit = '2026-12-28.2';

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
            if (c >= 0xD800 && c <= 0xDBFF) {
                if (i + 1 < str.length) {
                    var c2 = str.charCodeAt(i + 1);
                    if (c2 >= 0xDC00 && c2 <= 0xDFFF) {
                        var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                        i++;
                        out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 63),
                                 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
                        continue;
                    }
                }
                c = 0xFFFD;
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                c = 0xFFFD;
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
        var i = 0, n = bytes.length;
        while (i < n) {
            var b = bytes[i] & 255;
            if (b < 0x80) { out += String.fromCharCode(b); i++; continue; }
            var need, cp, min;
            if ((b & 0xE0) === 0xC0) { need = 1; cp = b & 0x1F; min = 0x80; }
            else if ((b & 0xF0) === 0xE0) { need = 2; cp = b & 0x0F; min = 0x800; }
            else if ((b & 0xF8) === 0xF0) { need = 3; cp = b & 0x07; min = 0x10000; }
            else { out += '\uFFFD'; i++; continue; }
            if (i + need >= n) { out += '\uFFFD'; i++; continue; }
            var ok = true;
            for (var k = 1; k <= need; k++) {
                var bk = bytes[i + k] & 255;
                if ((bk & 0xC0) !== 0x80) { ok = false; break; }
                cp = (cp << 6) | (bk & 0x3F);
            }
            if (!ok) { out += '\uFFFD'; i++; continue; }
            if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
                out += '\uFFFD'; i += 1 + need; continue;
            }
            if (cp >= 0x10000) {
                cp -= 0x10000;
                out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
            } else {
                out += String.fromCharCode(cp);
            }
            i += 1 + need;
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


    // ---------------------------------------------------------------------
    // More pure helpers: endian, signed ints, floats, HMAC, bytes, caps
    // ---------------------------------------------------------------------

    function alignUpNum(n, a) {
        a = Number(a) || 1;
        return n + ((a - (n % a)) % a);
    }

    X.rdU16BE = function (b, o) { return ((b[o] & 255) << 8) | (b[o + 1] & 255); };
    X.rdU32BE = function (b, o) {
        return (((b[o] & 255) << 24) | ((b[o + 1] & 255) << 16) |
                ((b[o + 2] & 255) << 8) | (b[o + 3] & 255)) >>> 0;
    };
    X.rdU64BE = function (b, o) {
        var v = 0n;
        for (var i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[o + i] & 255);
        return v;
    };
    X.rdS8 = function (b, o) { var v = b[o] & 255; return v >= 128 ? v - 256 : v; };
    X.rdS16 = function (b, o) { var v = X.rdU16(b, o); return v >= 0x8000 ? v - 0x10000 : v; };
    X.rdS32 = function (b, o) { var v = X.rdU32(b, o); return v >= 0x80000000 ? v - 0x100000000 : v; };
    X.rdS64 = function (b, o) { return X.i64(X.rdU64(b, o)); };
    X.wrU16 = function (v) { v = parseBig(v); return [Number(v & 255n), Number((v >> 8n) & 255n)]; };
    X.wrU16BE = function (v) { v = parseBig(v); return [Number((v >> 8n) & 255n), Number(v & 255n)]; };
    X.wrU64BE = function (v) {
        v = parseBig(v);
        var b = [];
        for (var i = 7; i >= 0; i--) b.push(Number((v >> BigInt(i * 8)) & 255n));
        return b;
    };
    X.wrI8 = function (v) { return [Number(parseBig(v) & 255n)]; };
    X.wrI16 = X.wrU16;
    X.wrI32 = X.wrU32;
    X.wrI64 = X.wrU64;

    var __fv = null;
    function floatView() {
        if (!__fv) {
            var ab = new ArrayBuffer(8);
            __fv = { dv: new DataView(ab), u8: new Uint8Array(ab) };
        }
        return __fv;
    }
    X.rdF32 = function (b, o) {
        var f = floatView();
        for (var i = 0; i < 4; i++) f.u8[i] = b[o + i] & 255;
        return f.dv.getFloat32(0, true);
    };
    X.rdF64 = function (b, o) {
        var f = floatView();
        for (var i = 0; i < 8; i++) f.u8[i] = b[o + i] & 255;
        return f.dv.getFloat64(0, true);
    };
    X.wrF32 = function (v) {
        var f = floatView();
        f.dv.setFloat32(0, Number(v), true);
        return [f.u8[0], f.u8[1], f.u8[2], f.u8[3]];
    };
    X.wrF64 = function (v) {
        var f = floatView();
        f.dv.setFloat64(0, Number(v), true);
        return [f.u8[0], f.u8[1], f.u8[2], f.u8[3], f.u8[4], f.u8[5], f.u8[6], f.u8[7]];
    };

    X.hmacSha256Bytes = function (key, msg) {
        key = toByteArray(key);
        msg = toByteArray(msg);
        if (key.length > 64) key = sha256Bytes(key);
        var k = key.slice();
        while (k.length < 64) k.push(0);
        var ipad = [], opad = [];
        for (var i = 0; i < 64; i++) {
            ipad.push((k[i] ^ 0x36) & 255);
            opad.push((k[i] ^ 0x5c) & 255);
        }
        return sha256Bytes(bytesConcat([opad, sha256Bytes(bytesConcat([ipad, msg]))]));
    };
    X.hmacSha256 = function (key, msg) { return bytesToHex(X.hmacSha256Bytes(key, msg)); };

    X.compareBytes = function (a, b) {
        a = toByteArray(a); b = toByteArray(b);
        var n = Math.min(a.length, b.length);
        for (var i = 0; i < n; i++) {
            var d = (a[i] & 255) - (b[i] & 255);
            if (d) return d < 0 ? -1 : 1;
        }
        return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
    };
    X.findAllBytes = function (hay, needle, start) {
        hay = toByteArray(hay); needle = toByteArray(needle);
        var out = [];
        if (!needle.length) return out;
        var pos = start || 0;
        while (pos <= hay.length - needle.length) {
            var idx = findBytes(hay, needle, pos);
            if (idx < 0) break;
            out.push(idx);
            pos = idx + 1;
        }
        return out;
    };
    X.bytesSlice = function (bytes, off, len) {
        bytes = toByteArray(bytes);
        off = Number(off || 0);
        if (off < 0) off = Math.max(0, bytes.length + off);
        if (len === undefined) len = bytes.length - off;
        return bytes.slice(off, off + Math.max(0, Number(len)));
    };
    X.bytesPad = function (bytes, n, fill) {
        bytes = toByteArray(bytes);
        n = Number(n);
        fill = fill === undefined ? 0 : (fill & 255);
        var out = bytes.slice(0, n);
        while (out.length < n) out.push(fill);
        return out;
    };
    X.randomHex = function (byteCount) {
        var n = Math.max(1, Math.min(256, Number(byteCount || 8)));
        var s = '';
        for (var i = 0; i < n; i++) {
            var v = Math.floor(Math.random() * 256);
            s += (v < 16 ? '0' : '') + v.toString(16);
        }
        return s;
    };

    function assertCond(cond, msg) {
        if (!cond) throw new Error(msg || 'assertion failed');
    }
    function capNumber(v, min, max, label) {
        v = Number(v);
        if (!isFinite(v) || Math.floor(v) !== v) throw new Error('invalid ' + (label || 'number') + ': ' + v);
        if (v < min) v = min;
        if (v > max) v = max;
        return v;
    }
    X.assert = assertCond;
    X.capNumber = capNumber;

    // ---------------------------------------------------------------------
    // Objective-C type encoding parser / codec (pure)
    // ---------------------------------------------------------------------

    var QUALIFIERS = 'rnNoORVA';

    function skipQualifiers(s, pos) {
        while (pos < s.length && QUALIFIERS.indexOf(s.charAt(pos)) >= 0) pos++;
        return pos;
    }
    function skipOffsetDigits(s, pos) {
        while (pos < s.length && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
        return pos;
    }
    function typeDesc(base, start, s, pos) {
        base.start = start;
        base.end = pos;
        base.encoding = s.slice(start, pos);
        if (base.size === undefined) base.size = 0;
        if (base.align === undefined) base.align = 1;
        if (base.kind === undefined) base.kind = 'unknown';
        return { desc: base, next: pos };
    }

    function parseTypeAt(s, pos, depth) {
        depth = depth || 0;
        if (depth > 64) throw new Error('Objective-C encoding too deeply nested');
        pos = skipQualifiers(s, pos);
        if (pos >= s.length) throw new Error('truncated Objective-C type encoding');
        var start = pos;
        var ch = s.charAt(pos++);
        var base, elem, sub, fs, n, i;
        switch (ch) {
        case 'v': return typeDesc({ kind: 'void', size: 0, align: 1 }, start, s, pos);
        case 'c': return typeDesc({ kind: 'char', signed: true, size: 1, align: 1 }, start, s, pos);
        case 'C': return typeDesc({ kind: 'uchar', signed: false, size: 1, align: 1 }, start, s, pos);
        case 'B': return typeDesc({ kind: 'bool', signed: false, size: 1, align: 1 }, start, s, pos);
        case 's': return typeDesc({ kind: 'short', signed: true, size: 2, align: 2 }, start, s, pos);
        case 'S': return typeDesc({ kind: 'ushort', signed: false, size: 2, align: 2 }, start, s, pos);
        case 'i': return typeDesc({ kind: 'int', signed: true, size: 4, align: 4 }, start, s, pos);
        case 'I': return typeDesc({ kind: 'uint', signed: false, size: 4, align: 4 }, start, s, pos);
        case 'l': return typeDesc({ kind: 'long', signed: true, size: 4, align: 4 }, start, s, pos);
        case 'L': return typeDesc({ kind: 'ulong', signed: false, size: 4, align: 4 }, start, s, pos);
        case 'q': return typeDesc({ kind: 'longlong', signed: true, size: 8, align: 8 }, start, s, pos);
        case 'Q': return typeDesc({ kind: 'ulonglong', signed: false, size: 8, align: 8 }, start, s, pos);
        case 'f': return typeDesc({ kind: 'float', signed: true, size: 4, align: 4 }, start, s, pos);
        case 'd': return typeDesc({ kind: 'double', signed: true, size: 8, align: 8 }, start, s, pos);
        case 'D': return typeDesc({ kind: 'longdouble', signed: true, size: 16, align: 16 }, start, s, pos);
        case '*': return typeDesc({ kind: 'cstr', size: 8, align: 8 }, start, s, pos);
        case '#': return typeDesc({ kind: 'class', size: 8, align: 8 }, start, s, pos);
        case ':': return typeDesc({ kind: 'selector', size: 8, align: 8 }, start, s, pos);
        case '?': return typeDesc({ kind: 'unknown', size: 8, align: 8 }, start, s, pos);
        case 'j': return typeDesc({ kind: 'complex', size: 16, align: 8 }, start, s, pos);
        case '@':
            if (s.charAt(pos) === '?') {
                pos++;
                return typeDesc({ kind: 'block', size: 8, align: 8 }, start, s, pos);
            }
            if (s.charAt(pos) === '"') {
                pos++;
                while (pos < s.length && s.charAt(pos) !== '"') pos++;
                if (pos < s.length) pos++;
            }
            return typeDesc({ kind: 'object', size: 8, align: 8 }, start, s, pos);
        case '^':
            sub = parseTypeAt(s, pos, depth + 1);
            return typeDesc({ kind: 'pointer', size: 8, align: 8, pointee: sub.desc }, start, s, sub.next);
        case 'b': {
            n = '';
            while (pos < s.length && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') n += s.charAt(pos++);
            var bits = n ? parseInt(n, 10) : 1;
            return typeDesc({ kind: 'bitfield', bits: bits, signed: false,
                              size: Math.max(1, Math.ceil(bits / 8)), align: 1 }, start, s, pos);
        }
        case '[': {
            n = '';
            while (pos < s.length && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') n += s.charAt(pos++);
            sub = parseTypeAt(s, pos, depth + 1);
            pos = sub.next;
            if (s.charAt(pos) === ']') pos++;
            var count = n ? parseInt(n, 10) : 0;
            elem = sub.desc;
            return typeDesc({ kind: 'array', count: count, element: elem,
                              size: count * (elem.size || 0),
                              align: elem.align || 1 }, start, s, pos);
        }
        case '{':
        case '(': {
            var close = ch === '{' ? '}' : ')';
            var tname = '';
            while (pos < s.length && s.charAt(pos) !== '=' && s.charAt(pos) !== close) tname += s.charAt(pos++);
            var fields = [];
            if (s.charAt(pos) === '=') {
                pos++;
                while (pos < s.length && s.charAt(pos) !== close) {
                    var fname = 'f' + fields.length;
                    if (s.charAt(pos) === '"') {
                        pos++;
                        var nm = '';
                        while (pos < s.length && s.charAt(pos) !== '"') nm += s.charAt(pos++);
                        if (s.charAt(pos) === '"') pos++;
                        if (nm) fname = nm;
                    }
                    var ft = parseTypeAt(s, pos, depth + 1);
                    pos = ft.next;
                    fields.push({ name: fname, type: ft.desc, offset: 0 });
                }
                if (s.charAt(pos) === close) pos++;
            } else if (s.charAt(pos) === close) pos++;
            var isUnion = (ch === '(');
            var off = 0, maxAlign = 1;
            for (i = 0; i < fields.length; i++) {
                fs = fields[i];
                var fa = fs.type.align || 1;
                var fsz = fs.type.size || 0;
                if (isUnion) {
                    fs.offset = 0;
                    if (fsz > off) off = fsz;
                } else {
                    off = alignUpNum(off, fa);
                    fs.offset = off;
                    off += fsz;
                }
                if (fa > maxAlign) maxAlign = fa;
            }
            var total = fields.length ? alignUpNum(off, maxAlign) : 0;
            return typeDesc({ kind: isUnion ? 'union' : 'struct', name: tname,
                              fields: fields, size: total, align: maxAlign,
                              opaque: !fields.length }, start, s, pos);
        }
        default:
            return typeDesc({ kind: 'unknown', char: ch, size: 8, align: 8 }, start, s, pos);
        }
    }

    function stripMethodEncodingPrefix(enc) {
        enc = String(enc || '').replace(/\0+$/g, '');
        var pos = 0;
        while (pos < enc.length && /\s/.test(enc.charAt(pos))) pos++;
        if (enc.charAt(pos) === '+' || enc.charAt(pos) === '-') pos++;
        while (pos < enc.length && /\s/.test(enc.charAt(pos))) pos++;
        return enc.slice(pos).replace(/\s+$/, '');
    }

    function parseMethodEncoding(enc) {
        enc = String(enc || '').replace(/\0+$/g, '');
        if (!enc) throw new Error('empty Objective-C method encoding');
        var body = stripMethodEncodingPrefix(enc);
        if (!body) throw new Error('empty Objective-C method encoding');
        var ret = parseTypeAt(body, 0, 0);
        var pos = skipOffsetDigits(body, ret.next);
        var args = [];
        while (pos < body.length) {
            var start = pos;
            pos = skipQualifiers(body, pos);
            if (pos < body.length && (body.charAt(pos) === '+' || body.charAt(pos) === '-' || body.charAt(pos) === ' ')) {
                pos++;
                continue;
            }
            if (pos >= body.length) break;
            var ar = parseTypeAt(body, pos, 0);
            if (ar.next <= start) throw new Error('cannot parse Objective-C method encoding at ' + start + ': ' + enc);
            args.push(ar.desc);
            pos = skipOffsetDigits(body, ar.next);
            if (args.length > 128) throw new Error('too many Objective-C method arguments');
        }
        return { encoding: enc, bodyEncoding: body, returnType: ret.desc, args: args,
                 explicitArgCount: Math.max(0, args.length - 2) };
    }

    function sanitizeMethodEncoding(enc) {
        var body = stripMethodEncodingPrefix(enc);
        var pos = 0;
        while (pos < body.length && QUALIFIERS.indexOf(body.charAt(pos)) >= 0) pos++;
        return body.slice(pos);
    }

    function ptrValue(v, label) {
        if (v === null || v === undefined) return 0n;
        if (typeof v === 'object' && v && v.ptr !== undefined) return parseBig(v.ptr);
        if (typeof v === 'string') {
            var s = v.trim();
            if (/^-?0x[0-9a-f]+$/i.test(s) || /^-?\d+$/.test(s)) return parseBig(s);
            throw new Error('expected pointer for ' + (label || 'value') + ', got string');
        }
        return parseBig(v);
    }

    function readBytesUInt(bytes, off, size, signed) {
        var v = 0n;
        for (var i = size - 1; i >= 0; i--) v = (v << 8n) | BigInt((bytes[off + i] || 0) & 255);
        if (signed && size > 0) {
            var signBit = 1n << BigInt(size * 8 - 1);
            if (v & signBit) v = v - (1n << BigInt(size * 8));
        }
        if (v >= -9007199254740991n && v <= 9007199254740991n) return Number(v);
        return v;
    }
    function writeBytesUInt(v, size) {
        v = parseBig(v);
        var mask = (1n << BigInt(size * 8)) - 1n;
        v = v & mask;
        var out = [];
        for (var i = 0; i < size; i++) { out.push(Number(v & 255n)); v >>= 8n; }
        return out;
    }

    function decodeDesc(desc, bytes, off, opts) {
        off = off || 0;
        opts = opts || {};
        var kind = desc.kind;
        if (kind === 'void') return undefined;
        if (kind === 'object' || kind === 'class' || kind === 'selector' ||
            kind === 'block' || kind === 'pointer' || kind === 'cstr' || kind === 'unknown') {
            return readBytesUInt(bytes, off, 8, false);
        }
        if (kind === 'bool') return (bytes[off] & 255) !== 0;
        if (kind === 'char' || kind === 'uchar' || kind === 'short' || kind === 'ushort' ||
            kind === 'int' || kind === 'uint' || kind === 'long' || kind === 'ulong' ||
            kind === 'longlong' || kind === 'ulonglong' || kind === 'bitfield') {
            return readBytesUInt(bytes, off, desc.size || 1, !!desc.signed);
        }
        if (kind === 'float') return X.rdF32(bytes, off);
        if (kind === 'double') return X.rdF64(bytes, off);
        if (kind === 'longdouble' || kind === 'complex') return bytes.slice(off, off + (desc.size || 16));
        if (kind === 'array') {
            var arr = [];
            var esz = desc.element.size || 1;
            for (var i = 0; i < desc.count; i++) arr.push(decodeDesc(desc.element, bytes, off + i * esz, opts));
            return arr;
        }
        if (kind === 'struct' || kind === 'union') {
            var obj = {};
            var fields = desc.fields || [];
            for (var j = 0; j < fields.length; j++) {
                var f = fields[j];
                obj[f.name] = decodeDesc(f.type, bytes, off + f.offset, opts);
            }
            return obj;
        }
        return bytes.slice(off, off + (desc.size || 0));
    }

    function encodeDesc(desc, value, opts) {
        opts = opts || {};
        var kind = desc.kind;
        var size = desc.size || 0;
        if (kind === 'void') return [];
        if (kind === 'object' || kind === 'class' || kind === 'selector' ||
            kind === 'block' || kind === 'pointer' || kind === 'cstr' || kind === 'unknown') {
            return writeBytesUInt(ptrValue(value, desc.encoding), 8);
        }
        if (kind === 'bool') return [(value ? 1 : 0) & 255];
        if (kind === 'char' || kind === 'uchar' || kind === 'short' || kind === 'ushort' ||
            kind === 'int' || kind === 'uint' || kind === 'long' || kind === 'ulong' ||
            kind === 'longlong' || kind === 'ulonglong' || kind === 'bitfield') {
            if (typeof value === 'boolean') value = value ? 1 : 0;
            if (value === null || value === undefined) value = 0;
            var bv = parseBig(value);
            var bits = (size || 1) * 8;
            var min = desc.signed ? -(1n << BigInt(bits - 1)) : 0n;
            var max = desc.signed ? ((1n << BigInt(bits - 1)) - 1n) : ((1n << BigInt(bits)) - 1n);
            if (bv < min || bv > max) {
                if (!opts.lenient) throw new Error('value out of range for ' + desc.encoding + ': ' + bv.toString());
                bv = bv & ((1n << BigInt(bits)) - 1n);
            }
            return writeBytesUInt(bv, size || 1);
        }
        if (kind === 'float') return X.wrF32(value);
        if (kind === 'double') return X.wrF64(value);
        if (kind === 'longdouble') return X.bytesPad([], 16, 0);
        if (kind === 'array') {
            if (!value || typeof value.length !== 'number') throw new Error('array type expects JS array');
            if (value.length > desc.count) throw new Error('array value too long for ' + desc.encoding);
            var outA = [];
            var esz = desc.element.size || 1;
            for (var ai = 0; ai < desc.count; ai++) {
                var eb = ai < value.length ? encodeDesc(desc.element, value[ai], opts) : [];
                for (var k = 0; k < esz; k++) outA[ai * esz + k] = k < eb.length ? eb[k] : 0;
            }
            return outA;
        }
        if (kind === 'struct' || kind === 'union') {
            if (Array.isArray(value)) return X.bytesPad(value, size || value.length, 0);
            if (value && typeof value === 'object' && Array.isArray(value.bytes)) {
                return X.bytesPad(value.bytes, size || value.bytes.length, 0);
            }
            var buf = X.bytesPad([], size || 0, 0);
            var fields = desc.fields || [];
            if (!value || typeof value !== 'object') {
                if (value === null || value === undefined) return buf;
                throw new Error('struct type expects JS object or byte array');
            }
            for (var fi = 0; fi < fields.length; fi++) {
                var f = fields[fi];
                if (!Object.prototype.hasOwnProperty.call(value, f.name)) continue;
                var fb = encodeDesc(f.type, value[f.name], opts);
                for (var bi = 0; bi < fb.length && f.offset + bi < buf.length; bi++) {
                    buf[f.offset + bi] = fb[bi] & 255;
                }
            }
            return buf;
        }
        return X.bytesPad([], size, 0);
    }

    function prepareProcessValue(desc, value, ctx, depth) {
        depth = depth || 0;
        if (depth > 32) throw new Error('argument nesting too deep');
        var kind = desc.kind;
        if (kind === 'struct' || kind === 'union') {
            if (Array.isArray(value)) return value;
            if (value && typeof value === 'object' && Array.isArray(value.bytes)) return value;
            if (value && typeof value === 'object') {
                var out = {};
                for (var k in value) {
                    if (!Object.prototype.hasOwnProperty.call(value, k)) continue;
                    out[k] = value[k];
                }
                var fields = desc.fields || [];
                for (var i = 0; i < fields.length; i++) {
                    var f = fields[i];
                    if (Object.prototype.hasOwnProperty.call(value, f.name)) {
                        out[f.name] = prepareProcessValue(f.type, value[f.name], ctx, depth + 1);
                    }
                }
                return out;
            }
            return value;
        }
        if (kind === 'array') {
            if (!Array.isArray(value)) return value;
            return value.map(function (v) { return prepareProcessValue(desc.element, v, ctx, depth + 1); });
        }
        if (kind === 'object' || kind === 'class' || kind === 'block') {
            if (value === null || value === undefined || typeof value === 'number' ||
                typeof value === 'bigint' || (typeof value === 'object' && value && value.ptr !== undefined)) {
                return value;
            }
            if (typeof value === 'string') {
                if (/^0x[0-9a-f]+$/i.test(value.trim())) return value;
                if (ctx && ctx.makeNSString) return ctx.makeNSString(value);
            }
            return value;
        }
        if (kind === 'cstr') {
            if (typeof value === 'string' && !(/^0x[0-9a-f]+$/i.test(value.trim()))) {
                if (!ctx || !ctx.allocCString) throw new Error('cstr argument requires process allocator');
                var p = ctx.allocCString(value);
                if (ctx.temps) ctx.temps.push(p);
                return p;
            }
            return value;
        }
        return value;
    }

    var codec = {
        parseType: function (enc, pos) { return parseTypeAt(String(enc), Number(pos || 0), 0).desc; },
        parseEncoding: parseMethodEncoding,
        sanitizeEncoding: sanitizeMethodEncoding,
        decode: decodeDesc,
        encode: encodeDesc,
        prepareValue: prepareProcessValue,
        alignUp: alignUpNum
    };

    // ---------------------------------------------------------------------
    // Mach-O parser (pure)
    // ---------------------------------------------------------------------

    var mach = {};

    mach.parse = function (bytes, runtimeBase, opts) {
        bytes = toByteArray(bytes);
        opts = opts || {};
        if (bytes.length < 32) throw new Error('Mach-O header truncated (' + bytes.length + ' bytes)');
        var magic = X.rdU32(bytes, 0);
        if (magic !== 0xFEEDFACF) {
            throw new Error('not a 64-bit little-endian Mach-O (magic=' + X.hx(magic) + ')');
        }
        var cputype = X.rdU32(bytes, 4);
        var cpusubtype = X.rdU32(bytes, 8);
        var filetype = X.rdU32(bytes, 12);
        var ncmds = X.rdU32(bytes, 16);
        var sizeofcmds = X.rdU32(bytes, 20);
        var hflags = X.rdU32(bytes, 24);
        if (32 + sizeofcmds > bytes.length) {
            throw new Error('Mach-O load commands truncated (need ' + (32 + sizeofcmds) + ', have ' + bytes.length + ')');
        }
        var segs = [], sects = [], dylibs = [];
        var symtab = null, uuid = null, entryoff = null;
        var off = 32;
        for (var i = 0; i < ncmds; i++) {
            if (off + 8 > bytes.length) break;
            var cmd = X.rdU32(bytes, off);
            var csize = X.rdU32(bytes, off + 4);
            if (csize < 8 || off + csize > bytes.length) break;
            if (cmd === 0x19) {
                var seg = {
                    name: bytesToCString(bytes.slice(off + 8, off + 24)),
                    vmaddr: X.rdU64(bytes, off + 24),
                    vmsize: X.rdU64(bytes, off + 32),
                    fileoff: X.rdU64(bytes, off + 40),
                    filesize: X.rdU64(bytes, off + 48),
                    maxprot: X.rdU32(bytes, off + 56),
                    initprot: X.rdU32(bytes, off + 60),
                    nsects: X.rdU32(bytes, off + 64),
                    flags: X.rdU32(bytes, off + 68)
                };
                segs.push(seg);
                var so = off + 72;
                for (var s = 0; s < seg.nsects && so + 80 <= off + csize; s++, so += 80) {
                    sects.push({
                        sectname: bytesToCString(bytes.slice(so, so + 16)),
                        segname: bytesToCString(bytes.slice(so + 16, so + 32)),
                        addr: X.rdU64(bytes, so + 32),
                        size: X.rdU64(bytes, so + 40),
                        offset: X.rdU32(bytes, so + 48),
                        align: X.rdU32(bytes, so + 52),
                        reloff: X.rdU32(bytes, so + 56),
                        nreloc: X.rdU32(bytes, so + 60),
                        flags: X.rdU32(bytes, so + 64),
                        reserved1: X.rdU32(bytes, so + 68),
                        reserved2: X.rdU32(bytes, so + 72),
                        reserved3: X.rdU32(bytes, so + 76)
                    });
                }
            } else if (cmd === 0x2) {
                symtab = { symoff: X.rdU32(bytes, off + 8), nsyms: X.rdU32(bytes, off + 12),
                           stroff: X.rdU32(bytes, off + 16), strsize: X.rdU32(bytes, off + 20) };
            } else if (cmd === 0x1b) {
                uuid = bytesToHex(bytes.slice(off + 8, off + 24));
            } else if (cmd === 0x80000028) {
                entryoff = X.rdU64(bytes, off + 8);
            } else if (cmd === 0xc || cmd === 0x80000018 || cmd === 0x8000001f || cmd === 0x80000023 || cmd === 0xd) {
                var nameOff = X.rdU32(bytes, off + 8);
                if (nameOff < csize) {
                    dylibs.push(bytesToCString(bytes.slice(off + nameOff, off + csize)));
                }
            }
            off += csize;
        }
        var runtimeBaseB = runtimeBase === undefined ? 0n : parseBig(runtimeBase);
        var textSeg = null;
        for (var t = 0; t < segs.length; t++) {
            if (segs[t].name === '__TEXT') { textSeg = segs[t]; break; }
        }
        if (!textSeg && segs.length) textSeg = segs[0];
        var slide;
        if (opts.slide !== undefined) slide = parseBig(opts.slide);
        else if (runtimeBaseB !== 0n && textSeg) slide = runtimeBaseB - textSeg.vmaddr;
        else slide = 0n;
        var m = {
            magic: magic, cputype: cputype, cpusubtype: cpusubtype, filetype: filetype,
            ncmds: ncmds, sizeofcmds: sizeofcmds, flags: hflags,
            runtimeBase: runtimeBaseB, slide: slide,
            segments: segs, sections: sects, symtab: symtab, uuid: uuid,
            libraries: dylibs, entryoff: entryoff,
            entry: (entryoff !== null && textSeg) ? X.u64(textSeg.vmaddr + slide + entryoff) : null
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
        m.segmentNamed = function (name) {
            for (var j = 0; j < segs.length; j++) if (segs[j].name === String(name)) return segs[j];
            return null;
        };
        m.segmentContaining = function (runtimeAddr) {
            runtimeAddr = parseBig(runtimeAddr);
            for (var j = 0; j < segs.length; j++) {
                var sg = segs[j];
                var lo = sg.vmaddr + m.slide;
                if (runtimeAddr >= lo && runtimeAddr < lo + sg.filesize) return sg;
            }
            return null;
        };
        m.sectionContaining = function (runtimeAddr) {
            runtimeAddr = parseBig(runtimeAddr);
            for (var j = 0; j < sects.length; j++) {
                var sc = sects[j];
                if (runtimeAddr >= sc.addr + m.slide && runtimeAddr < sc.addr + m.slide + sc.size) return sc;
            }
            return null;
        };
        m.textSegment = textSeg;
        return m;
    };

    mach.readSymbols = function (reader, macho, opts) {
        opts = opts || {};
        var symtab = macho.symtab;
        var map = {};
        if (!symtab || !symtab.nsyms) return map;
        var maxSyms = opts.maxSymbols ? Number(opts.maxSymbols) : 2000000;
        if (symtab.nsyms > maxSyms) throw new Error('symbol table too large: ' + symtab.nsyms);
        var symAddr = macho.fileOffToAddr(symtab.symoff);
        var strAddr = macho.fileOffToAddr(symtab.stroff);
        if (symAddr === null || strAddr === null) return map;
        var table = reader(symAddr, symtab.nsyms * 16);
        var strtab = reader(strAddr, symtab.strsize);
        if (!table || !strtab) return map;
        for (var j = 0; j < symtab.nsyms; j++) {
            var o = j * 16;
            if (o + 16 > table.length) break;
            var strx = X.rdU32(table, o);
            var ntype = table[o + 4] & 255;
            var nval = X.rdU64(table, o + 8);
            if (strx >= strtab.length) continue;
            if ((ntype & 0xE0) !== 0) continue;
            var name = bytesToCString(strtab.slice(strx, Math.min(strtab.length, strx + 4096)));
            if (!name) continue;
            if ((ntype & 0x0E) === 0 && nval === 0n) continue;
            map[name] = X.u64(nval + macho.slide);
        }
        return map;
    };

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
    host.read = function (p, n) {
        var len = Number(parseBig(n));
        if (len === 0) return [];
        if (!(len > 0) || Math.floor(len) !== len) throw new Error('invalid host read length: ' + n);
        return lara.readBytes(X.hx(p), len);
    };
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
        if (ctxPtr === undefined || ctxPtr === null) ctxPtr = 0n;
        lara.callNative('dispatch_after_f', [when, q, X.u64(ctxPtr), signedWork]);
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

    // Host memory / symbol / file helpers
    host.tryDlsym = function (name) {
        try { return host.dlsym(name); } catch (e) { return null; }
    };
    host.tryDlsymSigned = function (name) {
        try { return host.dlsymSigned(name); } catch (e) { return null; }
    };
    host.dlopen = function (path, flags) {
        return host.withString(path, function (p) {
            return host.call('dlopen', [p, flags === undefined ? 2 : Number(flags)]);
        });
    };
    host.dlclose = function (handle) { return host.call('dlclose', [X.u64(handle)]); };
    host.dlsymHandle = function (handle, name) {
        return host.withString(name, function (p) {
            return host.call('dlsym', [X.u64(handle), p]);
        });
    };
    host.stripPtr = function (v) { return X.u64(lara.stripPtr(X.hx(v))); };
    host.readPtrRaw = function (p) { return X.rdU64(host.read(p, 8), 0); };
    host.readPtr = host.readPtrRaw;
    host.writePtr = function (p, v) { host.write(p, X.wrU64(v)); };
    host.readI8 = function (p) { return X.rdS8(host.read(p, 1), 0); };
    host.readI16 = function (p) { return X.rdS16(host.read(p, 2), 0); };
    host.readI32 = function (p) { return X.rdS32(host.read(p, 4), 0); };
    host.readI64 = function (p) { return X.rdS64(host.read(p, 8), 0); };
    host.readF32 = function (p) { return X.rdF32(host.read(p, 4), 0); };
    host.readF64 = function (p) { return X.rdF64(host.read(p, 8), 0); };
    host.writeI8 = function (p, v) { host.write(p, [Number(parseBig(v) & 255n)]); };
    host.writeI16 = function (p, v) { host.write(p, X.wrU16(v)); };
    host.writeI32 = function (p, v) { host.write(p, X.wrU32(v)); };
    host.writeI64 = function (p, v) { host.write(p, X.wrU64(v)); };
    host.writeF32 = function (p, v) { host.write(p, X.wrF32(v)); };
    host.writeF64 = function (p, v) { host.write(p, X.wrF64(v)); };
    host.readPtrArray = function (ptr, count, opts) {
        opts = opts || {};
        count = capNumber(count, 0, opts.max || 4096, 'count');
        if (count <= 0) return [];
        var bytes = host.read(ptr, count * 8);
        var out = [];
        for (var i = 0; i < count; i++) out.push(X.rdU64(bytes, i * 8));
        return out;
    };
    host.readCStringArray = function (ptr, count, opts) {
        opts = opts || {};
        var ptrs = host.readPtrArray(ptr, count, opts);
        var max = opts.maxCString ? Number(opts.maxCString) : 4096;
        return ptrs.map(function (p) {
            if (p === 0n) return null;
            try { return host.readCString(p, max); } catch (e) { return null; }
        });
    };
    host.findBytes = function (start, length, needle, opts) {
        return scanWithReader(function (addr, n) { return host.read(addr, n); },
                              start, length, needle, opts);
    };
    host.scan = host.findBytes;
    host.macho = function (match) {
        var img = null;
        if (typeof match === 'number') {
            var imgs = host.images();
            img = imgs[match] || null;
        } else {
            var all = host.images();
            for (var i = 0; i < all.length; i++) {
                if (all[i].path.indexOf(String(match)) >= 0) { img = all[i]; break; }
            }
        }
        if (!img) throw new Error('host image not found: ' + match);
        var hdr = host.read(img.header, 32);
        var sizeofcmds = X.rdU32(hdr, 20);
        var cmds = sizeofcmds ? host.read(X.add(img.header, 32), sizeofcmds) : [];
        var m = X.mach.parse(bytesConcat([hdr, cmds]), img.header, { slide: img.slide });
        m.image = img;
        m.path = img.path;
        m.symbols = function (opts) {
            if (m._symMap) return m._symMap;
            m._symMap = X.mach.readSymbols(function (addr, n) { return host.read(addr, n); }, m, opts || {});
            return m._symMap;
        };
        m.findSymbol = function (name) {
            var map = m.symbols();
            return map[name] === undefined ? null : map[name];
        };
        return m;
    };

    function scanWithReader(readFn, start, length, needle, opts) {
        opts = opts || {};
        start = X.u64(start);
        length = parseBig(length);
        needle = toByteArray(needle);
        if (!needle.length) throw new Error('scan needle is empty');
        if (length <= 0n) return (opts.all || opts.count) ? [] : null;
        var chunk = capNumber(opts.chunk === undefined ? 1048576 : opts.chunk, 64, 16 * 1024 * 1024, 'chunk');
        var maxBytes = opts.maxBytes === undefined ? 64 * 1024 * 1024 : Number(opts.maxBytes);
        var total = length < BigInt(maxBytes) ? Number(length) : maxBytes;
        var overlap = needle.length - 1;
        var carry = [];
        var results = [];
        var first = null;
        var lastMatch = null;
        var limitResults = opts.maxResults ? Number(opts.maxResults)
            : ((opts.all || opts.count) ? Infinity : 1);
        var off = 0;
        while (off < total) {
            var n = Math.min(chunk, total - off);
            var buf;
            try {
                buf = readFn(X.add(start, off), n);
            } catch (e) {
                if (opts.ignoreErrors) { off += n; carry = []; continue; }
                throw e;
            }
            buf = toByteArray(buf || []);
            var all = bytesConcat([carry, buf]);
            var from = 0;
            while (true) {
                var idx = findBytes(all, needle, from);
                if (idx < 0) break;
                var abs = X.add(start, off - carry.length + idx);
                if (lastMatch !== null && abs <= lastMatch) { from = idx + 1; continue; }
                lastMatch = abs;
                if (opts.all || opts.count) {
                    results.push(abs);
                    if (results.length >= limitResults) return results;
                } else {
                    first = abs;
                    return first;
                }
                from = idx + 1;
            }
            off += n;
            carry = overlap > 0 ? all.slice(Math.max(0, all.length - overlap)) : [];
        }
        return (opts.all || opts.count) ? results : (first !== null ? first : null);
    }
    X.scanBytes = scanWithReader;

    // Host Objective-C runtime helpers
    var hobjc = {};
    hobjc.getClass = function (name) { return host.objcClass(name); };
    hobjc.classExists = function (name) { return host.objcClass(name) !== 0n; };
    hobjc.className = function (cls) {
        if (!cls) return null;
        var p = host.call('class_getName', [X.u64(cls)]);
        return p ? host.readCString(p, 512) : null;
    };
    hobjc.makeNSString = function (s) { return host.makeNSString(s); };
    hobjc.objectClass = function (obj) { return host.call('object_getClass', [X.u64(obj)]); };
    hobjc.objectClassName = function (obj) { return hobjc.className(hobjc.objectClass(obj)); };
    hobjc.superclass = function (cls) { return host.call('class_getSuperclass', [X.u64(cls)]); };
    hobjc.classChain = function (clsOrName) {
        var c = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var out = [];
        for (var i = 0; i < 64 && c; i++) {
            out.push({ cls: c, name: hobjc.className(c) });
            c = hobjc.superclass(c);
        }
        return out;
    };
    hobjc.responds = function (obj, selName) {
        var s = typeof selName === 'string' ? host.sel(selName) : X.u64(selName);
        return host.msgSend(X.u64(obj), 'respondsToSelector:', [s]) !== 0n;
    };
    hobjc.methods = function (clsOrName) {
        var c = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var countPtr = host.alloc(8);
        var arr = 0n;
        var out = [];
        try {
            host.writeU32(countPtr, 0);
            arr = host.call('class_copyMethodList', [c, countPtr]);
            var count = host.readU32(countPtr);
            for (var i = 0; i < count; i++) {
                var m = host.readU64(X.add(arr, i * 8));
                if (!m) continue;
                var sel = host.call('method_getName', [m]);
                var np = sel ? host.call('sel_getName', [sel]) : 0n;
                var ep = host.call('method_getTypeEncoding', [m]);
                out.push({
                    method: m,
                    sel: sel,
                    name: np ? host.readCString(np, 1024) : '',
                    imp: host.call('method_getImplementation', [m]),
                    encoding: ep ? host.readCString(ep, 4096) : ''
                });
            }
        } finally {
            if (arr) { try { host.call('free', [arr]); } catch (e) {} }
            try { host.free(countPtr); } catch (e) {}
        }
        return out;
    };
    hobjc.classMethods = function (clsOrName) {
        var c = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        return hobjc.methods(hobjc.objectClass(c));
    };
    hobjc.properties = function (clsOrName) {
        var c = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var countPtr = host.alloc(8);
        var arr = 0n;
        var out = [];
        try {
            host.writeU32(countPtr, 0);
            arr = host.call('class_copyPropertyList', [c, countPtr]);
            var count = host.readU32(countPtr);
            for (var i = 0; i < count; i++) {
                var prop = host.readU64(X.add(arr, i * 8));
                if (!prop) continue;
                var np = host.call('property_getName', [prop]);
                var ap = host.call('property_getAttributes', [prop]);
                out.push({ property: prop,
                           name: np ? host.readCString(np, 512) : '',
                           attributes: ap ? host.readCString(ap, 2048) : '' });
            }
        } finally {
            if (arr) { try { host.call('free', [arr]); } catch (e) {} }
            try { host.free(countPtr); } catch (e) {}
        }
        return out;
    };
    hobjc.ivars = function (clsOrName) {
        var c = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var countPtr = host.alloc(8);
        var arr = 0n;
        var out = [];
        try {
            host.writeU32(countPtr, 0);
            arr = host.call('class_copyIvarList', [c, countPtr]);
            var count = host.readU32(countPtr);
            for (var i = 0; i < count; i++) {
                var iv = host.readU64(X.add(arr, i * 8));
                if (!iv) continue;
                var np = host.call('ivar_getName', [iv]);
                var tp = host.call('ivar_getTypeEncoding', [iv]);
                out.push({
                    ivar: iv,
                    name: np ? host.readCString(np, 512) : '',
                    type: tp ? host.readCString(tp, 512) : '',
                    offset: host.call('ivar_getOffset', [iv])
                });
            }
        } finally {
            if (arr) { try { host.call('free', [arr]); } catch (e) {} }
            try { host.free(countPtr); } catch (e) {}
        }
        return out;
    };
    hobjc.classes = function (filter, opts) {
        opts = opts || {};
        var count = Number(host.call('objc_getClassList', [0, 0]));
        if (count <= 0) return [];
        if (count > (opts.maxClasses || 200000)) throw new Error('too many Objective-C classes: ' + count);
        var buf = host.alloc(count * 8);
        try {
            var actual = Number(host.call('objc_getClassList', [buf, count]));
            var out = [];
            var re = filter instanceof RegExp ? filter : null;
            for (var i = 0; i < actual; i++) {
                var c = host.readU64(X.add(buf, i * 8));
                if (!c) continue;
                var name = hobjc.className(c);
                if (!name) continue;
                if (re) { if (!re.test(name)) continue; }
                else if (filter !== undefined && filter !== null && filter !== '' &&
                         name.indexOf(String(filter)) < 0) continue;
                out.push({ cls: c, name: name });
            }
            return out;
        } finally { try { host.free(buf); } catch (e) {} }
    };
    hobjc.findMethod = function (clsOrName, selector, isClass) {
        var cls = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var c = isClass ? hobjc.objectClass(cls) : cls;
        for (var depth = 0; depth < 64 && c; depth++) {
            var ms = hobjc.methods(c);
            for (var i = 0; i < ms.length; i++) {
                if (ms[i].name === selector) {
                    ms[i].owner = c;
                    ms[i].depth = depth;
                    ms[i].isClass = !!isClass;
                    return ms[i];
                }
            }
            c = hobjc.superclass(c);
        }
        return null;
    };
    hobjc.methodImp = function (clsOrName, selector, isClass) {
        var m = hobjc.findMethod(clsOrName, selector, isClass);
        return m ? m.imp : null;
    };
    hobjc.ivar = function (clsOrName, name) {
        var cls = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var iv = host.withString(name, function (p) {
            return host.call('class_getInstanceVariable', [cls, p]);
        });
        if (!iv) return null;
        var np = host.call('ivar_getName', [iv]);
        var tp = host.call('ivar_getTypeEncoding', [iv]);
        return { ivar: iv, name: np ? host.readCString(np, 512) : name,
                 type: tp ? host.readCString(tp, 512) : '',
                 offset: host.call('ivar_getOffset', [iv]) };
    };
    hobjc.getIvar = function (obj, clsOrName, ivarName, opts) {
        obj = X.u64(obj);
        var info = hobjc.ivar(clsOrName, ivarName);
        if (!info) throw new Error('ivar not found: ' + clsOrName + ' . ' + ivarName);
        var desc = codec.parseType(info.type);
        var size = desc.size || 8;
        if (size > 4096) throw new Error('ivar too large: ' + size);
        var addr = X.add(obj, info.offset);
        var bytes = host.read(addr, size);
        return { name: info.name, type: info.type, offset: info.offset,
                 address: addr, bytes: bytes, value: codec.decode(desc, bytes, 0, opts) };
    };
    hobjc.setIvar = function (obj, clsOrName, ivarName, value, opts) {
        obj = X.u64(obj);
        var info = hobjc.ivar(clsOrName, ivarName);
        if (!info) throw new Error('ivar not found: ' + clsOrName + ' . ' + ivarName);
        var desc = codec.parseType(info.type);
        var ctx = {
            makeNSString: function (s) { return host.makeNSString(s); },
            allocCString: function (s) { return host.allocString(s); },
            temps: []
        };
        var prepared = codec.prepareValue(desc, value, ctx, 0);
        var bytes = codec.encode(desc, prepared, opts);
        host.write(X.add(obj, info.offset), bytes);
        for (var i = 0; i < ctx.temps.length; i++) {
            try { host.free(ctx.temps[i]); } catch (e) {}
        }
        return { name: info.name, type: info.type, offset: info.offset,
                 address: X.add(obj, info.offset), written: bytes.length };
    };
    hobjc.makeNSData = function (bytes) {
        bytes = toByteArray(bytes);
        var buf = host.allocBytes(bytes);
        try {
            var cls = hobjc.getClass('NSData');
            return host.msgSend(cls, 'dataWithBytes:length:', [buf, bytes.length]);
        } finally { try { host.free(buf); } catch (e) {} }
    };
    hobjc.readNSData = function (nsdata, opts) {
        opts = opts || {};
        if (!nsdata) return [];
        var len = Number(host.msgSend(nsdata, 'length', []));
        var max = opts.maxBytes ? Number(opts.maxBytes) : 16 * 1024 * 1024;
        if (len > max) throw new Error('NSData exceeds cap: ' + len);
        if (len <= 0) return [];
        var p = host.msgSend(nsdata, 'bytes', []);
        return p ? host.read(p, len) : [];
    };
    hobjc.description = function (obj, max) {
        if (!obj) return null;
        var desc = host.msgSend(obj, 'description', []);
        return desc ? host.nsString(desc) : null;
    };
    hobjc.makeNSArray = function (ptrs) {
        var arr = host.msgSend(hobjc.getClass('NSMutableArray'), 'array', []);
        for (var i = 0; i < ptrs.length; i++) host.msgSend(arr, 'addObject:', [X.u64(ptrs[i])]);
        return arr;
    };
    hobjc.setMethodImplementation = function (clsOrName, selector, replacementImp, opts) {
        opts = opts || {};
        var cls = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var isClass = !!opts.isClass;
        var found = hobjc.findMethod(cls, selector, isClass);
        if (!found) throw new Error('method not found: ' + selector);
        var oldImp = found.imp;
        var sel = typeof selector === 'string' ? host.sel(selector) : X.u64(selector);
        var owner = isClass ? hobjc.objectClass(found.owner) : found.owner;
        var method = isClass
            ? host.call('class_getClassMethod', [cls, sel])
            : host.call('class_getInstanceMethod', [cls, sel]);
        var prev = host.call('method_setImplementation', [method, X.u64(replacementImp)]);
        var handle = {
            ok: true, cls: cls, selector: selector, method: method,
            original: oldImp, replacement: X.u64(replacementImp), previous: prev,
            restore: function () {
                return host.call('method_setImplementation', [method, oldImp]);
            }
        };
        return handle;
    };
    hobjc.swizzle = hobjc.setMethodImplementation;
    hobjc.exchangeImplementations = function (clsOrName, selA, selB, opts) {
        opts = opts || {};
        var cls = typeof clsOrName === 'string' ? hobjc.getClass(clsOrName) : X.u64(clsOrName);
        var isClass = !!opts.isClass;
        var sa = typeof selA === 'string' ? host.sel(selA) : X.u64(selA);
        var sb = typeof selB === 'string' ? host.sel(selB) : X.u64(selB);
        var ma = isClass ? host.call('class_getClassMethod', [cls, sa]) : host.call('class_getInstanceMethod', [cls, sa]);
        var mb = isClass ? host.call('class_getClassMethod', [cls, sb]) : host.call('class_getInstanceMethod', [cls, sb]);
        if (!ma || !mb) throw new Error('method not found for exchange');
        host.call('method_exchangeImplementations', [ma, mb]);
        return { ok: true, restore: function () { host.call('method_exchangeImplementations', [ma, mb]); } };
    };
    host.objc = hobjc;

    // CoreFoundation preferences helpers (best-effort; see docs for device testing)
    var hcf = {};
    hcf.string = function (s) {
        return host.withString(s, function (p) {
            return host.call('CFStringCreateWithCString', [0, p, 0x08000100]);
        });
    };
    hcf.stringValue = function (cfstr, maxBytes) {
        if (!cfstr) return null;
        var len = Number(host.call('CFStringGetLength', [X.u64(cfstr)]));
        var max = maxBytes ? Number(maxBytes) : Math.min(1024 * 1024, len * 4 + 16);
        var buf = host.alloc(max);
        try {
            var ok = host.call('CFStringGetCString', [X.u64(cfstr), buf, max, 0x08000100]);
            if (!Number(ok)) return null;
            return host.readCString(buf, max);
        } finally { try { host.free(buf); } catch (e) {} }
    };
    hcf.boolean = function (v) {
        var sym = v ? 'kCFBooleanTrue' : 'kCFBooleanFalse';
        var addr = host.dlsym(sym);
        return host.readPtr(addr);
    };
    hcf.number = function (v) {
        var buf = host.alloc(8);
        try {
            host.writeI64(buf, Math.trunc(Number(v)));
            return host.call('CFNumberCreate', [0, 4, buf]);
        } finally { try { host.free(buf); } catch (e) {} }
    };
    hcf.release = function (ref) {
        if (ref) { try { host.call('CFRelease', [X.u64(ref)]); } catch (e) {} }
    };
    hcf.typeName = function (ref) {
        if (!ref) return 'null';
        try {
            var tid = host.call('CFGetTypeID', [X.u64(ref)]);
            var tests = [
                ['boolean', 'CFBooleanGetTypeID'], ['number', 'CFNumberGetTypeID'],
                ['string', 'CFStringGetTypeID'], ['data', 'CFDataGetTypeID'],
                ['array', 'CFArrayGetTypeID'], ['dictionary', 'CFDictionaryGetTypeID'],
                ['date', 'CFDateGetTypeID']
            ];
            for (var i = 0; i < tests.length; i++) {
                try {
                    if (tid === host.call(tests[i][1], [])) return tests[i][0];
                } catch (e) {}
            }
        } catch (e) {}
        return 'other';
    };
    hcf.description = function (ref) {
        if (!ref) return null;
        var d = host.call('CFCopyDescription', [X.u64(ref)]);
        if (!d) return null;
        try { return hcf.stringValue(d, 65536); }
        finally { hcf.release(d); }
    };
    hcf.toJSValue = function (ref, opts) {
        if (!ref) return null;
        opts = opts || {};
        var kind = hcf.typeName(ref);
        if (kind === 'boolean') return { kind: kind, value: Number(host.call('CFBooleanGetValue', [X.u64(ref)])) !== 0 };
        if (kind === 'number') {
            var buf = host.alloc(8);
            try {
                var ok = host.call('CFNumberGetValue', [X.u64(ref), 4, buf]);
                if (!Number(ok)) return { kind: kind, value: null };
                return { kind: kind, value: host.readI64(buf) };
            } finally { try { host.free(buf); } catch (e) {} }
        }
        if (kind === 'string') return { kind: kind, value: hcf.stringValue(ref, opts.maxBytes) };
        if (kind === 'data') {
            var len = Number(host.call('CFDataGetLength', [X.u64(ref)]));
            var max = opts.maxBytes ? Number(opts.maxBytes) : 16 * 1024 * 1024;
            if (len > max) throw new Error('CFData exceeds cap: ' + len);
            var p = host.call('CFDataGetBytePtr', [X.u64(ref)]);
            return { kind: kind, length: len, value: (len > 0 && p) ? host.read(p, len) : [] };
        }
        return { kind: kind, value: hcf.description(ref) };
    };
    hcf.get = function (domain, key, opts) {
        opts = opts || {};
        var d = hcf.string(domain), k = hcf.string(key);
        try {
            var ref = host.call('CFPreferencesCopyAppValue', [k, d]);
            if (!ref) return null;
            try { return hcf.toJSValue(ref, opts); }
            finally { hcf.release(ref); }
        } finally { hcf.release(d); hcf.release(k); }
    };
    hcf.set = function (domain, key, value) {
        var d = hcf.string(domain), k = hcf.string(key);
        var val = 0n;
        try {
            if (value === null || value === undefined) val = 0n;
            else if (typeof value === 'boolean') val = hcf.boolean(value);
            else if (typeof value === 'number') val = hcf.number(value);
            else if (typeof value === 'string') val = hcf.string(value);
            else throw new Error('cfprefSet supports bool/number/string/null only');
            host.call('CFPreferencesSetAppValue', [k, val, d]);
            var synced = host.call('CFPreferencesAppSynchronize', [d]);
            return Number(synced) !== 0;
        } finally {
            if (typeof value === 'number' || typeof value === 'string') hcf.release(val);
            hcf.release(d); hcf.release(k);
        }
    };
    hcf.remove = function (domain, key) { return hcf.set(domain, key, null); };
    host.cf = hcf;
    host.cfprefGet = hcf.get;
    host.cfprefSet = hcf.set;
    host.cfprefRemove = hcf.remove;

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
    // Kernel convenience / typed helpers
    kernel.kbase = kernel.base;
    kernel.kslide = kernel.slide;
    kernel.kaddr = kernel.addr;
    kernel.readU64 = kernel.read64Raw;
    kernel.readU32 = kernel.read32;
    kernel.readU16 = kernel.read16;
    kernel.readU8 = kernel.read8;
    kernel.readBuf = kernel.read;
    kernel.writeBytes = kernel.write;
    kernel.writeBuf = kernel.write;
    kernel.read64 = kernel.read64Raw;
    kernel.write64Raw = kernel.write64;
    kernel.readI8 = function (a) { var v = Number(kernel.read8(a)); return v >= 128 ? v - 256 : v; };
    kernel.readI16 = function (a) { var v = Number(kernel.read16(a) & 0xffffn); return v >= 0x8000 ? v - 0x10000 : v; };
    kernel.readI32 = function (a) { var v = Number(kernel.read32(a) & 0xffffffffn); return v >= 0x80000000 ? v - 0x100000000 : v; };
    kernel.readI64 = function (a) { return X.i64(kernel.read64Raw(a)); };
    kernel.readU8N = function (a) { return Number(kernel.read8(a)); };
    kernel.readU16N = function (a) { return Number(kernel.read16(a) & 0xffffn); };
    kernel.readU32N = function (a) { return Number(kernel.read32(a) & 0xffffffffn); };
    kernel.readFloat32 = function (a) { return X.rdF32(kernel.read(a, 4), 0); };
    kernel.readFloat64 = function (a) { return X.rdF64(kernel.read(a, 8), 0); };
    kernel.writeI8 = kernel.write8;
    kernel.writeI16 = kernel.write16;
    kernel.writeI32 = kernel.write32;
    kernel.writeI64 = kernel.write64;
    kernel.writeFloat32 = function (a, v) { kernel.write(a, X.wrF32(v)); };
    kernel.writeFloat64 = function (a, v) { kernel.write(a, X.wrF64(v)); };
    kernel.stripPtr = function (v) { return X.u64(lara.stripPtr(X.hx(v))); };
    kernel.isKernelPtr = function (v) {
        v = parseBig(v) & MASK64;
        return v !== 0n && (v >> 48n) === 0xffffn && v !== MASK64;
    };
    kernel.cstring = kernel.readCString;
    kernel.readString = function (a, max) {
        var bytes = kernel.read(a, max === undefined ? 256 : Number(max));
        return bytesToCString(bytes);
    };
    kernel.readArray = function (addr, count, type, opts) {
        opts = opts || {};
        count = capNumber(count, 0, opts.max || 16384, 'count');
        type = type || 'u64';
        var out = [];
        if (!count) return out;
        var width = { u8: 1, i8: 1, u16: 2, i16: 2, u32: 4, i32: 4, u64: 8, i64: 8,
                      ptr: 8, ptrRaw: 8, f32: 4, f64: 8 }[type];
        if (!width) throw new Error('unsupported array element type: ' + type);
        var bytes = kernel.read(addr, count * width);
        for (var i = 0; i < count; i++) {
            var o = i * width;
            switch (type) {
            case 'u8': out.push(X.rdU8(bytes, o)); break;
            case 'i8': out.push(X.rdS8(bytes, o)); break;
            case 'u16': out.push(X.rdU16(bytes, o)); break;
            case 'i16': out.push(X.rdS16(bytes, o)); break;
            case 'u32': out.push(X.rdU32(bytes, o)); break;
            case 'i32': out.push(X.rdS32(bytes, o)); break;
            case 'u64': out.push(X.rdU64(bytes, o)); break;
            case 'i64': out.push(X.i64(X.rdU64(bytes, o))); break;
            case 'f32': out.push(X.rdF32(bytes, o)); break;
            case 'f64': out.push(X.rdF64(bytes, o)); break;
            case 'ptrRaw': out.push(X.rdU64(bytes, o)); break;
            case 'ptr': out.push(X.u64(lara.stripPtr(X.hx(X.rdU64(bytes, o))))); break;
            }
        }
        return out;
    };
    kernel.readPtrArray = function (addr, count, opts) {
        return kernel.readArray(addr, count, 'ptr', opts);
    };
    kernel.readCStringArray = function (addr, count, opts) {
        opts = opts || {};
        var ptrs = kernel.readPtrArray(addr, count, opts);
        var max = opts.maxCString === undefined ? 1024 : Number(opts.maxCString);
        return ptrs.map(function (p) {
            if (!p) return null;
            try { return kernel.readCString(p, max); } catch (e) { return null; }
        });
    };
    var kernelStructLayouts = {
        u8: { size: 1, align: 1 }, i8: { size: 1, align: 1 },
        u16: { size: 2, align: 2 }, i16: { size: 2, align: 2 },
        u32: { size: 4, align: 4 }, i32: { size: 4, align: 4 },
        u64: { size: 8, align: 8 }, i64: { size: 8, align: 8 },
        f32: { size: 4, align: 4 }, f64: { size: 8, align: 8 },
        ptr: { size: 8, align: 8 }, pointer: { size: 8, align: 8 },
        ptrRaw: { size: 8, align: 8 }
    };
    function kernelReadStructScalar(type, a) {
        switch (type) {
        case 'ptr': case 'pointer': return kernel.readPtr(a);
        case 'ptrRaw': return kernel.read64Raw(a);
        case 'u8': return Number(kernel.read8(a));
        case 'i8': return kernel.readI8(a);
        case 'u16': return Number(kernel.read16(a) & 0xffffn);
        case 'i16': return kernel.readI16(a);
        case 'u32': return Number(kernel.read32(a) & 0xffffffffn);
        case 'i32': return kernel.readI32(a);
        case 'u64': return kernel.read64Raw(a);
        case 'i64': return X.i64(kernel.read64Raw(a));
        case 'f32': return kernel.readFloat32(a);
        case 'f64': return kernel.readFloat64(a);
        }
        throw new Error('unsupported struct field type: ' + type);
    }
    kernel.readStruct = function (addr, layout) {
        if (!layout || typeof layout.length !== 'number') throw new Error('layout must be an array');
        var cur = X.u64(addr);
        var out = {};
        for (var i = 0; i < layout.length; i++) {
            var item = layout[i];
            if (!item) continue;
            var name, type, count, alignOverride;
            if (typeof item === 'string') { name = 'f' + i; type = item; }
            else if (Array.isArray(item)) { name = item[0]; type = item[1]; count = item[2]; }
            else { name = item.name; type = item.type; count = item.count; alignOverride = item.align; }
            if (!name) throw new Error('struct field missing name at index ' + i);
            var consumed = 0;
            if (type === 'pad') {
                consumed = capNumber(count === undefined ? 1 : count, 0, 16 * 1024 * 1024, 'pad');
            } else if (type === 'bytes' || type === 'raw') {
                consumed = capNumber(count === undefined ? 1 : count, 0, 16 * 1024 * 1024, 'byte count');
                out[name] = consumed ? kernel.read(cur, consumed) : [];
            } else if (type === 'cstr') {
                consumed = capNumber(count === undefined ? 256 : count, 1, 1048576, 'cstr max');
                out[name] = kernel.readString(cur, consumed);
            } else {
                var info = kernelStructLayouts[type];
                if (!info) throw new Error('unsupported struct field type: ' + type);
                var align = info.align;
                if (alignOverride !== undefined) {
                    align = capNumber(alignOverride, 1, 4096, 'align');
                }
                if (align > 1) {
                    var rem = Number(cur % BigInt(align));
                    if (rem !== 0) cur = X.add(cur, align - rem);
                }
                var reps = count === undefined ? 1 : capNumber(count, 0, 4096, 'count');
                if (reps === 0) {
                    out[name] = [];
                    consumed = 0;
                } else if (reps === 1) {
                    out[name] = kernelReadStructScalar(type, cur);
                    consumed = info.size;
                } else {
                    var arr = [];
                    for (var r = 0; r < reps; r++) {
                        arr.push(kernelReadStructScalar(type, X.add(cur, r * info.size)));
                    }
                    out[name] = arr;
                    consumed = info.size * reps;
                }
            }
            cur = X.add(cur, consumed);
        }
        return out;
    };
    kernel.struct = kernel.readStruct;
    kernel.ptrChain = function (base, offsets) {
        var cur = X.u64(base);
        if (!offsets || !offsets.length) return cur;
        for (var i = 0; i < offsets.length; i++) {
            if (!cur) return 0n;
            cur = kernel.readPtr(X.add(cur, offsets[i]));
        }
        return cur;
    };
    kernel.readPtrChain = kernel.ptrChain;
    kernel.processes = function (search) {
        var list = lara.procList(search === undefined ? '' : String(search));
        return list.map(function (p) {
            return { pid: p.pid, uid: p.uid, gid: p.gid, name: p.name,
                     kaddr: X.u64(lara.stripPtr(p.kaddr)),
                     proc: X.u64(lara.stripPtr(p.kaddr)), task: null, vmMap: null };
        });
    };
    kernel.procByName = kernel.procForName;
    kernel.procByPid = kernel.procForPid;
    kernel.listProcesses = kernel.processes;
    kernel.procInfo = function (nameOrPid) {
        var entry = null;
        var list = lara.procList(typeof nameOrPid === 'number' ? '' : String(nameOrPid));
        for (var i = 0; i < list.length; i++) {
            if (typeof nameOrPid === 'number' ? list[i].pid === nameOrPid : list[i].name === String(nameOrPid)) {
                entry = list[i]; break;
            }
        }
        if (!entry) return null;
        var proc = X.u64(lara.stripPtr(entry.kaddr));
        var info = { pid: entry.pid, uid: entry.uid, gid: entry.gid, name: entry.name,
                     proc: proc, kaddr: proc, procRo: 0n, task: 0n, vmMap: 0n, textBase: 0n };
        try {
            info.procRo = kernel.readPtr(X.add(proc, 0x18));
            info.task = kernel.readPtr(X.add(info.procRo, 0x8));
            info.vmMap = kernel.readPtr(X.add(info.task, 0x28));
            var first = kernel.vmFirstEntry(info.vmMap);
            if (first) info.textBase = kernel.read64Raw(X.add(first, 0x10));
        } catch (e) { info.error = String(e); }
        return info;
    };
    kernel.taskThreads = function (task, opts) {
        opts = opts || {};
        task = X.u64(task);
        if (!task) return [];
        var taskOff = opts.taskThreadsOffset !== undefined ? Number(opts.taskThreadsOffset)
            : (opts.taskThreadsNext !== undefined ? Number(opts.taskThreadsNext) : 0x50);
        var threadOff = opts.threadNextOffset !== undefined ? Number(opts.threadNextOffset)
            : (opts.threadNext !== undefined ? Number(opts.threadNext) : 0x408);
        var max = capNumber(opts.max === undefined ? 256 : opts.max, 1, 4096, 'max');
        var head = X.add(task, taskOff);
        var first = kernel.readPtr(head);
        if (!first || first === head) return [];
        var out = [];
        var seen = {};
        var scan = first;
        for (var i = 0; i < max; i++) {
            var key = X.hx(scan);
            if (seen[key]) break;
            seen[key] = true;
            out.push(scan);
            var next = kernel.readPtr(X.add(scan, threadOff));
            if (!next || next === scan || next === head) break;
            scan = next;
        }
        return out;
    };
    kernel.threadList = kernel.taskThreads;
    kernel.vmMapRegions = function (vmMap, opts) {
        opts = opts || {};
        vmMap = X.u64(vmMap);
        var max = capNumber(opts.max === undefined ? 512 : opts.max, 1, 8192, 'max');
        var out = [];
        if (!vmMap) return out;
        var entry = kernel.vmFirstEntry(vmMap);
        var seen = {};
        for (var i = 0; i < max && entry; i++) {
            var key = X.hx(entry);
            if (seen[key]) break;
            seen[key] = true;
            var next = 0n, start = 0n, end = 0n, objectRaw = 0n, flags = 0n;
            try {
                next = kernel.readPtr(X.add(entry, 0x08));
                start = kernel.read64Raw(X.add(entry, 0x10));
                end = kernel.read64Raw(X.add(entry, 0x18));
                objectRaw = kernel.read64Raw(X.add(entry, 0x28));
                flags = kernel.read64Raw(X.add(entry, 0x38));
            } catch (e) {
                out.push({ entry: entry, error: String(e) });
                break;
            }
            out.push({
                entry: entry, next: next, start: start, end: end,
                size: end > start ? end - start : 0n,
                objectRaw: objectRaw, object: objectRaw & ~3n,
                objectTag: Number(objectRaw & 3n), flags: flags,
                protBits: Number(flags & 7n)
            });
            if (!next || next === entry) break;
            entry = next;
        }
        return out;
    };
    kernel.taskRegions = function (task, opts) {
        return kernel.vmMapRegions(kernel.taskVmMap(task), opts);
    };
    kernel.processRegions = function (nameOrPid, opts) {
        var info = kernel.procInfo(nameOrPid);
        if (!info || !info.vmMap) return [];
        return kernel.vmMapRegions(info.vmMap, opts);
    };
    kernel.findBytes = function (start, length, needle, opts) {
        opts = opts || {};
        var scanOpts = {
            chunk: opts.chunk,
            maxBytes: opts.maxBytes,
            maxResults: opts.maxResults,
            all: opts.all || !!opts.count
        };
        if (typeof opts.count === 'number' && !opts.maxResults) scanOpts.maxResults = opts.count;
        var found = scanWithReader(function (a, n) { return kernel.read(a, n); },
                                   start, length, needle, scanOpts);
        if (opts.count || opts.all) {
            var arr = Array.isArray(found) ? found : [];
            if (opts.results) {
                for (var i = 0; i < arr.length; i++) opts.results.push(arr[i]);
                return opts.results;
            }
            return arr;
        }
        return found;
    };
    kernel.findBytesAll = function (start, length, needle, opts) {
        opts = opts || {};
        opts.all = true;
        return kernel.findBytes(start, length, needle, opts);
    };
    kernel.scan = kernel.findBytes;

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
        SpringBoard: {
            special: 'SpringBoard'
        },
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

    // Copy memory out through target memcpy into a malloc'd scratch buffer.
    // This avoids remote_read faults on shared-cache pages (code/const strings).
    rc.copyOut = function (process, ptr, n, opts) {
        opts = opts || {};
        n = capNumber(n, 0, opts.max === undefined ? 67108864 : opts.max, 'size');
        if (!n) return [];
        var buf = rc.alloc(process, n);
        try {
            rc.callSymbol(process, 'memcpy', [buf, X.u64(ptr), n]);
            return rc.readBytes(process, buf, n);
        } finally { try { rc.free(process, buf); } catch (e) {} }
    };
    rc.cstr = function (process, p, max) {
        p = X.u64(p);
        if (p === 0n) return null;
        var len = rc.callSymbol(process, 'strlen', [p]);
        if (len > 1048576n) throw new Error('cstring too long: ' + len.toString());
        var n = Number(len) + 1;
        if (max !== undefined) n = Math.min(n, capNumber(max, 1, 1048576, 'max'));
        return bytesToCString(rc.copyOut(process, p, n, { max: 1048576 }));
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
            // POSIX open() returns int; sign-extend the low 32 bits explicitly
            // because arm64 does not guarantee sign extension in the upper bits.
            var openRet = X.u64(rc.callSymbol(process, 'open', [pstr, 0, 0]));
            var openLo = openRet & 0xffffffffn;
            fd = openLo >= 0x80000000n ? openLo - 0x100000000n : openLo;
            if (fd < 0n) throw new Error('target open failed: ' + fd.toString());
            buf = rc.alloc(process, chunk);
            var off = offset, left = length;
            while (left > 0n) {
                var want = left < BigInt(chunk) ? Number(left) : chunk;
                var n = X.i64(rc.callSymbol(process, 'pread', [fd, buf, want, off]));
                if (n <= 0n) break;
                parts.push(rc.readBytes(process, buf, Number(n)));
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
    rc.fileReadText = function (process, path, max) {
        return lara.rc.readFile(String(process), String(path), max === undefined ? 16777216 : Number(max));
    };
    rc.fileReadBytes = function (process, path, max) {
        return toByteArray(lara.rc.readBytesFile(String(process), String(path),
            max === undefined ? 16777216 : Number(max)));
    };
    rc.fileWriteBase64 = function (process, path, b64) {
        return lara.rc.writeBase64(String(process), String(path), String(b64));
    };
    rc.fileWriteText = function (process, path, text, opts) {
        opts = opts || {};
        var exists = false;
        try { exists = rc.fileExists(process, path); } catch (e) {}
        if (exists && !opts.force) {
            throw new Error('refusing to overwrite target file ' + path + ' (pass {force:true})');
        }
        return lara.rc.writeFile(String(process), String(path), String(text));
    };
    rc.fileWriteBytes = function (process, path, bytes, opts) {
        opts = opts || {};
        var exists = false;
        try { exists = rc.fileExists(process, path); } catch (e) {}
        if (exists && !opts.force) {
            throw new Error('refusing to overwrite target file ' + path + ' (pass {force:true})');
        }
        return lara.rc.writeFileBytes(String(process), String(path), toByteArray(bytes));
    };
    rc.fileDelete = function (process, path, opts) {
        opts = opts || {};
        if (!opts.force) throw new Error('refusing to delete target file ' + path + ' (pass {force:true})');
        var backupPath = null;
        if (opts.backup !== false) {
            try {
                if (rc.fileExists(process, path) && X.fs && X.fs.rcBackup) {
                    backupPath = X.fs.rcBackup(process, path);
                }
            } catch (e) {
                if (!opts.ignoreBackup) throw new Error('backup before target delete failed: ' + e);
            }
        }
        var r = lara.rc.delete(String(process), String(path));
        if (r && typeof r === 'object' && opts.backup !== false) r.backup = backupPath;
        return r;
    };
    rc.fileMkdir = function (process, path) {
        return lara.rc.mkdir(String(process), String(path));
    };
    rc.fileStat = function (process, path) {
        var exists = false;
        try { exists = rc.fileExists(process, path); } catch (e) {}
        if (!exists) return { exists: false, path: String(path), size: null };
        var size = null;
        try { size = rc.fileSize(process, path); } catch (e) {}
        return { exists: true, path: String(path), size: size };
    };

    rc.readTyped = function (process, ptr, typeEncoding, opts) {
        var desc = codec.parseType(typeEncoding);
        var size = desc.size || 8;
        if (size <= 0 || size > 4096) throw new Error('unsupported type size: ' + typeEncoding);
        var bytes = rc.copyOut(process, ptr, size, { max: 4096 });
        return { type: String(typeEncoding), size: size, bytes: bytes,
                 value: codec.decode(desc, bytes, 0, opts || {}) };
    };
    rc.writeTyped = function (process, ptr, typeEncoding, value, opts) {
        var desc = codec.parseType(typeEncoding);
        var ctx = robjc && robjc._valueCtx ? robjc._valueCtx(process) : null;
        try {
            var prepared = ctx ? codec.prepareValue(desc, value, ctx, 0) : value;
            var bytes = codec.encode(desc, prepared, opts || {});
            rc.writeBytes(process, ptr, bytes);
            return { type: String(typeEncoding), written: bytes.length, bytes: bytes };
        } finally {
            if (ctx) for (var i = 0; i < ctx.temps.length; i++) {
                try { rc.free(process, ctx.temps[i]); } catch (e) {}
            }
        }
    };
    rc.readI8 = function (process, p) { return X.rdS8(rc.readBytes(process, p, 1), 0); };
    rc.readI16 = function (process, p) { return X.rdS16(rc.readBytes(process, p, 2), 0); };
    rc.readI32 = function (process, p) { return X.rdS32(rc.readBytes(process, p, 4), 0); };
    rc.readI64 = function (process, p) { return X.rdS64(rc.readBytes(process, p, 8), 0); };
    rc.readFloat32 = function (process, p) { return X.rdF32(rc.readBytes(process, p, 4), 0); };
    rc.readFloat64 = function (process, p) { return X.rdF64(rc.readBytes(process, p, 8), 0); };
    rc.writeI8 = function (process, p, v) { rc.writeBytes(process, p, [Number(parseBig(v) & 255n)]); };
    rc.writeI16 = function (process, p, v) { rc.writeBytes(process, p, X.wrU16(v)); };
    rc.writeI32 = function (process, p, v) { rc.writeBytes(process, p, X.wrU32(v)); };
    rc.writeI64 = function (process, p, v) { rc.writeBytes(process, p, X.wrU64(v)); };
    rc.writeFloat32 = function (process, p, v) { rc.writeBytes(process, p, X.wrF32(v)); };
    rc.writeFloat64 = function (process, p, v) { rc.writeBytes(process, p, X.wrF64(v)); };
    rc.writePtr = function (process, p, v) { rc.writeBytes(process, p, X.wrU64(v)); };
    rc.readU64Array = function (process, ptr, count, opts) {
        opts = opts || {};
        count = capNumber(count, 0, opts.max || 4096, 'count');
        if (!count) return [];
        var bytes = rc.copyOut(process, ptr, count * 8, { max: 32768 });
        var out = [];
        for (var i = 0; i < count; i++) out.push(X.rdU64(bytes, i * 8));
        return out;
    };
    rc.readPtrArrayRaw = rc.readU64Array;
    rc.readPtrArray = function (process, ptr, count, opts) {
        opts = opts || {};
        var arr = rc.readU64Array(process, ptr, count, opts);
        return arr.map(function (v) { return opts.strip ? rc.strip(v) : v; });
    };
    rc.readCString = rc.cstr;
    rc.cstring = rc.cstr;
    rc.readCopied = rc.copyOut;

    rc.originalThreadFlagAddr = function () { return kernel.ownFlagAddr(); };
    rc.originalThreadFlag = function () {
        var a = kernel.ownFlagAddr();
        var b = lara.readBytes(X.hx(a), 4);
        return { addr: a, enabled: !!(b[0] | b[1] | b[2] | b[3]), bytes: b };
    };
    rc.setOriginalThreadFlag = function (enabled) {
        var a = kernel.ownFlagAddr();
        lara.writeBytes(X.hx(a), enabled ? [1, 0, 0, 0] : [0, 0, 0, 0]);
        return { addr: a, enabled: !!enabled };
    };
    rc.withOriginalThread = function (fn) {
        var a = kernel.ownFlagAddr();
        var saved = lara.readBytes(X.hx(a), 4);
        try {
            lara.writeBytes(X.hx(a), [1, 0, 0, 0]);
            return fn(a);
        } finally {
            try { lara.writeBytes(X.hx(a), saved); } catch (e) {}
        }
    };

    // Process lifecycle / attach helpers
    rc.processExists = function (name) {
        try { return !!lara.procExists(String(name)); } catch (e) { return false; }
    };
    rc.waitForProcess = function (name, opts) {
        opts = opts || {};
        var timeout = opts.timeoutMs === undefined ? 5000 : Number(opts.timeoutMs);
        var interval = opts.intervalMs === undefined ? 100 : Number(opts.intervalMs);
        var start = Date.now();
        while (Date.now() - start <= timeout) {
            if (rc.processExists(name)) return true;
            try { lara.sleep(interval); } catch (e) {}
        }
        return rc.processExists(name);
    };
    rc.ensureProcess = function (name, opts) {
        opts = opts || {};
        if (rc.processExists(name)) return true;
        var preset = rc.presets[name] || {};
        var notify = opts.notify !== undefined ? opts.notify : preset.notify;
        if (typeof notify === 'string') notify = [notify];
        if (notify && notify.length) {
            for (var i = 0; i < notify.length; i++) {
                try { lara.notify(notify[i]); } catch (e) {}
            }
        }
        return rc.waitForProcess(name, opts);
    };
    rc.sessionInfo = function (process) {
        var pid = null;
        try { pid = rc.pid(process); } catch (e) {}
        var slide = null;
        try { slide = rc.slide(process); } catch (e) {}
        return { process: String(process), pid: pid, running: rc.processExists(process), slide: slide };
    };
    rc.attachPreset = function (process, opts) {
        opts = opts || {};
        if (opts.ensure !== false && !rc.processExists(process)) {
            rc.ensureProcess(process, opts);
        }
        return rc.init(process, opts);
    };
    rc.attachAndSpawn = rc.attachPreset;

    // Autorelease pool + low-level thread invocation
    rc.poolPush = function (process) { return rc.callSymbol(process, 'objc_autoreleasePoolPush', []); };
    rc.poolPop = function (process, token) { return rc.callSymbol(process, 'objc_autoreleasePoolPop', [token]); };
    rc.withPool = function (process, fn) {
        var pool = rc.poolPush(process);
        try { return fn(pool); }
        finally { try { rc.poolPop(process, pool); } catch (e) {} }
    };
    rc.callOnThread = function (process, fnAddr, arg, opts) {
        opts = opts || {};
        var ptBuf = rc.alloc(process, 8);
        var rvBuf = rc.alloc(process, 8);
        try {
            rc.writeBytes(process, ptBuf, [0, 0, 0, 0, 0, 0, 0, 0]);
            rc.writeBytes(process, rvBuf, [0, 0, 0, 0, 0, 0, 0, 0]);
            var argVal = arg === undefined ? 0 : arg;
            var kr = rc.callSymbol(process, 'pthread_create',
                [ptBuf, 0, X.u64(fnAddr), X.u64(argVal)]);
            if (kr !== 0n) throw new Error('pthread_create failed: ' + X.hx(kr));
            var pt = rc.readU64(process, ptBuf);
            var jr = rc.callSymbol(process, 'pthread_join', [pt, opts.noJoin ? 0 : rvBuf]);
            var rv = opts.noJoin ? 0n : rc.readU64(process, rvBuf);
            if (jr !== 0n) throw new Error('pthread_join failed: ' + X.hx(jr));
            return { thread: pt, joinResult: jr, ret: rv, raw: rv };
        } finally {
            try { rc.free(process, ptBuf); } catch (e) {}
            try { rc.free(process, rvBuf); } catch (e) {}
        }
    };

    // Mach VM / task introspection inside a target process
    rc.machTaskSelf = function (process) {
        var addr = rc.sym(process, 'mach_task_self_');
        var b = rc.readBytes(process, addr, 4);
        return X.rdU32(b, 0);
    };
    rc.vmRegions = function (process, opts) {
        opts = opts || {};
        var port = opts.port !== undefined ? Number(opts.port) : rc.machTaskSelf(process);
        var maxRegions = capNumber(opts.maxRegions === undefined ? 512 : opts.maxRegions, 1, 8192, 'maxRegions');
        var maxAddr = opts.maxAddr !== undefined ? parseBig(opts.maxAddr) : 0x1000000000000000n;
        var ab = rc.alloc(process, 8), sb = rc.alloc(process, 8), ib = rc.alloc(process, 128),
            cb = rc.alloc(process, 4), ob = rc.alloc(process, 4);
        var out = [];
        try {
            var addr = opts.start !== undefined ? parseBig(opts.start) : 0n;
            for (var i = 0; i < maxRegions; i++) {
                rc.writeBytes(process, ab, X.wrU64(addr));
                rc.writeBytes(process, cb, X.wrU32(10));
                var kr = rc.callSymbol(process, 'mach_vm_region',
                    [port, ab, sb, 9, ib, cb, ob]);
                if (kr !== 0n) break;
                var start = rc.readU64(process, ab);
                var size = rc.readU64(process, sb);
                if (size === 0n) break;
                var info = rc.readBytes(process, ib, 40);
                var prot = X.rdU32(info, 0), maxProt = X.rdU32(info, 4);
                var end = start + size;
                out.push({
                    start: start, end: end, size: size,
                    prot: prot, maxProt: maxProt,
                    read: !!(prot & 1), write: !!(prot & 2), execute: !!(prot & 4),
                    inheritance: X.rdU32(info, 8), shared: X.rdU32(info, 12) !== 0,
                    offset: X.rdU64(info, 16), userTag: X.rdU32(info, 24), refCount: X.rdU32(info, 28)
                });
                if (end <= addr || end >= maxAddr) break;
                addr = end;
            }
        } finally {
            try { rc.free(process, ab); } catch (e) {}
            try { rc.free(process, sb); } catch (e) {}
            try { rc.free(process, ib); } catch (e) {}
            try { rc.free(process, cb); } catch (e) {}
            try { rc.free(process, ob); } catch (e) {}
        }
        return out;
    };
    rc.maps = rc.vmRegions;
    rc.regionAt = function (process, addr, opts) {
        addr = parseBig(addr);
        var regs = rc.vmRegions(process, opts);
        for (var i = 0; i < regs.length; i++) {
            if (addr >= regs[i].start && addr < regs[i].end) return regs[i];
        }
        return null;
    };
    rc.vmGaps = function (process, opts) {
        opts = opts || {};
        var limit = opts.maxAddr !== undefined ? parseBig(opts.maxAddr) : 0x4000000000n;
        var minGap = opts.minSize !== undefined ? parseBig(opts.minSize) : 0x10000n;
        var regs = rc.vmRegions(process, { maxAddr: limit, maxRegions: opts.maxRegions });
        var gaps = [];
        var prev = opts.start !== undefined ? parseBig(opts.start) : 0x1000n;
        for (var i = 0; i < regs.length; i++) {
            var r = regs[i];
            if (r.start > prev && r.start - prev >= minGap) {
                gaps.push({ start: prev, end: r.start < limit ? r.start : limit, size: (r.start < limit ? r.start : limit) - prev });
            }
            if (r.end > prev) prev = r.end;
            if (prev >= limit) break;
        }
        if (prev < limit && limit - prev >= minGap) gaps.push({ start: prev, end: limit, size: limit - prev });
        return gaps;
    };
    rc.taskThreads = function (process, opts) {
        opts = opts || {};
        var port = opts.taskPort !== undefined ? Number(opts.taskPort) : rc.machTaskSelf(process);
        var lb = rc.alloc(process, 8), cb = rc.alloc(process, 4);
        var ports = [];
        var listPtr = 0n, count = 0;
        try {
            rc.writeBytes(process, lb, [0, 0, 0, 0, 0, 0, 0, 0]);
            rc.writeBytes(process, cb, [0, 0, 0, 0]);
            var kr = rc.callSymbol(process, 'task_threads', [port, lb, cb]);
            if (kr !== 0n) throw new Error('task_threads failed: ' + X.hx(kr));
            listPtr = rc.readU64(process, lb);
            var rawCount = rc.readU32(process, cb);
            var maxThreads = opts.max === undefined ? 2048 : Number(opts.max);
            if (rawCount > maxThreads) {
                throw new Error('task_threads returned too many threads: ' + rawCount + ' > ' + maxThreads);
            }
            count = rawCount;
            if (listPtr && count > 0) {
                var bytes = rc.copyOut(process, listPtr, count * 4, { max: 65536 });
                for (var i = 0; i < count; i++) ports.push(X.rdU32(bytes, i * 4));
            }
        } finally {
            if (opts.deallocate !== false) {
                if (listPtr && count > 0) {
                    try { rc.callSymbol(process, 'vm_deallocate', [port, listPtr, count * 4]); } catch (e) {}
                }
                for (var j = 0; j < ports.length; j++) {
                    try { rc.callSymbol(process, 'mach_port_deallocate', [port, ports[j]]); } catch (e) {}
                }
            }
            try { rc.free(process, lb); } catch (e) {}
            try { rc.free(process, cb); } catch (e) {}
        }
        return ports;
    };
    rc.threadPorts = rc.taskThreads;
    rc.threads = rc.taskThreads;

    rc.threadInfo = function (process, threadPort, opts) {
        opts = opts || {};
        var buf = rc.alloc(process, 64), countPtr = rc.alloc(process, 4);
        try {
            rc.writeBytes(process, countPtr, X.wrU32(10));
            var kr = rc.callSymbol(process, 'thread_info', [threadPort, 3, buf, countPtr]);
            if (kr !== 0n) return { ok: false, error: 'thread_info failed', kr: kr };
            var b = rc.readBytes(process, buf, 40);
            return {
                ok: true,
                userTime: { seconds: X.rdS32(b, 0), microseconds: X.rdS32(b, 4) },
                systemTime: { seconds: X.rdS32(b, 8), microseconds: X.rdS32(b, 12) },
                cpuUsage: X.rdS32(b, 16), policy: X.rdS32(b, 20),
                runState: X.rdS32(b, 24), flags: X.rdS32(b, 28),
                suspendCount: X.rdS32(b, 32), sleepTime: X.rdS32(b, 36)
            };
        } finally {
            try { rc.free(process, buf); } catch (e) {}
            try { rc.free(process, countPtr); } catch (e) {}
        }
    };
    rc.threadIdentifier = function (process, threadPort, opts) {
        var buf = rc.alloc(process, 32), countPtr = rc.alloc(process, 4);
        try {
            rc.writeBytes(process, countPtr, X.wrU32(6));
            var kr = rc.callSymbol(process, 'thread_info', [threadPort, 4, buf, countPtr]);
            if (kr !== 0n) return { ok: false, error: 'thread_info identifier failed', kr: kr };
            var b = rc.readBytes(process, buf, 24);
            return { ok: true, threadId: X.rdU64(b, 0), threadHandle: X.rdU64(b, 8),
                     dispatchQAddr: X.rdU64(b, 16) };
        } finally {
            try { rc.free(process, buf); } catch (e) {}
            try { rc.free(process, countPtr); } catch (e) {}
        }
    };

    rc.findBytes = function (process, start, length, needle, opts) {
        opts = opts || {};
        var ropts = {
            chunk: opts.chunk === undefined ? 65536 : opts.chunk,
            maxBytes: opts.maxBytes,
            maxResults: opts.maxResults,
            all: opts.all || !!opts.count,
            ignoreErrors: !!opts.ignoreErrors
        };
        if (typeof opts.count === 'number' && !ropts.maxResults) ropts.maxResults = opts.count;
        return scanWithReader(function (a, n) { return rc.readBytes(process, a, n); },
                              start, length, needle, ropts);
    };
    rc.scanRegions = function (process, needle, opts) {
        opts = opts || {};
        needle = toByteArray(needle);
        if (!needle.length) throw new Error('scan needle is empty');
        var regs = rc.vmRegions(process, opts);
        var protMask = opts.protMask === undefined ? 1 : Number(opts.protMask);
        var maxTotal = opts.maxBytes === undefined ? 16 * 1024 * 1024 : Number(opts.maxBytes);
        var maxHits = opts.maxResults === undefined ? 256 : Number(opts.maxResults);
        var perRegion = opts.perRegionMaxBytes === undefined ? 4 * 1024 * 1024 : Number(opts.perRegionMaxBytes);
        var hits = [];
        var scanned = 0;
        for (var i = 0; i < regs.length && scanned < maxTotal && hits.length < maxHits; i++) {
            var r = regs[i];
            if ((r.prot & protMask) !== protMask) continue;
            if (opts.minSize !== undefined && r.size < parseBig(opts.minSize)) continue;
            if (opts.maxSize !== undefined && r.size > parseBig(opts.maxSize)) continue;
            var remain = maxTotal - scanned;
            var limit = Number(r.size) > perRegion ? perRegion : Number(r.size);
            if (limit > remain) limit = remain;
            if (limit <= 0) break;
            var found = rc.findBytes(process, r.start, BigInt(limit), needle, {
                chunk: opts.chunk === undefined ? 65536 : opts.chunk,
                maxBytes: limit,
                all: true,
                maxResults: maxHits - hits.length,
                ignoreErrors: true
            });
            scanned += limit;
            if (Array.isArray(found)) {
                for (var j = 0; j < found.length; j++) {
                    hits.push({ addr: found[j], regionStart: r.start, regionEnd: r.end, prot: r.prot });
                    if (hits.length >= maxHits) break;
                }
            }
        }
        return opts.withRegions ? hits : hits.map(function (h) { return h.addr; });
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
                out.push({ name: name, sel: sel, method: m, imp: imp, encoding: enc });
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
    rc.macho = function (process, match, opts) {
        opts = opts || {};
        var img = rc.image(process, match);
        if (!img) throw new Error('image not found in target: ' + match);
        var maxCommands = capNumber(opts.maxCommands === undefined ? 65536 : opts.maxCommands,
                                    1, 65536, 'maxCommands');
        var maxLoadCommandBytes = capNumber(
            opts.maxLoadCommandBytes === undefined ? 16 * 1024 * 1024 : opts.maxLoadCommandBytes,
            32, 64 * 1024 * 1024, 'maxLoadCommandBytes');
        var hdr = rc.copyOut(process, img.header, 32, { max: 32 });
        if (hdr.length < 32) throw new Error('short Mach-O header read at ' + X.hx(img.header));
        var magic = X.rdU32(hdr, 0);
        if (magic !== 0xFEEDFACF) throw new Error('not a 64-bit little-endian Mach-O at ' + X.hx(img.header) + ': magic=' + X.hx(magic));
        var ncmds = X.rdU32(hdr, 16);
        var sizeofcmds = X.rdU32(hdr, 20);
        if (ncmds > maxCommands) throw new Error('Mach-O has too many load commands: ' + ncmds + ' > ' + maxCommands);
        if (sizeofcmds > maxLoadCommandBytes) throw new Error('Mach-O load commands too large: ' + sizeofcmds + ' > ' + maxLoadCommandBytes);
        var cmds = sizeofcmds
            ? rc.copyOut(process, X.add(img.header, 32), sizeofcmds, { max: maxLoadCommandBytes })
            : [];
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
                var maxSymbols = capNumber(opts.maxSymbols === undefined ? 2000000 : opts.maxSymbols,
                                           1, 2000000, 'maxSymbols');
                if (symtab.nsyms > maxSymbols) {
                    throw new Error('symbol table too large: ' + symtab.nsyms + ' > ' + maxSymbols);
                }
                var maxStrTable = capNumber(
                    opts.maxStringTableBytes === undefined ? 64 * 1024 * 1024 : opts.maxStringTableBytes,
                    1, 64 * 1024 * 1024, 'maxStringTableBytes');
                if (symtab.strsize > maxStrTable) {
                    throw new Error('string table too large: ' + symtab.strsize + ' > ' + maxStrTable);
                }
                var maxName = capNumber(
                    opts.maxSymbolNameBytes === undefined ? 4096 : opts.maxSymbolNameBytes,
                    1, 65536, 'maxSymbolNameBytes');
                var tableBytes = symtab.nsyms * 16;
                if (tableBytes > 64 * 1024 * 1024) {
                    throw new Error('symbol table bytes too large: ' + tableBytes);
                }
                var symAddr = m.fileOffToAddr(symtab.symoff);
                var strAddr = m.fileOffToAddr(symtab.stroff);
                if (symAddr !== null && strAddr !== null) {
                    var table = rc.copyOut(process, symAddr, tableBytes, { max: 64 * 1024 * 1024 });
                    var strtab = symtab.strsize
                        ? rc.copyOut(process, strAddr, symtab.strsize, { max: maxStrTable })
                        : [];
                    for (var j = 0; j < symtab.nsyms; j++) {
                        var o = j * 16;
                        if (o + 16 > table.length) break;
                        var strx = X.rdU32(table, o);
                        var ntype = table[o + 4] & 255;
                        var nval = X.rdU64(table, o + 8);
                        if (strx >= strtab.length) continue;
                        if ((ntype & 0xE0) !== 0) continue; // skip stab
                        var name = bytesToCString(strtab.slice(strx, Math.min(strtab.length, strx + maxName)));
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

    // ---------------------------------------------------------------------
    // Advanced target Objective-C helpers (NSInvocation safe path, ivars,
    // properties, object conversion, swizzling)
    // ---------------------------------------------------------------------

    var robjc = {};
    robjc.parseEncoding = parseMethodEncoding;
    robjc.sanitizeEncoding = sanitizeMethodEncoding;
    robjc.parseType = function (enc) { return codec.parseType(enc, 0); };
    robjc.encode = codec.encode;
    robjc.decode = codec.decode;
    robjc.className = rc.className;
    robjc.objectClass = rc.objectClass;
    robjc.superclass = rc.superclass;
    robjc.metaClass = rc.metaClass;
    robjc.responds = rc.responds;
    robjc.cstringToNSString = rc.cstringToNSString;
    robjc.readNSString = rc.readNSString;
    robjc.readCString = rc.cstr;

    robjc._cls = function (process, clsOrName) {
        if (typeof clsOrName === 'string' && !/^-?0x[0-9a-f]+$/i.test(clsOrName.trim())) {
            return rc.cls(process, clsOrName);
        }
        return X.u64(clsOrName);
    };
    robjc.classIfExists = function (process, name) {
        try { return rc.cls(process, name); } catch (e) { return 0n; }
    };
    robjc.getClass = robjc._cls;
    robjc.classChain = function (process, clsOrName) {
        var c = robjc._cls(process, clsOrName);
        var out = [];
        for (var i = 0; i < 64 && c; i++) {
            out.push({ cls: c, name: rc.className(process, c) });
            c = rc.superclass(process, c);
        }
        return out;
    };
    robjc.methods = function (process, clsOrName, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        if (opts.inherited || opts.all) return robjc.allMethods(process, cls, opts);
        return rc.methods(process, opts.isClass ? rc.metaClass(process, cls) : cls);
    };
    robjc.instanceMethods = function (process, clsOrName) {
        return rc.methods(process, robjc._cls(process, clsOrName));
    };
    robjc.classMethods = function (process, clsOrName) {
        var cls = robjc._cls(process, clsOrName);
        return rc.methods(process, rc.metaClass(process, cls));
    };
    robjc.allMethods = function (process, clsOrName, opts) {
        opts = opts || {};
        var isClass = !!opts.isClass;
        var maxDepth = capNumber(opts.maxDepth === undefined ? 64 : opts.maxDepth, 1, 256, 'maxDepth');
        var maxCount = capNumber(opts.max === undefined ? 4096 : opts.max, 1, 16384, 'max');
        var classes = robjc.classChain(process, clsOrName);
        var out = [];
        for (var d = 0; d < classes.length && d < maxDepth; d++) {
            var c = classes[d].cls;
            var list = rc.methods(process, isClass ? rc.metaClass(process, c) : c);
            for (var i = 0; i < list.length; i++) {
                list[i].ownerClass = c;
                list[i].ownerName = classes[d].name;
                list[i].depth = d;
                list[i].isClassMethod = isClass;
                out.push(list[i]);
                if (out.length >= maxCount) return out;
            }
            if (opts.ownOnly) break;
        }
        return out;
    };
    robjc.properties = function (process, clsOrName) {
        return rc.properties(process, robjc._cls(process, clsOrName));
    };
    robjc.ivars = function (process, clsOrName) {
        return rc.ivars(process, robjc._cls(process, clsOrName));
    };
    robjc.findMethod = function (process, clsOrName, selector, isClass) {
        var cls = robjc._cls(process, clsOrName);
        var chain = robjc.classChain(process, cls);
        for (var d = 0; d < chain.length; d++) {
            var methods = rc.methods(process, isClass ? rc.metaClass(process, chain[d].cls) : chain[d].cls);
            for (var i = 0; i < methods.length; i++) {
                if (methods[i].name === selector) {
                    methods[i].ownerClass = chain[d].cls;
                    methods[i].ownerName = chain[d].name;
                    methods[i].depth = d;
                    methods[i].isClassMethod = !!isClass;
                    return methods[i];
                }
            }
        }
        return null;
    };
    robjc.methodInfo = robjc.findMethod;
    robjc.methodImp = function (process, clsOrName, selector, isClass) {
        var info = robjc.findMethod(process, clsOrName, selector, isClass);
        return info ? info.imp : null;
    };
    robjc.methodEncoding = function (process, clsOrName, selector, isClass) {
        var info = robjc.findMethod(process, clsOrName, selector, isClass);
        return info ? info.encoding : null;
    };
    robjc.typeEncoding = robjc.methodEncoding;

    robjc.ivar = function (process, clsOrName, name) {
        var chain = robjc.classChain(process, clsOrName);
        for (var d = 0; d < chain.length; d++) {
            var ivs = rc.ivars(process, chain[d].cls);
            for (var i = 0; i < ivs.length; i++) {
                if (ivs[i].name === name) {
                    ivs[i].ownerClass = chain[d].cls;
                    ivs[i].ownerName = chain[d].name;
                    return ivs[i];
                }
            }
        }
        return null;
    };
    robjc._valueCtx = function (process) {
        return {
            makeNSString: function (s) { return robjc.makeNSString(process, s); },
            allocCString: function (s) { return rc.allocString(process, s); },
            temps: []
        };
    };
    robjc.getIvar = function (process, obj, clsOrName, ivarName, opts) {
        if (ivarName === undefined) { ivarName = clsOrName; clsOrName = rc.objectClass(process, obj); }
        obj = X.u64(obj);
        var info = robjc.ivar(process, clsOrName, ivarName);
        if (!info) throw new Error('ivar not found: ' + clsOrName + ' . ' + ivarName);
        var desc = codec.parseType(info.type);
        var size = desc.size || 8;
        if (size <= 0 || size > 4096) throw new Error('unsupported ivar size: ' + info.type);
        var addr = X.add(obj, info.offset);
        var bytes = rc.copyOut(process, addr, size, { max: 4096 });
        return { name: info.name, type: info.type, offset: info.offset,
                 address: addr, bytes: bytes, value: codec.decode(desc, bytes, 0, opts) };
    };
    robjc.setIvar = function (process, obj, clsOrName, ivarName, value, opts) {
        if (arguments.length === 4) {
            // (process, obj, ivarName, value)
            value = ivarName;
            ivarName = clsOrName;
            clsOrName = rc.objectClass(process, obj);
        }
        obj = X.u64(obj);
        var info = robjc.ivar(process, clsOrName, ivarName);
        if (!info) throw new Error('ivar not found: ' + clsOrName + ' . ' + ivarName);
        var desc = codec.parseType(info.type);
        var ctx = robjc._valueCtx(process);
        try {
            var prepared = codec.prepareValue(desc, value, ctx, 0);
            var bytes = codec.encode(desc, prepared, opts || {});
            var addr = X.add(obj, info.offset);
            rc.writeBytes(process, addr, bytes);
            return { name: info.name, type: info.type, offset: info.offset,
                     address: addr, written: bytes.length };
        } finally {
            for (var i = 0; i < ctx.temps.length; i++) {
                try { rc.free(process, ctx.temps[i]); } catch (e) {}
            }
        }
    };
    robjc.setIvarValue = robjc.setIvar;

    robjc._signature = function (process, clsOrName, selector, isClass, opts) {
        opts = opts || {};
        var info = opts.method || robjc.findMethod(process, clsOrName, selector, isClass);
        var enc = opts.encoding !== undefined ? String(opts.encoding) : (info ? info.encoding : null);
        if (!enc) throw new Error('Objective-C method not found: ' + clsOrName + ' ' + (isClass ? '+' : '-') + '[' + selector + ']');
        var clean = sanitizeMethodEncoding(enc);
        var parsed;
        try { parsed = parseMethodEncoding(clean); }
        catch (e) { throw new Error('cannot parse method encoding for ' + selector + ' (' + enc + '): ' + e); }
        parsed.rawEncoding = enc;
        parsed.cleanEncoding = clean;
        parsed.method = info || null;
        var msCls = rc.cls(process, 'NSMethodSignature');
        var typesPtr = rc.allocString(process, clean);
        var sig;
        try {
            sig = rc.msg(process, msCls, 'signatureWithObjCTypes:', [typesPtr]);
        } finally {
            try { rc.free(process, typesPtr); } catch (e) {}
        }
        if (!sig || sig === 0n) {
            throw new Error('NSMethodSignature rejected encoding for ' + selector + ': ' + clean);
        }
        var retLen = 0;
        try { retLen = Number(rc.msg(process, sig, 'methodReturnLength', [])); } catch (e) {}
        if (!isFinite(retLen) || retLen < 0 || retLen > 65536) retLen = parsed.returnType.size || 0;
        parsed.signature = sig;
        parsed.returnLength = retLen;
        return parsed;
    };
    robjc.signature = function (process, clsOrName, selector, isClass, opts) {
        return robjc._signature(process, clsOrName, selector, !!isClass, opts);
    };

    robjc.makeNSString = function (process, str) {
        var r = robjc.invokeClass(process, 'NSString', 'stringWithUTF8String:', [String(str)]);
        return r.raw;
    };
    robjc.nsString = robjc.makeNSString;
    robjc.stringFromNSString = function (process, nsstr, max) {
        return rc.readNSString(process, nsstr, max);
    };
    robjc.nsStringValue = robjc.stringFromNSString;

    robjc._invoke = function (process, targetPtr, clsOrName, selector, args, isClass, opts) {
        opts = opts || {};
        if (!process) throw new Error('process name required');
        selector = String(selector || '');
        if (!selector) throw new Error('selector required');
        targetPtr = X.u64(targetPtr);
        if (targetPtr === 0n && !opts.allowNil) throw new Error('nil target for selector ' + selector);
        args = args || [];
        if (!Array.isArray(args)) throw new Error('args must be an array');
        if (args.length > 32) throw new Error('too many arguments (max 32)');
        var parsed = robjc._signature(process, clsOrName, selector, isClass, opts);
        var explicitTypes = parsed.args.length >= 2 ? parsed.args.slice(2) : [];
        if (args.length !== explicitTypes.length) {
            throw new Error('selector ' + selector + ' expects ' + explicitTypes.length +
                            ' argument(s), got ' + args.length + ' (encoding ' + parsed.cleanEncoding + ')');
        }
        var invCls = rc.cls(process, 'NSInvocation');
        var inv = rc.msg(process, invCls, 'invocationWithMethodSignature:', [parsed.signature]);
        if (!inv || inv === 0n) throw new Error('NSInvocation allocation failed for ' + selector);
        var sel = rc.sel(process, selector);
        rc.msg(process, inv, 'setTarget:', [targetPtr]);
        rc.msg(process, inv, 'setSelector:', [sel]);
        var ctx = robjc._valueCtx(process);
        var argBufs = [];
        var retBuf = 0n;
        try {
            for (var i = 0; i < args.length; i++) {
                var desc = explicitTypes[i];
                var prepared = codec.prepareValue(desc, args[i], ctx, 0);
                var bytes = codec.encode(desc, prepared, { lenient: !!opts.lenient });
                var need = Math.max(desc.size || bytes.length || 16, 16);
                if (need > 4096) throw new Error('argument too large for ' + selector + ': ' + need);
                var buf = rc.alloc(process, need);
                argBufs.push(buf);
                rc.writeBytes(process, buf, X.bytesPad(bytes, need, 0));
                rc.msg(process, inv, 'setArgument:atIndex:', [buf, i + 2]);
            }
            rc.msg(process, inv, 'invoke', []);
            var retDesc = parsed.returnType;
            var result = {
                ok: true, selector: selector,
                enc: parsed.cleanEncoding, rawEncoding: parsed.rawEncoding,
                returnEncoding: retDesc.encoding, returnKind: retDesc.kind,
                method: parsed.method
            };
            if (retDesc.kind === 'void') {
                result.kind = 'void';
                return result;
            }
            var retSize = Math.max(parsed.returnLength || 0, retDesc.size || 0, 16);
            if (retSize > 65536) throw new Error('return value too large for ' + selector + ': ' + retSize);
            retBuf = rc.alloc(process, retSize);
            rc.writeBytes(process, retBuf, X.bytesPad([], retSize, 0));
            rc.msg(process, inv, 'getReturnValue:', [retBuf]);
            var rb = rc.readBytes(process, retBuf, retSize);
            var raw = rb.length >= 8 ? X.rdU64(rb, 0) : (function () {
                var v = 0n;
                for (var bi = rb.length - 1; bi >= 0; bi--) v = (v << 8n) | BigInt(rb[bi] & 255);
                return v;
            })();
            result.raw = raw;
            result.kind = retDesc.kind;
            if (retDesc.kind === 'object' || retDesc.kind === 'class' ||
                retDesc.kind === 'selector' || retDesc.kind === 'block' ||
                retDesc.kind === 'pointer' || retDesc.kind === 'unknown') {
                result.ptr = raw;
                result.value = raw;
                result.isNil = raw === 0n;
            } else if (retDesc.kind === 'cstr') {
                result.ptr = raw;
                result.value = raw;
                result.isNil = raw === 0n;
                if (raw !== 0n && opts.readCStrings !== false) {
                    try { result.cstr = rc.cstr(process, raw, opts.cstrMax || 4096); }
                    catch (e) { result.cstrError = String(e); }
                }
            } else if (retDesc.kind === 'bool') {
                result.value = (rb[0] & 255) !== 0;
                result.num = result.value ? 1 : 0;
                result.bool = result.value;
            } else if (retDesc.kind === 'float' || retDesc.kind === 'double') {
                result.value = codec.decode(retDesc, rb, 0, opts);
                result.num = result.value;
            } else if (retDesc.kind === 'struct' || retDesc.kind === 'union' || retDesc.kind === 'array') {
                result.value = codec.decode(retDesc, rb, 0, opts);
                result.bytes = rb.slice(0, Math.max(parsed.returnLength || 0, retDesc.size || 0));
            } else {
                var decodeDescType = retDesc;
                if ((retDesc.kind === 'long' || retDesc.kind === 'ulong') &&
                    (parsed.returnLength === 4 || parsed.returnLength === 8)) {
                    decodeDescType = {};
                    for (var dk in retDesc) decodeDescType[dk] = retDesc[dk];
                    decodeDescType.size = parsed.returnLength;
                }
                var decoded = codec.decode(decodeDescType, rb, 0, opts);
                result.value = decoded;
                if (typeof decoded === 'number') result.num = decoded;
                if (typeof decoded === 'boolean') result.bool = decoded;
            }
            return result;
        } finally {
            for (var bi2 = 0; bi2 < argBufs.length; bi2++) {
                try { rc.free(process, argBufs[bi2]); } catch (e) {}
            }
            if (retBuf) { try { rc.free(process, retBuf); } catch (e) {} }
            for (var ti = 0; ti < ctx.temps.length; ti++) {
                try { rc.free(process, ctx.temps[ti]); } catch (e) {}
            }
        }
    };
    robjc.invokeInstance = function (process, obj, selector, args, opts) {
        obj = X.u64(obj);
        var cls = null;
        try { cls = rc.objectClass(process, obj); } catch (e) {}
        return robjc._invoke(process, obj, cls, selector, args || [], false, opts);
    };
    robjc.invokeClass = function (process, clsOrName, selector, args, opts) {
        var cls = robjc._cls(process, clsOrName);
        return robjc._invoke(process, cls, cls, selector, args || [], true, opts);
    };
    robjc.invoke = function (process, target, selector, args, opts) {
        opts = opts || {};
        if (opts.isClass || (typeof target === 'string' && !/^-?0x[0-9a-f]+$/i.test(target.trim()))) {
            return robjc.invokeClass(process, target, selector, args, opts);
        }
        return robjc.invokeInstance(process, target, selector, args, opts);
    };
    robjc.msgSendSafe = robjc.invokeInstance;

    robjc.respondsToSelector = function (process, obj, selector) {
        return rc.responds(process, X.u64(obj), selector);
    };
    robjc.isKindOf = function (process, obj, clsOrName) {
        var cls = robjc._cls(process, clsOrName);
        var r = robjc._invoke(process, X.u64(obj), rc.objectClass(process, X.u64(obj)),
                              'isKindOfClass:', [cls], false, {});
        return !!r.value;
    };
    robjc.description = function (process, obj, opts) {
        opts = opts || {};
        if (!obj) return null;
        try {
            var r = robjc.invokeInstance(process, obj, 'description', [], opts);
            if (!r.raw || r.raw === 0n) return null;
            return rc.readNSString(process, r.raw, opts.max);
        } catch (e) {
            if (opts.safe) return null;
            throw e;
        }
    };
    robjc.objectClassName = function (process, obj) {
        return rc.className(process, rc.objectClass(process, X.u64(obj)));
    };

    robjc.getProperty = function (process, obj, name, opts) {
        opts = opts || {};
        var getter = opts.getter || String(name);
        if (opts.isClass) return robjc.invokeClass(process, obj, getter, [], opts);
        return robjc.invokeInstance(process, obj, getter, [], opts);
    };
    robjc.setProperty = function (process, obj, name, value, opts) {
        opts = opts || {};
        var setter = opts.setter || ('set' + String(name).charAt(0).toUpperCase() + String(name).slice(1) + ':');
        if (opts.isClass) return robjc.invokeClass(process, obj, setter, [value], opts);
        return robjc.invokeInstance(process, obj, setter, [value], opts);
    };

    robjc.makeNSData = function (process, bytes, opts) {
        opts = opts || {};
        bytes = toByteArray(bytes);
        if (bytes.length > (opts.max || 67108864)) throw new Error('NSData input too large');
        var buf = rc.allocBytes(process, bytes);
        try {
            var r = robjc.invokeClass(process, 'NSData', 'dataWithBytes:length:', [buf, bytes.length]);
            return r.raw;
        } finally { try { rc.free(process, buf); } catch (e) {} }
    };
    robjc.nsData = robjc.makeNSData;
    robjc.readNSData = function (process, nsdata, opts) {
        opts = opts || {};
        if (!nsdata || X.u64(nsdata) === 0n) return [];
        var lenR = robjc.invokeInstance(process, nsdata, 'length', [], opts);
        var len = Number(lenR.value);
        var max = opts.maxBytes === undefined ? 16 * 1024 * 1024 : Number(opts.maxBytes);
        if (!isFinite(len) || len < 0) throw new Error('invalid NSData length: ' + len);
        if (len > max) throw new Error('NSData exceeds maxBytes cap: ' + len + ' > ' + max);
        if (len === 0) return [];
        var ptrR = robjc.invokeInstance(process, nsdata, 'bytes', [], opts);
        if (!ptrR.raw) return [];
        return rc.copyOut(process, ptrR.raw, len, { max: max });
    };
    robjc.nsDataBytes = robjc.readNSData;

    robjc.toNSObject = function (process, value, opts, depth) {
        opts = opts || {};
        depth = depth || 0;
        if (depth > (opts.maxDepth === undefined ? 8 : opts.maxDepth)) throw new Error('toNSObject nesting too deep');
        if (value === null || value === undefined) {
            return robjc.invokeClass(process, 'NSNull', 'null', []).raw;
        }
        if (typeof value === 'boolean') {
            return robjc.invokeClass(process, 'NSNumber', 'numberWithBool:', [value]).raw;
        }
        if (typeof value === 'string') return robjc.makeNSString(process, value);
        if (typeof value === 'bigint') {
            if (opts.bigIntAsPointer) return value;
            return robjc.invokeClass(process, 'NSNumber', 'numberWithLongLong:', [value]).raw;
        }
        if (typeof value === 'number') {
            if (isFinite(value) && Math.floor(value) === value && Math.abs(value) <= 9007199254740991) {
                return robjc.invokeClass(process, 'NSNumber', 'numberWithLongLong:', [BigInt(value)]).raw;
            }
            return robjc.invokeClass(process, 'NSNumber', 'numberWithDouble:', [value]).raw;
        }
        if (Array.isArray(value)) {
            return robjc.nsArray(process, value.map(function (v) {
                return robjc.toNSObject(process, v, opts, depth + 1);
            }));
        }
        if (typeof value === 'object') {
            if (value.ptr !== undefined) return X.u64(value.ptr);
            return robjc.nsDictionary(process, value, opts, depth + 1);
        }
        throw new Error('cannot convert value to NSObject: ' + typeof value);
    };
    robjc.nsObject = robjc.toNSObject;

    robjc.nsArray = function (process, items, opts) {
        opts = opts || {};
        if (!Array.isArray(items)) throw new Error('nsArray expects an array');
        if (items.length > (opts.maxItems || 4096)) throw new Error('nsArray item cap exceeded');
        var arr = robjc.invokeClass(process, 'NSMutableArray', 'array', []).raw;
        for (var i = 0; i < items.length; i++) {
            robjc.invokeInstance(process, arr, 'addObject:', [items[i]]);
        }
        return arr;
    };
    robjc.nsDictionary = function (process, obj, opts, depth) {
        opts = opts || {};
        if (!obj || typeof obj !== 'object') throw new Error('nsDictionary expects an object');
        var keys = Object.keys(obj);
        if (keys.length > (opts.maxItems || 4096)) throw new Error('nsDictionary key cap exceeded');
        var dict = robjc.invokeClass(process, 'NSMutableDictionary', 'dictionary', []).raw;
        for (var i = 0; i < keys.length; i++) {
            var k = robjc.makeNSString(process, keys[i]);
            var v = robjc.toNSObject(process, obj[keys[i]], opts, (depth || 0) + 1);
            robjc.invokeInstance(process, dict, 'setObject:forKey:', [v, k]);
        }
        return dict;
    };

    robjc._classCache = {};
    robjc._knownClass = function (process, name) {
        var key = String(process) + '|' + name;
        if (robjc._classCache[key] !== undefined) return robjc._classCache[key];
        var v = robjc.classIfExists(process, name);
        robjc._classCache[key] = v;
        return v;
    };
    robjc.toJS = function (process, obj, opts) {
        return robjc._toJS(process, obj, opts || {}, 0);
    };
    robjc._toJS = function (process, obj, opts, depth) {
        if (!obj || X.u64(obj) === 0n) return null;
        var maxDepth = opts.maxDepth === undefined ? 4 : Number(opts.maxDepth);
        var maxItems = opts.maxItems === undefined ? 256 : Number(opts.maxItems);
        var maxBytes = opts.maxBytes === undefined ? 1024 * 1024 : Number(opts.maxBytes);
        if (depth > maxDepth) return { type: 'object', ptr: X.hx(obj), truncated: true };
        function isKind(name) {
            var c = robjc._knownClass(process, name);
            if (!c) return false;
            try { return rc.msg(process, X.u64(obj), 'isKindOfClass:', [c]) !== 0n; }
            catch (e) { return false; }
        }
        if (isKind('NSNull')) return null;
        if (isKind('NSString')) return rc.readNSString(process, obj, opts.maxString || 1024 * 1024);
        if (isKind('NSNumber')) {
            var cn = '';
            try { cn = robjc.objectClassName(process, obj) || ''; } catch (e) {}
            var ot = '';
            try { ot = robjc.invokeInstance(process, obj, 'objCType', [], opts).cstr || ''; } catch (e) {}
            if (ot === 'B' || cn.indexOf('Boolean') >= 0 || cn.indexOf('Bool') >= 0) {
                return !!robjc.invokeInstance(process, obj, 'boolValue', [], opts).value;
            }
            if (ot === 'f' || ot === 'd') {
                return robjc.invokeInstance(process, obj, 'doubleValue', [], opts).value;
            }
            var lv = robjc.invokeInstance(process, obj, 'longLongValue', [], opts).value;
            return lv;
        }
        if (isKind('NSData')) {
            var len = Number(robjc.invokeInstance(process, obj, 'length', [], opts).value);
            if (len > maxBytes) return { type: 'NSData', length: len, truncated: true };
            return { type: 'NSData', length: len, bytes: robjc.readNSData(process, obj, { maxBytes: maxBytes }) };
        }
        if (isKind('NSArray')) {
            var count = Number(robjc.invokeInstance(process, obj, 'count', [], opts).value);
            var out = [];
            var n = Math.min(count, maxItems);
            for (var i = 0; i < n; i++) {
                var item = robjc.invokeInstance(process, obj, 'objectAtIndex:', [i], opts).raw;
                out.push(robjc._toJS(process, item, opts, depth + 1));
            }
            if (count > n) { out.truncated = true; out.total = count; }
            return out;
        }
        if (isKind('NSDictionary')) {
            var dcount = Number(robjc.invokeInstance(process, obj, 'count', [], opts).value);
            var result = {};
            var keysArr = robjc.invokeInstance(process, obj, 'allKeys', [], opts).raw;
            var kn = Math.min(dcount, maxItems);
            for (var j = 0; j < kn; j++) {
                var keyObj = robjc.invokeInstance(process, keysArr, 'objectAtIndex:', [j], opts).raw;
                var keyVal = robjc._toJS(process, keyObj, opts, depth + 1);
                var keyStr = (typeof keyVal === 'string') ? keyVal : String(keyVal);
                var valObj = robjc.invokeInstance(process, obj, 'objectForKey:', [keyObj], opts).raw;
                result[keyStr] = robjc._toJS(process, valObj, opts, depth + 1);
            }
            if (dcount > kn) {
                result.__truncated = true;
                result.__total = dcount;
            }
            return result;
        }
        var cls = '';
        try { cls = robjc.objectClassName(process, obj) || ''; } catch (e) {}
        return { type: 'object', ptr: X.hx(obj), className: cls };
    };

    robjc.readArray = function (process, nsarray, opts) {
        opts = opts || {};
        if (!nsarray || X.u64(nsarray) === 0n) return [];
        var count = Number(robjc.invokeInstance(process, nsarray, 'count', [], opts).value);
        var max = opts.maxItems === undefined ? 1024 : Number(opts.maxItems);
        var n = Math.min(count, max);
        var out = [];
        for (var i = 0; i < n; i++) {
            out.push(robjc.invokeInstance(process, nsarray, 'objectAtIndex:', [i], opts).raw);
        }
        return out;
    };
    robjc.readPtrArray = function (process, ptr, count, opts) {
        opts = opts || {};
        count = capNumber(count, 0, opts.max || 4096, 'count');
        if (!count) return [];
        var bytes = rc.copyOut(process, ptr, count * 8, { max: 32768 });
        var out = [];
        for (var i = 0; i < count; i++) {
            var p = X.rdU64(bytes, i * 8);
            out.push(opts.strip ? rc.strip(p) : p);
        }
        return out;
    };
    robjc.readCStringArray = function (process, ptr, count, opts) {
        opts = opts || {};
        var ptrs = robjc.readPtrArray(process, ptr, count, opts);
        var max = opts.maxCString === undefined ? 1024 : Number(opts.maxCString);
        return ptrs.map(function (p) {
            if (!p) return null;
            try { return rc.cstr(process, p, max); } catch (e) { return null; }
        });
    };

    robjc.retain = function (process, obj) {
        obj = X.u64(obj);
        if (!obj) return obj;
        return rc.callSymbol(process, 'objc_retain', [obj]);
    };
    robjc.release = function (process, obj) {
        obj = X.u64(obj);
        if (!obj) return obj;
        return rc.callSymbol(process, 'objc_release', [obj]);
    };
    robjc.autorelease = function (process, obj) {
        obj = X.u64(obj);
        if (!obj) return obj;
        return rc.callSymbol(process, 'objc_autorelease', [obj]);
    };

    robjc.addMethod = function (process, clsOrName, selector, imp, typeEncoding, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        var targetCls = opts.isClass ? rc.metaClass(process, cls) : cls;
        var sel = rc.sel(process, selector);
        var typePtr = rc.allocString(process, sanitizeMethodEncoding(typeEncoding));
        try {
            return rc.callSymbol(process, 'class_addMethod',
                [targetCls, sel, X.u64(imp), typePtr]) !== 0n;
        } finally { try { rc.free(process, typePtr); } catch (e) {} }
    };
    robjc.replaceMethod = function (process, clsOrName, selector, imp, typeEncoding, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        var targetCls = opts.isClass ? rc.metaClass(process, cls) : cls;
        var sel = rc.sel(process, selector);
        var typePtr = typeEncoding ? rc.allocString(process, sanitizeMethodEncoding(typeEncoding)) : 0n;
        try {
            return rc.callSymbol(process, 'class_replaceMethod',
                [targetCls, sel, X.u64(imp), typePtr]);
        } finally { if (typePtr) { try { rc.free(process, typePtr); } catch (e) {} } }
    };
    robjc.setMethodImplementation = function (process, clsOrName, selector, replacementImp, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        var isClass = !!opts.isClass;
        var sel = rc.sel(process, selector);
        var method = isClass
            ? rc.callSymbol(process, 'class_getClassMethod', [cls, sel])
            : rc.callSymbol(process, 'class_getInstanceMethod', [cls, sel]);
        if (!method) {
            if (opts.typeEncoding) {
                var prev = robjc.replaceMethod(process, cls, selector, replacementImp, opts.typeEncoding, opts);
                return { ok: true, added: true, cls: cls, selector: selector,
                         original: prev, replacement: X.u64(replacementImp),
                         restore: function () {
                             return robjc.replaceMethod(process, cls, selector, prev, opts.typeEncoding, opts);
                         } };
            }
            throw new Error('method not found: ' + clsOrName + ' ' + selector);
        }
        var oldImp = rc.callSymbol(process, 'method_getImplementation', [method]);
        var prevImp = rc.callSymbol(process, 'method_setImplementation', [method, X.u64(replacementImp)]);
        return {
            ok: true, cls: cls, selector: selector, method: method,
            original: oldImp, previous: prevImp, replacement: X.u64(replacementImp),
            restore: function () {
                return rc.callSymbol(process, 'method_setImplementation', [method, oldImp]);
            }
        };
    };
    robjc.swizzle = robjc.setMethodImplementation;
    robjc.hookMethod = robjc.setMethodImplementation;
    robjc.exchangeImplementations = function (process, clsOrName, selA, selB, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        var isClass = !!opts.isClass;
        var a = rc.sel(process, selA), b = rc.sel(process, selB);
        var ma = isClass ? rc.callSymbol(process, 'class_getClassMethod', [cls, a])
                         : rc.callSymbol(process, 'class_getInstanceMethod', [cls, a]);
        var mb = isClass ? rc.callSymbol(process, 'class_getClassMethod', [cls, b])
                         : rc.callSymbol(process, 'class_getInstanceMethod', [cls, b]);
        if (!ma || !mb) throw new Error('method not found for exchange: ' + selA + ' <-> ' + selB);
        rc.callSymbol(process, 'method_exchangeImplementations', [ma, mb]);
        return { ok: true, restore: function () {
            return rc.callSymbol(process, 'method_exchangeImplementations', [ma, mb]);
        } };
    };

    robjc.invokeOnThread = function (process, obj, selector, opts) {
        opts = opts || {};
        obj = X.u64(obj);
        var cls = rc.objectClass(process, obj);
        var info = robjc.findMethod(process, cls, selector, false);
        if (!info) throw new Error('method not found: ' + selector);
        var r = rc.callOnThread(process, info.imp, obj, opts);
        r.selector = selector;
        r.imp = info.imp;
        r.encoding = info.encoding;
        return r;
    };
    robjc.invokeClassOnThread = function (process, clsOrName, selector, opts) {
        opts = opts || {};
        var cls = robjc._cls(process, clsOrName);
        var info = robjc.findMethod(process, cls, selector, true);
        if (!info) throw new Error('class method not found: ' + selector);
        var r = rc.callOnThread(process, info.imp, cls, opts);
        r.selector = selector;
        r.imp = info.imp;
        r.encoding = info.encoding;
        return r;
    };

    rc.objc = robjc;
    X.objc = robjc;
    // Convenience aliases on rc (existing rc.* names are preserved).
    rc.invoke = robjc.invoke;
    rc.invokeInstance = robjc.invokeInstance;
    rc.invokeClass = robjc.invokeClass;
    rc.signature = robjc.signature;
    rc.methodInfo = robjc.findMethod;
    rc.methodImp = robjc.methodImp;
    rc.getAllMethods = robjc.allMethods;
    rc.description = robjc.description;
    rc.objectClassName = robjc.objectClassName;
    rc.getIvar = robjc.getIvar;
    rc.setIvar = robjc.setIvar;
    rc.ivar = robjc.ivar;
    rc.getProperty = robjc.getProperty;
    rc.setProperty = robjc.setProperty;
    rc.makeNSString = robjc.makeNSString;
    rc.makeNSData = robjc.makeNSData;
    rc.readNSData = robjc.readNSData;
    rc.nsArray = robjc.nsArray;
    rc.nsDictionary = robjc.nsDictionary;
    rc.readArray = robjc.readArray;
    rc.readCStringArray = robjc.readCStringArray;
    rc.toJS = robjc.toJS;
    rc.retain = robjc.retain;
    rc.release = robjc.release;
    rc.autorelease = robjc.autorelease;
    rc.addMethod = robjc.addMethod;
    rc.replaceMethod = robjc.replaceMethod;
    rc.setMethodImplementation = robjc.setMethodImplementation;
    rc.swizzle = robjc.swizzle;
    rc.hookMethod = robjc.hookMethod;
    rc.exchangeImplementations = robjc.exchangeImplementations;
    rc.invokeOnThread = robjc.invokeOnThread;
    rc.invokeClassOnThread = robjc.invokeClassOnThread;

    X.rc = rc;

    // ---------------------------------------------------------------------
    // Filesystem / plist helpers
    // ---------------------------------------------------------------------

    var fs = {};
    fs.raw = {
        readBase64: function (p) { return lara.readFileBase64(String(p)); },
        readText: function (p) { return lara.readFile(String(p)); },
        writeBase64: function (p, b64) { return lara.writeFileBase64(String(p), String(b64)); },
        writeText: function (p, t) { return lara.writeFile(String(p), String(t)); },
        plistRead: function (p) { return lara.plistRead(String(p)); },
        plistWrite: function (p, v) { return lara.plistWrite(String(p), v); },
        plistSet: function (p, k, v) { return lara.plistSet(String(p), String(k), v); },
        plistRemove: function (p, k) { return lara.plistRemove(String(p), String(k)); },
        listdir: function (p, l) { return lara.listdir(String(p), l); },
        stat: function (p) { return lara.stat(String(p)); },
        remove: function (p) { return lara.remove(String(p)); },
        mkdir: function (p) { return lara.mkdir(String(p)); },
        rename: function (a, b) { return lara.rename(String(a), String(b)); },
        copy: function (a, b) { return lara.copy(String(a), String(b)); }
    };
    fs.home = function () { return lara.home(); };
    fs.backupDir = function () { return fs.home() + '/Documents/USBDebugBackups'; };
    fs.exists = function (path) { return !!lara.fileExists(String(path)); };
    fs.stat = function (path) { return lara.stat(String(path)); };
    fs.isDir = function (path) {
        try {
            var s = lara.stat(String(path));
            return !!(s && s.exists && String(s.type || '').indexOf('Directory') >= 0);
        } catch (e) { return false; }
    };
    fs.listdir = function (path, limit) {
        return lara.listdir(String(path), limit === undefined ? 1000 : limit);
    };
    fs.ls = fs.entries = function (path, limit) {
        var r = fs.listdir(path, limit);
        if (!r) return [];
        if (Array.isArray(r)) return r;
        return r.entries || [];
    };
    fs.readBase64 = function (path) { return lara.readFileBase64(String(path)); };
    fs.readText = function (path) { return lara.readFile(String(path)); };
    fs.readBytes = function (path, maxBytes) {
        maxBytes = maxBytes === undefined ? 64 * 1024 * 1024 : Number(maxBytes);
        try {
            var s = fs.stat(path);
            var size = s && (s.fmSize !== undefined ? s.fmSize : s.kernelSize);
            if (size !== undefined && size !== null && size > maxBytes) {
                throw new Error('file too large: ' + size + ' > ' + maxBytes);
            }
        } catch (e) {
            if (String(e).indexOf('file too large') >= 0) throw e;
        }
        return X.base64ToBytes(fs.readBase64(path));
    };
    fs.readRange = function (path, offset, length, maxBytes) {
        var b = fs.readBytes(path, maxBytes === undefined ? 64 * 1024 * 1024 : maxBytes);
        offset = Number(offset || 0);
        if (length === undefined) return b.slice(offset);
        return b.slice(offset, offset + Number(length));
    };
    fs.readJSON = function (path) { return JSON.parse(fs.readText(path)); };
    fs.backups = function () { return lara.backups(); };
    fs.backup = function (path, opts) {
        opts = opts || {};
        var b64 = lara.readFileBase64(String(path));
        var base = String(path).replace(/\/+$/, '').split('/').pop() || 'file';
        base = base.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120);
        var dir = opts.dir || fs.backupDir();
        try { lara.mkdir(dir); } catch (e) {}
        var dest = dir + '/' + Date.now() + '_' + X.randomHex(4) + '_' + base;
        lara.writeFileBase64(dest, b64);
        return dest;
    };
    fs._writeGuard = function (path, opts) {
        opts = opts || {};
        var exists = fs.exists(path);
        if (exists && !opts.force) {
            throw new Error('refusing to overwrite existing path ' + path + ' (pass {force:true})');
        }
        var backupPath = null;
        if (exists && opts.backup !== false) {
            try { backupPath = fs.backup(path); }
            catch (e) {
                if (!opts.ignoreBackup) throw new Error('backup failed, refusing overwrite: ' + e);
            }
        }
        return { exists: exists, backup: backupPath };
    };
    fs.writeBase64 = function (path, b64, opts) {
        var guard = fs._writeGuard(path, opts);
        var r = lara.writeFileBase64(String(path), String(b64));
        return { ok: true, path: String(path), backup: guard.backup, existed: guard.exists, result: r };
    };
    fs.writeBytes = function (path, bytes, opts) {
        return fs.writeBase64(path, X.bytesToBase64(toByteArray(bytes)), opts);
    };
    fs.writeText = function (path, text, opts) {
        return fs.writeBytes(path, bytesFromString(String(text)), opts);
    };
    fs.writeJSON = function (path, value, opts) {
        opts = opts || {};
        var text = JSON.stringify(value, null, opts.pretty === false ? 0 : 2);
        return fs.writeText(path, text, opts);
    };
    fs.plistRead = function (path) { return lara.plistRead(String(path)); };
    fs.plistWrite = function (path, value, opts) {
        var guard = fs._writeGuard(path, opts);
        var r = lara.plistWrite(String(path), value);
        return { ok: true, path: String(path), backup: guard.backup, existed: guard.exists, result: r };
    };
    fs.plistSet = function (path, keyPath, value, opts) {
        var guard = fs._writeGuard(path, opts);
        var r = lara.plistSet(String(path), String(keyPath), value);
        return { ok: true, path: String(path), key: String(keyPath), backup: guard.backup, existed: guard.exists, result: r };
    };
    fs.plistRemove = function (path, keyPath, opts) {
        var guard = fs._writeGuard(path, opts);
        var r = lara.plistRemove(String(path), String(keyPath));
        return { ok: true, path: String(path), key: String(keyPath), backup: guard.backup, existed: guard.exists, result: r };
    };
    fs.plistGet = function (path, keyPath, opts) {
        var root = fs.plistRead(path);
        if (keyPath === undefined || keyPath === null || keyPath === '') return root;
        var parts = String(keyPath).split('.');
        var cur = root;
        for (var i = 0; i < parts.length; i++) {
            if (cur === null || cur === undefined) break;
            var key = parts[i];
            if (Array.isArray(cur) && /^\d+$/.test(key)) cur = cur[parseInt(key, 10)];
            else cur = cur[key];
        }
        if (cur === undefined && opts && Object.prototype.hasOwnProperty.call(opts, 'default')) return opts.default;
        return cur;
    };
    fs.remove = function (path, opts) {
        opts = opts || {};
        if (!opts.force) throw new Error('refusing to remove ' + path + ' (pass {force:true})');
        var backupPath = null;
        if (fs.exists(path) && opts.backup !== false) {
            try {
                if (!fs.isDir(path)) backupPath = fs.backup(path);
            } catch (e) {
                if (!opts.ignoreBackup) throw new Error('backup before remove failed: ' + e);
            }
        }
        var r = lara.remove(String(path));
        return { ok: true, path: String(path), backup: backupPath, result: r };
    };
    fs.mkdir = function (path) { return lara.mkdir(String(path)); };
    fs.rename = function (from, to, opts) {
        opts = opts || {};
        if (fs.exists(to)) {
            if (!opts.force) throw new Error('refusing to overwrite existing destination ' + to + ' (pass {force:true})');
            if (opts.backup !== false) { try { fs.backup(to); } catch (e) { if (!opts.ignoreBackup) throw e; } }
            lara.remove(String(to));
        }
        var r = lara.rename(String(from), String(to));
        return { ok: true, from: String(from), to: String(to), result: r };
    };
    fs.copy = function (from, to, opts) {
        opts = opts || {};
        if (fs.exists(to)) {
            if (!opts.force) throw new Error('refusing to overwrite existing destination ' + to + ' (pass {force:true})');
            if (opts.backup !== false) { try { fs.backup(to); } catch (e) { if (!opts.ignoreBackup) throw e; } }
            lara.remove(String(to));
        }
        var r = lara.copy(String(from), String(to));
        return { ok: true, from: String(from), to: String(to), result: r };
    };
    fs.tree = function (root, opts) {
        opts = opts || {};
        var maxEntries = capNumber(opts.max === undefined ? 500 : opts.max, 1, 10000, 'max');
        var maxDepth = capNumber(opts.depth === undefined ? 3 : opts.depth, 0, 16, 'depth');
        root = String(root).replace(/\/+$/, '') || '/';
        var out = [];
        var queue = [{ path: root, depth: 0 }];
        while (queue.length && out.length < maxEntries) {
            var cur = queue.shift();
            var entries = [];
            try { entries = fs.ls(cur.path, 1000); } catch (e) { continue; }
            for (var i = 0; i < entries.length && out.length < maxEntries; i++) {
                var e = entries[i];
                var full = cur.path === '/' ? '/' + e.name : cur.path + '/' + e.name;
                out.push({ path: full, name: e.name, isDir: !!e.isDir, type: e.kind || e.type, depth: cur.depth + 1 });
                if (e.isDir && cur.depth < maxDepth) queue.push({ path: full, depth: cur.depth + 1 });
            }
        }
        return out;
    };
    fs.find = function (root, match, opts) {
        opts = opts || {};
        var entries = fs.tree(root, opts);
        var re = match instanceof RegExp ? match : null;
        var out = [];
        for (var i = 0; i < entries.length; i++) {
            var p = entries[i].path;
            if (re) { if (re.test(p)) out.push(p); }
            else if (p.indexOf(String(match)) >= 0) out.push(p);
            if (opts.maxResults && out.length >= opts.maxResults) break;
        }
        return out;
    };
    fs.diffBytes = function (a, b, opts) { return util.diffBytes(a, b, opts); };
    fs.diff = function (pathA, pathB, opts) {
        var a = fs.readBytes(pathA), b = fs.readBytes(pathB);
        var d = util.diffBytes(a, b, opts);
        d.pathA = String(pathA); d.pathB = String(pathB);
        return d;
    };
    fs.checksums = function (path) {
        var b = fs.readBytes(path);
        return { path: String(path), size: b.length, sha1: X.sha1(b), sha256: X.sha256(b) };
    };
    fs.hexdump = function (path, offset, length) {
        offset = Number(offset || 0);
        var b = fs.readRange(path, offset, length);
        return X.hexdump(b, X.add(offset, 0));
    };
    fs.rcBackup = function (process, path, opts) {
        opts = opts || {};
        var max = opts.maxBytes === undefined ? 16 * 1024 * 1024 : Number(opts.maxBytes);
        var size = Number(rc.fileSize(process, path));
        if (!isFinite(size) || size < 0) throw new Error('invalid target file size for ' + path);
        if (size > max) throw new Error('target file too large to backup: ' + size + ' > ' + max);
        var b64 = lara.rc.readBase64(String(process), String(path), String(size));
        var base = String(path).split('/').pop() || 'file';
        base = base.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80);
        var dir = fs.backupDir();
        try { lara.mkdir(dir); } catch (e) {}
        var dest = dir + '/' + Date.now() + '_' + X.randomHex(4) + '_rc_' +
                   String(process).replace(/[^A-Za-z0-9._-]/g, '_') + '_' + base;
        lara.writeFileBase64(dest, b64);
        return dest;
    };

    fs.restore = function (backupPath, targetPath, opts) {
        opts = opts || {};
        var bytes = fs.readBytes(backupPath);
        var res = fs.writeBytes(targetPath, bytes, { force: opts.force, backup: opts.backup });
        res.restoredFrom = String(backupPath);
        return res;
    };

    X.fs = fs;

    // ---------------------------------------------------------------------
    // System / process app helpers
    // ---------------------------------------------------------------------

    var sys = {};
    sys.diag = function () { return lara.diag(); };
    sys.status = function () { return X.status(); };
    sys.ready = function () { return X.ready(); };
    sys.backups = function () { return lara.backups(); };
    sys.uptime = function () { try { return lara.diag().uptimeSeconds; } catch (e) { return null; } };
    sys.time = function () { return Date.now(); };
    sys.pid = function () { return host.getpid(); };
    sys.getpid = sys.pid;
    sys.getuid = function () { return Number(host.call('getuid', [])); };
    sys.geteuid = function () { return Number(host.call('geteuid', [])); };
    sys.getgid = function () { return Number(host.call('getgid', [])); };
    sys.getegid = function () { return Number(host.call('getegid', [])); };
    sys.hostname = function () {
        var buf = host.alloc(256);
        try {
            var r = host.call('gethostname', [buf, 256]);
            if (Number(r) !== 0) throw new Error('gethostname failed');
            return host.readCString(buf, 256);
        } finally { try { host.free(buf); } catch (e) {} }
    };
    sys.getenv = function (name) {
        return host.withString(name, function (p) {
            var v = host.call('getenv', [p]);
            return v ? host.readCString(v, 65536) : null;
        });
    };
    sys.setenv = function (name, value) {
        var pn = host.allocString(name);
        var pv = host.allocString(String(value));
        try { return Number(host.call('setenv', [pn, pv, 1])) === 0; }
        finally { try { host.free(pn); } catch (e) {} try { host.free(pv); } catch (e) {} }
    };
    sys.unsetenv = function (name) {
        return host.withString(name, function (p) {
            return Number(host.call('unsetenv', [p])) === 0;
        });
    };
    sys.sleep = function (ms) {
        lara.sleep(Math.min(60000, Math.max(0, Number(ms || 0))));
    };
    sys.waitFor = function (fn, opts) {
        opts = opts || {};
        var timeout = opts.timeoutMs === undefined ? 5000 : Number(opts.timeoutMs);
        var interval = opts.intervalMs === undefined ? 100 : Number(opts.intervalMs);
        var start = Date.now();
        var last = null;
        while (Date.now() - start <= timeout) {
            try {
                last = fn();
                if (last) return last;
            } catch (e) { last = e; }
            try { lara.sleep(interval); } catch (e) {}
        }
        return false;
    };
    sys.retry = function (fn, opts) {
        opts = opts || {};
        var attempts = Math.max(1, Number(opts.attempts || 3));
        var interval = Number(opts.intervalMs === undefined ? 100 : opts.intervalMs);
        var lastErr = null;
        for (var i = 0; i < attempts; i++) {
            try { return fn(i); }
            catch (e) {
                lastErr = e;
                if (i + 1 < attempts && interval > 0) { try { lara.sleep(interval); } catch (e2) {} }
            }
        }
        throw lastErr;
    };
    sys.cmd = function (action, params) { return lara.cmd(String(action), params || {}); };
    sys.os = function () {
        var d = sys.diag();
        return { os: d.os, machine: d.machine, version: d.version, build: d.build };
    };
    X.sys = sys;

    var apps = {};
    apps.list = function (search) {
        return lara.procList(search === undefined ? '' : String(search));
    };
    apps.processes = apps.list;
    apps.exists = function (name) {
        try { return !!lara.procExists(String(name)); } catch (e) { return false; }
    };
    apps.pidOf = function (name) { return lara.pidOf(String(name)); };
    apps.find = function (nameOrPid) {
        var list = lara.procList('');
        for (var i = 0; i < list.length; i++) {
            if (typeof nameOrPid === 'number' ? list[i].pid === nameOrPid : list[i].name === String(nameOrPid)) {
                return { pid: list[i].pid, uid: list[i].uid, gid: list[i].gid,
                         name: list[i].name, kaddr: X.u64(lara.stripPtr(list[i].kaddr)) };
            }
        }
        return null;
    };
    apps.notify = function (name) { return lara.notify(String(name)); };
    apps.waitFor = function (name, opts) {
        opts = opts || {};
        var timeout = opts.timeoutMs === undefined ? 5000 : Number(opts.timeoutMs);
        var interval = opts.intervalMs === undefined ? 100 : Number(opts.intervalMs);
        var start = Date.now();
        while (Date.now() - start <= timeout) {
            if (apps.exists(name)) return true;
            try { lara.sleep(interval); } catch (e) {}
        }
        return apps.exists(name);
    };
    apps.ensureRunning = function (name, opts) {
        opts = opts || {};
        if (apps.exists(name)) return true;
        var notify = opts.notify;
        if (notify === undefined) {
            var preset = rc.presets[name];
            notify = preset ? preset.notify : null;
        }
        if (typeof notify === 'string') notify = [notify];
        if (notify && notify.length) {
            for (var i = 0; i < notify.length; i++) {
                try { lara.notify(notify[i]); } catch (e) {}
            }
        }
        return apps.waitFor(name, opts);
    };
    apps.spawn = apps.ensureRunning;
    apps.names = function () {
        var list = lara.procList('');
        var seen = {}, names = [];
        for (var i = 0; i < list.length; i++) {
            if (!seen[list[i].name]) { seen[list[i].name] = true; names.push(list[i].name); }
        }
        return names.sort();
    };
    X.apps = apps;

    // ---------------------------------------------------------------------
    // Utility / crypto namespace (aliases + diff/deep helpers)
    // ---------------------------------------------------------------------

    var util = {};
    util.big = X.big; util.u64 = X.u64; util.i64 = X.i64;
    util.hx = X.hx; util.dec = X.dec; util.num = X.num;
    util.add = X.add; util.sub = X.sub; util.off = X.off;
    util.alignDown = X.alignDown; util.alignUp = X.alignUp;
    util.bytesFromString = X.bytesFromString;
    util.stringFromBytes = X.stringFromBytes;
    util.cstrBytes = X.cstrBytes;
    util.bytesToCString = X.bytesToCString;
    util.bytesToHex = X.bytesToHex;
    util.hexToBytes = X.hexToBytes;
    util.bytesToBase64 = X.bytesToBase64;
    util.base64ToBytes = X.base64ToBytes;
    util.concatBytes = X.concatBytes;
    util.findBytes = X.findBytes;
    util.findAllBytes = X.findAllBytes;
    util.bytesEqual = X.bytesEqual;
    util.compareBytes = X.compareBytes;
    util.bytesSlice = X.bytesSlice;
    util.bytesPad = X.bytesPad;
    util.hexdump = X.hexdump;
    util.padHex = X.padHex;
    util.rdU8 = X.rdU8; util.rdU16 = X.rdU16; util.rdU32 = X.rdU32; util.rdU64 = X.rdU64;
    util.rdU16BE = X.rdU16BE; util.rdU32BE = X.rdU32BE; util.rdU64BE = X.rdU64BE;
    util.rdS8 = X.rdS8; util.rdS16 = X.rdS16; util.rdS32 = X.rdS32; util.rdS64 = X.rdS64;
    util.rdF32 = X.rdF32; util.rdF64 = X.rdF64;
    util.wrU16 = X.wrU16; util.wrU16BE = X.wrU16BE; util.wrU32 = X.wrU32;
    util.wrU32BE = X.wrU32BE; util.wrU64 = X.wrU64; util.wrU64BE = X.wrU64BE;
    util.wrF32 = X.wrF32; util.wrF64 = X.wrF64;
    util.sha1 = X.sha1; util.sha256 = X.sha256; util.hmacSha256 = X.hmacSha256;
    util.sha1Bytes = X.sha1Bytes; util.sha256Bytes = X.sha256Bytes;
    util.hmacSha256Bytes = X.hmacSha256Bytes;
    util.randomHex = X.randomHex;
    util.assert = assertCond;
    util.capNumber = capNumber;
    util.deepClone = function (v) { return JSON.parse(JSON.stringify(v)); };
    util.deepEqual = function (a, b) {
        if (a === b) return true;
        if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
        var ka = Object.keys(a), kb = Object.keys(b);
        if (ka.length !== kb.length) return false;
        for (var i = 0; i < ka.length; i++) {
            if (!Object.prototype.hasOwnProperty.call(b, ka[i])) return false;
            if (!util.deepEqual(a[ka[i]], b[ka[i]])) return false;
        }
        return true;
    };
    util.diffBytes = function (a, b, opts) {
        opts = opts || {};
        a = toByteArray(a); b = toByteArray(b);
        var maxDiffs = opts.maxDiffs === undefined ? 64 : Number(opts.maxDiffs);
        var n = Math.max(a.length, b.length);
        var diffs = [];
        var first = -1;
        for (var i = 0; i < n; i++) {
            var av = i < a.length ? (a[i] & 255) : null;
            var bv = i < b.length ? (b[i] & 255) : null;
            if (av !== bv) {
                if (first < 0) first = i;
                if (diffs.length < maxDiffs) diffs.push({ offset: i, a: av, b: bv });
            }
        }
        return { equal: first < 0 && a.length === b.length, lengthA: a.length, lengthB: b.length,
                 firstDiff: first, diffs: diffs, truncated: diffs.length >= maxDiffs };
    };
    util.diffObjects = function (a, b, opts) {
        opts = opts || {};
        var maxDiffs = opts.maxDiffs === undefined ? 128 : Number(opts.maxDiffs);
        var out = [];
        function walk(x, y, path) {
            if (out.length >= maxDiffs) return;
            if (x === y) return;
            var tx = x === null ? 'null' : (Array.isArray(x) ? 'array' : typeof x);
            var ty = y === null ? 'null' : (Array.isArray(y) ? 'array' : typeof y);
            if (tx !== ty || (tx !== 'object' && tx !== 'array')) {
                out.push({ path: path, a: x, b: y });
                return;
            }
            if (tx === 'array') {
                var len = Math.max(x.length, y.length);
                for (var i = 0; i < len; i++) {
                    walk(x[i], y[i], path + '[' + i + ']');
                    if (out.length >= maxDiffs) return;
                }
                return;
            }
            var keys = {};
            Object.keys(x).forEach(function (k) { keys[k] = true; });
            Object.keys(y).forEach(function (k) { keys[k] = true; });
            Object.keys(keys).forEach(function (k) {
                walk(x[k], y[k], path ? path + '.' + k : k);
            });
        }
        walk(a, b, '');
        return out;
    };
    util.tryCall = function (fn, fallback) {
        try { return { ok: true, value: fn() }; }
        catch (e) { return { ok: false, error: String(e), fallback: fallback }; }
    };
    util.attempt = function (fn, fallback) {
        try { return fn(); } catch (e) { return fallback; }
    };
    util.withRestore = function (getValue, setValue, fn) {
        var saved = getValue();
        try { return fn(saved); }
        finally { setValue(saved); }
    };
    X.util = util;
    X.crypto = {
        sha1: X.sha1, sha256: X.sha256, hmacSha256: X.hmacSha256,
        sha1Bytes: X.sha1Bytes, sha256Bytes: X.sha256Bytes,
        hmacSha256Bytes: X.hmacSha256Bytes, randomHex: X.randomHex
    };
    X.mach = mach;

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
    X.diagnostics = function () {
        var d = X.status();
        var out = { toolkit: X.__toolkit, diag: d, ready: X.ready(), namespaces: [] };
        var names = ['host', 'kernel', 'rc', 'objc', 'mach', 'fs', 'sys', 'apps', 'util', 'crypto'];
        for (var i = 0; i < names.length; i++) if (X[names[i]]) out.namespaces.push(names[i]);
        return out;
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
        check('utf8.invalid', X.stringFromBytes([0xff, 0x61, 0xfe]) === '\uFFFD' + 'a' + '\uFFFD');
        check('base64', X.bytesToHex(X.base64ToBytes(X.bytesToBase64([0, 1, 2, 250, 255]))) === '000102faff');
        check('version', X.__toolkit === '2026-12-28.2', X.__toolkit);
        check('namespaces', !!(X.util && X.crypto && X.fs && X.sys && X.apps && X.mach && X.objc &&
                               X.objc.invoke && X.host.objc && X.kernel.taskThreads && X.rc.vmRegions));
        check('endian', X.rdU16(X.wrU16(0x1234), 0) === 0x1234 &&
                        X.rdU32BE(X.wrU32BE(0x12345678), 0) === 0x12345678 &&
                        X.rdU64BE(X.wrU64BE(0x0102030405060708n), 0) === 0x0102030405060708n);
        check('signed', X.rdS8([0xff], 0) === -1 && X.rdS16([0x00, 0x80], 0) === -32768 &&
                       X.rdS32([0xff, 0xff, 0xff, 0xff], 0) === -1 &&
                       X.rdS64(X.wrU64(-5n), 0) === -5n);
        check('float', Math.abs(X.rdF64(X.wrF64(3.25), 0) - 3.25) < 1e-12 &&
                       Math.abs(X.rdF32(X.wrF32(-1.5), 0) + 1.5) < 1e-6);
        check('hmacSha256', X.hmacSha256('key', 'The quick brown fox jumps over the lazy dog') ===
              'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8',
              X.hmacSha256('key', 'The quick brown fox jumps over the lazy dog'));
        try {
            var enc = X.objc.parseEncoding('@16@0:8q16');
            check('objc.parseEncoding', enc.returnType.kind === 'object' &&
                  enc.explicitArgCount === 1 && enc.args[2].kind === 'longlong', enc);
            var signEnc = X.objc.parseEncoding('+@16@0:8');
            check('objc.methodSign', signEnc.returnType.kind === 'object' &&
                  signEnc.explicitArgCount === 0 &&
                  X.objc.sanitizeEncoding('+@16@0:8') === '@16@0:8',
                  { signEnc: signEnc, sanitized: X.objc.sanitizeEncoding('+@16@0:8') });
            var minusEnc = X.objc.parseEncoding('- i16@0:8');
            check('objc.methodSignMinus', minusEnc.returnType.kind === 'int' &&
                  minusEnc.explicitArgCount === 0, minusEnc);
            var st = X.objc.parseType('{CGPoint="x"d"y"d}');
            check('objc.structType', st.kind === 'struct' && st.size === 16 &&
                  st.fields.length === 2 && st.fields[1].offset === 8, st);
            check('objc.codec', X.objc.decode(st, X.objc.encode(st, { x: 1.5, y: -2.25 }), 0).y === -2.25);
            var boolEnc = X.objc.parseEncoding('B16@0:8B16@24');
            check('objc.encodeArgs', boolEnc.explicitArgCount === 2 &&
                  X.objc.encode(boolEnc.args[2], true)[0] === 1 &&
                  X.rdU64(X.objc.encode(boolEnc.args[3], 0x1234n), 0) === 0x1234n);
        } catch (e) { check('objc.codec', false, String(e)); }
        try {
            var hdr = X.concatBytes([
                X.wrU32(0xFEEDFACF), X.wrU32(0x0100000C), X.wrU32(0), X.wrU32(2),
                X.wrU32(1), X.wrU32(72), X.wrU32(0), X.wrU32(0)
            ]);
            var seg = X.concatBytes([
                X.wrU32(0x19), X.wrU32(72), X.bytesPad(X.cstrBytes('__TEXT'), 16, 0),
                X.wrU64(0x100000000n), X.wrU64(0x1000n), X.wrU64(0n), X.wrU64(0x1000n),
                X.wrU32(7), X.wrU32(5), X.wrU32(0), X.wrU32(0)
            ]);
            var mo = X.mach.parse(X.concatBytes([hdr, seg]), 0x100000000n);
            check('mach.parse', mo.segments.length === 1 && mo.segments[0].name === '__TEXT' &&
                  mo.fileOffToAddr(0x10) === 0x100000010n && mo.addrToFileOff(0x100000020n) === 0x20n, mo.segments);
        } catch (e) { check('mach.parse', false, String(e)); }
        try {
            var dd = X.util.diffBytes([1, 2, 3], [1, 4, 3]);
            check('util.diffBytes', !dd.equal && dd.firstDiff === 1 &&
                  X.util.deepEqual({ a: [1, 2] }, { a: [1, 2] }) &&
                  X.util.diffObjects({ a: 1, b: 2 }, { a: 1, b: 3 }).length === 1);
        } catch (e) { check('util.diff', false, String(e)); }
        try {
            var p = host.allocString('lara-toolkit');
            var s = host.readCString(p, 64);
            host.free(p);
            check('host.allocString/readCString', s === 'lara-toolkit', s);
        } catch (e) { check('host.allocString/readCString', false, String(e)); }
        try {
            check('host.readPtrArray(0)', host.readPtrArray(0, 0).length === 0 &&
                                          host.readCStringArray(0, 0).length === 0);
        } catch (e) { check('host.readPtrArray(0)', false, String(e)); }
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
