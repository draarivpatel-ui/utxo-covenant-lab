/*
 * utxo-covenant-lab / src/crypto.js
 * Zero-dependency hash and secp256k1 primitives for the stack VM.
 *
 * Loads as a classic browser script (sets globalThis.UTXOCrypto) and as a
 * Node CommonJS module (module.exports). No network calls, no randomness,
 * no external packages. All signing is deterministic (RFC 6979).
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOCrypto = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function toBytes(value) {
    if (value instanceof Uint8Array) return value;
    if (Array.isArray(value)) return Uint8Array.from(value);
    if (typeof value === 'string') return hexToBytes(value);
    throw new TypeError('expected bytes');
  }

  function hexToBytes(hex) {
    var h = String(hex).replace(/^0x/i, '').replace(/\s+/g, '');
    if (h.length % 2 !== 0) throw new TypeError('odd-length hex string');
    if (!/^[0-9a-f]*$/i.test(h)) throw new TypeError('invalid hex string');
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    var b = toBytes(bytes), s = '';
    for (var i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }

  function utf8ToBytes(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
    var out = [], i, c;
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return Uint8Array.from(out);
  }

  function concat() {
    var parts = [], total = 0, i;
    for (i = 0; i < arguments.length; i++) {
      parts[i] = toBytes(arguments[i]);
      total += parts[i].length;
    }
    var out = new Uint8Array(total), at = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], at); at += parts[i].length; }
    return out;
  }

  var H256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function rol(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function add32() {
    var s = 0;
    for (var i = 0; i < arguments.length; i++) s = (s + arguments[i]) >>> 0;
    return s;
  }

  function paddedBlocks(msg, endian) {
    var bitLen = msg.length * 8;
    var total = Math.ceil((msg.length + 9) / 64) * 64;
    var buf = new Uint8Array(total);
    buf.set(msg);
    buf[msg.length] = 0x80;
    var dv = new DataView(buf.buffer);
    var hi = Math.floor(bitLen / 4294967296), lo = bitLen >>> 0;
    if (endian === 'le') { dv.setUint32(total - 8, lo, true); dv.setUint32(total - 4, hi, true); }
    else { dv.setUint32(total - 8, hi, false); dv.setUint32(total - 4, lo, false); }
    return { buf: buf, dv: dv, blocks: total / 64 };
  }

  function sha256(input) {
    var p = paddedBlocks(toBytes(input), 'be');
    var w = new Uint32Array(64), h = H256.slice();
    for (var blk = 0; blk < p.blocks; blk++) {
      var off = blk * 64, i;
      for (i = 0; i < 16; i++) w[i] = p.dv.getUint32(off + i * 4, false);
      for (i = 16; i < 64; i++) {
        var s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
        var s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
        w[i] = add32(w[i - 16], s0, w[i - 7], s1);
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
        var ch = ((e & f) ^ (~e & g)) >>> 0;
        var t1 = add32(hh, S1, ch, K256[i], w[i]);
        var S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
        var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        var t2 = add32(S0, maj);
        hh = g; g = f; f = e; e = add32(d, t1); d = c; c = b; b = a; a = add32(t1, t2);
      }
      h[0] = add32(h[0], a); h[1] = add32(h[1], b); h[2] = add32(h[2], c);
      h[3] = add32(h[3], d); h[4] = add32(h[4], e); h[5] = add32(h[5], f);
      h[6] = add32(h[6], g); h[7] = add32(h[7], hh);
    }
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (var j = 0; j < 8; j++) odv.setUint32(j * 4, h[j], false);
    return out;
  }

  function sha1(input) {
    var p = paddedBlocks(toBytes(input), 'be');
    var w = new Uint32Array(80);
    var h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for (var blk = 0; blk < p.blocks; blk++) {
      var off = blk * 64, i;
      for (i = 0; i < 16; i++) w[i] = p.dv.getUint32(off + i * 4, false);
      for (i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
      for (i = 0; i < 80; i++) {
        var fn, kk;
        if (i < 20) { fn = (b & c) | (~b & d); kk = 0x5a827999; }
        else if (i < 40) { fn = b ^ c ^ d; kk = 0x6ed9eba1; }
        else if (i < 60) { fn = (b & c) | (b & d) | (c & d); kk = 0x8f1bbcdc; }
        else { fn = b ^ c ^ d; kk = 0xca62c1d6; }
        var t = add32(rol(a, 5), fn >>> 0, e, kk, w[i]);
        e = d; d = c; c = rol(b, 30); b = a; a = t;
      }
      h[0] = add32(h[0], a); h[1] = add32(h[1], b); h[2] = add32(h[2], c);
      h[3] = add32(h[3], d); h[4] = add32(h[4], e);
    }
    var out = new Uint8Array(20), odv = new DataView(out.buffer);
    for (var j = 0; j < 5; j++) odv.setUint32(j * 4, h[j], false);
    return out;
  }

  var RR1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
  var RR2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
  var SS1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
  var SS2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
  var KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
  var KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

  function ripemdF(j, x, y, z) {
    if (j < 16) return (x ^ y ^ z) >>> 0;
    if (j < 32) return ((x & y) | (~x & z)) >>> 0;
    if (j < 48) return ((x | ~y) ^ z) >>> 0;
    if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
    return (x ^ (y | ~z)) >>> 0;
  }

  function ripemd160(input) {
    var p = paddedBlocks(toBytes(input), 'le');
    var h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    var X = new Uint32Array(16);
    for (var blk = 0; blk < p.blocks; blk++) {
      var off = blk * 64, i;
      for (i = 0; i < 16; i++) X[i] = p.dv.getUint32(off + i * 4, true);
      var al = h[0], bl = h[1], cl = h[2], dl = h[3], el = h[4];
      var ar = h[0], br = h[1], cr = h[2], dr = h[3], er = h[4];
      for (var j = 0; j < 80; j++) {
        var k = j >> 4;
        var t = add32(rol(add32(al, ripemdF(j, bl, cl, dl), X[RR1[j]], KL[k]), SS1[j]), el);
        al = el; el = dl; dl = rol(cl, 10); cl = bl; bl = t;
        var tr = add32(rol(add32(ar, ripemdF(79 - j, br, cr, dr), X[RR2[j]], KR[k]), SS2[j]), er);
        ar = er; er = dr; dr = rol(cr, 10); cr = br; br = tr;
      }
      var tmp = add32(h[1], cl, dr);
      h[1] = add32(h[2], dl, er);
      h[2] = add32(h[3], el, ar);
      h[3] = add32(h[4], al, br);
      h[4] = add32(h[0], bl, cr);
      h[0] = tmp;
    }
    var out = new Uint8Array(20), odv = new DataView(out.buffer);
    for (var q = 0; q < 5; q++) odv.setUint32(q * 4, h[q], true);
    return out;
  }

  function sha256d(b) { return sha256(sha256(toBytes(b))); }
  function hash256(b) { return sha256d(b); }
  function hash160(b) { return ripemd160(sha256(toBytes(b))); }
  function sha256Hex(b) { return bytesToHex(sha256(b)); }

  function hmacSha256(key, message) {
    var k = toBytes(key), m = toBytes(message), block = 64;
    if (k.length > block) k = sha256(k);
    var ipad = new Uint8Array(block), opad = new Uint8Array(block), i;
    for (i = 0; i < block; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36; opad[i] = kb ^ 0x5c;
    }
    return sha256(concat(opad, sha256(concat(ipad, m))));
  }

  /* ---- secp256k1 over BigInt, Jacobian coordinates ---- */
  var P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  var N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  var GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
  var GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
  var HALF_N = N >> 1n;

  function mod(a, m) { var r = a % m; return r < 0n ? r + m : r; }
  function modPow(base, exp, m) {
    var b = mod(base, m), e = exp, r = 1n;
    while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
    return r;
  }
  function modInv(a, m) { return modPow(a, m - 2n, m); }

  var G = { X: GX, Y: GY, Z: 1n };
  var INF = { X: 0n, Y: 1n, Z: 0n };

  function jDouble(q) {
    if (q.Z === 0n || q.Y === 0n) return INF;
    var A = (q.X * q.X) % P;
    var B = (q.Y * q.Y) % P;
    var C = (B * B) % P;
    var xb = mod(q.X + B, P);
    var D = mod(2n * mod(xb * xb - A - C, P), P);
    var E = mod(3n * A, P);
    var F = (E * E) % P;
    var X3 = mod(F - 2n * D, P);
    var Y3 = mod(E * mod(D - X3, P) - 8n * C, P);
    var Z3 = mod(2n * q.Y * q.Z, P);
    return { X: X3, Y: Y3, Z: Z3 };
  }

  function jAdd(q1, q2) {
    if (q1.Z === 0n) return q2;
    if (q2.Z === 0n) return q1;
    var z1z1 = (q1.Z * q1.Z) % P, z2z2 = (q2.Z * q2.Z) % P;
    var u1 = (q1.X * z2z2) % P, u2 = (q2.X * z1z1) % P;
    var s1 = (q1.Y * z2z2 * q2.Z) % P, s2 = (q2.Y * z1z1 * q1.Z) % P;
    var H = mod(u2 - u1, P);
    var r = mod(2n * mod(s2 - s1, P), P);
    if (H === 0n) {
      if (r === 0n) return jDouble(q1);
      return INF;
    }
    var I = (2n * H * (2n * H)) % P;
    var J = (H * I) % P;
    var V = (u1 * I) % P;
    var X3 = mod(r * r - J - 2n * V, P);
    var Y3 = mod(r * mod(V - X3, P) - 2n * s1 * J, P);
    var Z3 = mod(mod((q1.Z + q2.Z) * (q1.Z + q2.Z) - z1z1 - z2z2, P) * H, P);
    return { X: X3, Y: Y3, Z: Z3 };
  }

  function scalarMul(k, point) {
    var kk = mod(k, N), result = INF, addend = point;
    while (kk > 0n) {
      if (kk & 1n) result = jAdd(result, addend);
      addend = jDouble(addend);
      kk >>= 1n;
    }
    return result;
  }

  function affine(q) {
    if (q.Z === 0n) return null;
    var zi = modInv(q.Z, P), zi2 = (zi * zi) % P;
    return { x: (q.X * zi2) % P, y: (q.Y * zi2 * zi) % P };
  }

  function bigintToBytes(n, len) {
    var out = new Uint8Array(len), v = n;
    for (var i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
    return out;
  }
  function bytesToBigint(b, littleEndian) {
    if (typeof b === 'bigint') return b;
    var a = toBytes(b), v = 0n, i;
    if (littleEndian) { for (i = a.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(a[i]); }
    else { for (i = 0; i < a.length; i++) v = (v << 8n) | BigInt(a[i]); }
    return v;
  }

  function pubkeyFromPrivate(d) {
    var q = affine(scalarMul(d, G));
    if (!q) throw new Error('invalid private key');
    var prefix = q.y & 1n ? 0x03 : 0x02;
    return concat(Uint8Array.of(prefix), bigintToBytes(q.x, 32));
  }

  function pubkeyToPoint(pk) {
    var b = toBytes(pk);
    if (b.length === 65 && b[0] === 0x04) {
      var ux = bytesToBigint(b.slice(1, 33), false), uy = bytesToBigint(b.slice(33, 65), false);
      if (ux >= P || uy >= P || mod(uy * uy - ux * ux * ux - 7n, P) !== 0n) {
        throw new Error('public key not on curve');
      }
      return { X: ux, Y: uy, Z: 1n };
    }
    if (b.length !== 33 || (b[0] !== 0x02 && b[0] !== 0x03)) throw new Error('invalid public key');
    var x = bytesToBigint(b.slice(1, 33), false);
    if (x >= P) throw new Error('public key x out of range');
    var alpha = mod(x * x * x + 7n, P);
    var y = modPow(alpha, (P + 1n) / 4n, P);
    if ((y * y) % P !== alpha) throw new Error('public key not on curve');
    var wantOdd = b[0] === 0x03;
    if ((y & 1n) === 1n !== wantOdd) y = P - y;
    return { X: x, Y: y, Z: 1n };
  }

  function encodeDer(r, s) {
    function intEnc(v) {
      var hex = v.toString(16);
      if (hex.length % 2) hex = '0' + hex;
      var body = hexToBytes(hex);
      if (body[0] & 0x80) body = concat(Uint8Array.of(0), body);
      return concat(Uint8Array.of(0x02, body.length), body);
    }
    var rb = intEnc(r), sb = intEnc(s);
    return concat(Uint8Array.of(0x30, rb.length + sb.length), rb, sb);
  }

  var SIGHASH_ALL = 0x01;
  var SIGHASH_NONE = 0x02;
  var SIGHASH_SINGLE = 0x03;
  var SIGHASH_UTXOS = 0x20;
  var SIGHASH_FORKID = 0x40;
  var SIGHASH_ANYONECANPAY = 0x80;

  function sighashBaseType(hashtype) {
    return Number(hashtype) & 0x1f;
  }

  function isValidSighashType(hashtype) {
    var ht = Number(hashtype);
    if (!Number.isInteger(ht) || ht < 1 || ht > 0xff) return false;
    var base = sighashBaseType(ht);
    if (base < SIGHASH_ALL || base > SIGHASH_SINGLE) return false;
    if ((ht & ~(0x1f | SIGHASH_UTXOS | SIGHASH_FORKID | SIGHASH_ANYONECANPAY)) !== 0) return false;
    if ((ht & SIGHASH_UTXOS) !== 0) {
      if ((ht & SIGHASH_ANYONECANPAY) !== 0) return false;
      if ((ht & SIGHASH_FORKID) === 0) return false;
    }
    return true;
  }

  function parseDer(sig, allowTrailingByte) {
    var b = toBytes(sig);
    if (b.length < 8) throw new Error('signature too short');
    var idx = 0;
    if (b[idx++] !== 0x30) throw new Error('signature missing DER sequence');
    var seqLen = b[idx++];
    if (seqLen & 0x80) throw new Error('unsupported DER length');
    var bodyEnd = idx + seqLen;
    if (bodyEnd > b.length) throw new Error('DER length overflow');
    if (b[idx++] !== 0x02) throw new Error('signature missing r marker');
    var rLen = b[idx++];
    if (rLen & 0x80 || idx + rLen > bodyEnd) throw new Error('bad r length');
    if (rLen === 0 || (rLen > 1 && b[idx] === 0 && !(b[idx + 1] & 0x80))) {
      throw new Error('non-minimal r encoding');
    }
    var r = bytesToBigint(b.slice(idx, idx + rLen), false); idx += rLen;
    if (b[idx++] !== 0x02) throw new Error('signature missing s marker');
    var sLen = b[idx++];
    if (sLen & 0x80 || idx + sLen > bodyEnd) throw new Error('bad s length');
    if (sLen === 0 || (sLen > 1 && b[idx] === 0 && !(b[idx + 1] & 0x80))) {
      throw new Error('non-minimal s encoding');
    }
    var s = bytesToBigint(b.slice(idx, idx + sLen), false); idx += sLen;
    if (idx !== bodyEnd) throw new Error('unexpected bytes inside DER sequence');
    var trailing = b.length - bodyEnd;
    if (trailing > 1 || (trailing === 1 && !allowTrailingByte)) throw new Error('unexpected trailing signature bytes');
    var hashtype = trailing === 1 ? b[b.length - 1] : null;
    if (hashtype !== null && !isValidSighashType(hashtype)) {
      throw new Error('unsupported signature hash type');
    }
    if (r === 0n || s === 0n || r >= N || s >= N) throw new Error('signature scalar out of range');
    return { r: r, s: s, hashtype: hashtype };
  }

  function verifyEcdsa(digest, signature, pubkey) {
    var z = bytesToBigint(toBytes(digest).slice(0, 32), false);
    var parsed = parseDer(signature, true);
    if (parsed.s > HALF_N) throw new Error('non-canonical high-S signature');
    var q = pubkeyToPoint(pubkey);
    var w = modInv(parsed.s, N);
    var u1 = mod(z * w, N), u2 = mod(parsed.r * w, N);
    var point = jAdd(scalarMul(u1, G), scalarMul(u2, q));
    var a = affine(point);
    if (!a) return false;
    return mod(a.x, N) === parsed.r;
  }

  /* BIP-340 style x-only key lift: recover the curve point for an x
     coordinate, choosing the even-Y representative. Used by the Taproot
     tweak math in src/taproot.js. */
  function liftX(xBytes) {
    var x = bytesToBigint(toBytes(xBytes), false);
    if (x >= P) throw new Error('x coordinate out of range');
    var alpha = mod(x * x * x + 7n, P);
    var y = modPow(alpha, (P + 1n) / 4n, P);
    if ((y * y) % P !== alpha) throw new Error('x coordinate not on curve');
    if ((y & 1n) === 1n) y = P - y;
    return { X: x, Y: y, Z: 1n };
  }

  /* RFC 6979 deterministic ECDSA signing, used only to build demo fixtures. */
  function signEcdsa(digest, d) {
    var h1 = bytesToBigint(toBytes(digest).slice(0, 32), false);
    var z = h1;
    var int2octets = function (v) { return bigintToBytes(v, 32); };
    var bits2int = function (b) {
      var v = bytesToBigint(b, false);
      var excess = b.length * 8 - 256;
      if (excess > 0) v >>= BigInt(excess);
      return v;
    };
    var bits2octets = function (b) { return int2octets(mod(bits2int(b), N)); };
    var V = new Uint8Array(32).fill(0x01), K = new Uint8Array(32);
    var xBytes = int2octets(d), hBytes = bits2octets(h1);
    var seed = concat(V, Uint8Array.of(0x00), xBytes, hBytes);
    K = hmacSha256(K, seed); V = hmacSha256(K, V);
    seed = concat(V, Uint8Array.of(0x01), xBytes, hBytes);
    K = hmacSha256(K, seed); V = hmacSha256(K, V);
    for (var attempt = 0; attempt < 64; attempt++) {
      V = hmacSha256(K, V);
      var k = bits2int(V);
      if (k <= 0n || k >= N) continue;
      var R = affine(scalarMul(k, G));
      if (!R) continue;
      var r = mod(R.x, N);
      if (r === 0n) continue;
      var s = mod(modInv(k, N) * mod(z + r * d, N), N);
      if (s === 0n) continue;
      if (s > HALF_N) s = N - s;
      return encodeDer(r, s);
    }
    throw new Error('RFC 6979 failed to find a valid nonce');
  }

  return {
    toBytes: toBytes, hexToBytes: hexToBytes, bytesToHex: bytesToHex,
    utf8ToBytes: utf8ToBytes, concat: concat,
    sha256: sha256, sha1: sha1, ripemd160: ripemd160,
    sha256d: sha256d, hash256: hash256, hash160: hash160, sha256Hex: sha256Hex,
    hmacSha256: hmacSha256,
    sha256dHex: function (b) { return bytesToHex(sha256d(b)); },
    hash160Hex: function (b) { return bytesToHex(hash160(b)); },
    SIGHASH_ALL: SIGHASH_ALL, SIGHASH_NONE: SIGHASH_NONE, SIGHASH_SINGLE: SIGHASH_SINGLE,
    SIGHASH_UTXOS: SIGHASH_UTXOS, SIGHASH_FORKID: SIGHASH_FORKID, SIGHASH_ANYONECANPAY: SIGHASH_ANYONECANPAY,
    sighashBaseType: sighashBaseType, isValidSighashType: isValidSighashType,
    secp256k1: {
      P: P, N: N, G: G, pubkeyFromPrivate: pubkeyFromPrivate,
      pubkeyToPoint: pubkeyToPoint, verifyEcdsa: verifyEcdsa,
      signEcdsa: signEcdsa, encodeDer: encodeDer, parseDer: parseDer,
      bigintToBytes: bigintToBytes, bytesToBigint: bytesToBigint,
      scalarMul: scalarMul, pointAdd: jAdd, pointAffine: affine,
      liftX: liftX, modPow: modPow, modInv: modInv
    }
  };
});
