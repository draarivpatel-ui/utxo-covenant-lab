'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const C = require('../src/crypto.js');
const secp = C.secp256k1;

const utf8 = C.utf8ToBytes, h2b = C.hexToBytes, hex = C.bytesToHex;

/* -------- byte helpers -------- */

test('toBytes accepts arrays, hex strings and Uint8Array', () => {
  assert.deepEqual(Array.from(C.toBytes([1, 2, 3])), [1, 2, 3]);
  assert.deepEqual(Array.from(C.toBytes(new Uint8Array([4, 5]))), [4, 5]);
});

test('hexToBytes parses upper, lower, spaced and 0x-prefixed hex', () => {
  assert.equal(hex(h2b('aB 01')), 'ab01');
  assert.equal(hex(h2b('0xab01')), 'ab01');
  assert.throws(() => h2b('f'), /odd-length hex/);
  assert.throws(() => h2b('zz'), /invalid hex/);
});

test('bytesToHex round-trips hexToBytes', () => {
  const b = h2b('00ff10');
  assert.equal(hex(b), '00ff10');
});

test('utf8ToBytes encodes ASCII and multibyte text', () => {
  assert.deepEqual(Array.from(utf8('abc')), [97, 98, 99]);
  assert.deepEqual(Array.from(utf8('€')), [0xe2, 0x82, 0xac]);
});

test('concat joins byte arrays in order', () => {
  assert.equal(hex(C.concat(h2b('01'), h2b('0203'), h2b('04'))), '01020304');
});

/* -------- sha256 -------- */

test('sha256 of empty input matches FIPS 180-4', () => {
  assert.equal(hex(C.sha256(new Uint8Array())),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('sha256 of "abc" matches FIPS 180-4', () => {
  assert.equal(hex(C.sha256(utf8('abc'))),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('sha256 of the 56-byte FIPS message matches', () => {
  assert.equal(hex(C.sha256(utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('sha256 of one million "a" bytes matches FIPS 180-4', () => {
  const a = new Uint8Array(1000000).fill(97);
  assert.equal(hex(C.sha256(a)),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});

test('sha256d double-hashes', () => {
  assert.equal(hex(C.sha256d(new Uint8Array())),
    '5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456');
  const once = C.sha256(utf8('x'));
  assert.equal(hex(C.sha256d(utf8('x'))), hex(C.sha256(once)));
});

test('sha256Hex matches sha256 then hex', () => {
  assert.equal(C.sha256Hex(utf8('lab')), hex(C.sha256(utf8('lab'))));
});

/* -------- sha1 -------- */

test('sha1 of empty input matches FIPS 180-1', () => {
  assert.equal(hex(C.sha1(new Uint8Array())), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
});

test('sha1 of "abc" matches FIPS 180-1', () => {
  assert.equal(hex(C.sha1(utf8('abc'))), 'a9993e364706816aba3e25717850c26c9cd0d89d');
});

test('sha1 of the 56-byte FIPS message matches', () => {
  assert.equal(hex(C.sha1(utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
    '84983e441c3bd26ebaae4aa1f95129e5e54670f1');
});

test('sha1 of one million "a" bytes matches FIPS 180-1', () => {
  const a = new Uint8Array(1000000).fill(97);
  assert.equal(hex(C.sha1(a)), '34aa973cd4c4daa4f61eeb2bdbad27316534016f');
});

/* -------- ripemd160 / hash160 -------- */

test('ripemd160 of empty and "abc" match the reference suite', () => {
  assert.equal(hex(C.ripemd160(new Uint8Array())), '9c1185a5c5e9fc54612808977ee8f548b2258d31');
  assert.equal(hex(C.ripemd160(utf8('abc'))), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
});

test('ripemd160 of "message digest" matches the reference suite', () => {
  assert.equal(hex(C.ripemd160(utf8('message digest'))), '5d0689ef49d2fae572b881b123a85ffa21595f36');
});

test('hash160 is ripemd160(sha256(x))', () => {
  assert.equal(hex(C.hash160(new Uint8Array())), 'b472a266d0bd89c13706a4132ccfb16f7c3b9fcb');
  assert.equal(hex(C.hash160(utf8('lab'))), hex(C.ripemd160(C.sha256(utf8('lab')))));
});

/* -------- hmac-sha256 (RFC 4231) -------- */

test('hmacSha256 RFC4231 case 1', () => {
  const key = new Uint8Array(20).fill(0x0b);
  assert.equal(hex(C.hmacSha256(key, utf8('Hi There'))),
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
});

test('hmacSha256 RFC4231 case 2 ("Jefe")', () => {
  assert.equal(hex(C.hmacSha256(utf8('Jefe'), utf8('what do ya want for nothing?'))),
    '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
});

test('hmacSha256 RFC4231 case 3 (0xaa key, 0xdd data)', () => {
  const key = new Uint8Array(20).fill(0xaa), msg = new Uint8Array(50).fill(0xdd);
  assert.equal(hex(C.hmacSha256(key, msg)),
    '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe');
});

test('hmacSha256 RFC4231 case 6 (oversized key)', () => {
  const key = new Uint8Array(131).fill(0xaa);
  assert.equal(hex(C.hmacSha256(key, utf8('Test Using Larger Than Block-Size Key - Hash Key First'))),
    '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
});

test('hmacSha256 RFC4231 case 7 (oversized key and data)', () => {
  const key = new Uint8Array(131).fill(0xaa);
  const msg = utf8('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.');
  assert.equal(hex(C.hmacSha256(key, msg)),
    '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2');
});

/* -------- secp256k1 -------- */

test('pubkeyFromPrivate(1) returns the compressed generator point', () => {
  assert.equal(hex(secp.pubkeyFromPrivate(1n)),
    '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
});

test('pubkeyFromPrivate(2) matches the known point', () => {
  assert.equal(hex(secp.pubkeyFromPrivate(2n)),
    '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5');
});

test('pubkeyFromPrivate rejects zero and the group order', () => {
  assert.throws(() => secp.pubkeyFromPrivate(0n), /invalid private key/);
  assert.throws(() => secp.pubkeyFromPrivate(secp.N), /invalid private key/);
});

test('pubkeyToPoint rejects malformed keys', () => {
  assert.throws(() => secp.pubkeyToPoint(h2b('01'.padEnd(66, '0'))), /invalid public key/);
  assert.throws(() => secp.pubkeyToPoint(new Uint8Array(10)), /invalid public key/);
  const badX = C.concat(Uint8Array.of(2), secp.bigintToBytes(secp.P, 32));
  assert.throws(() => secp.pubkeyToPoint(badX), /out of range/);
});

test('DER signatures round-trip through encodeDer and parseDer', () => {
  const sig = secp.encodeDer(12345n, 67890n);
  const parsed = secp.parseDer(sig, false);
  assert.equal(parsed.r, 12345n);
  assert.equal(parsed.s, 67890n);
});

test('parseDer accepts one trailing sighash byte when allowed', () => {
  const sig = C.concat(secp.encodeDer(5n, 6n), Uint8Array.of(0x41));
  const parsed = secp.parseDer(sig, true);
  assert.equal(parsed.hashtype, 0x41);
  assert.throws(() => secp.parseDer(sig, false), /trailing/);
});

test('parseDer accepts standard, forkid and anyonecanpay sighash types', () => {
  for (const ht of [0x01, 0x02, 0x03, 0x41, 0x42, 0x43, 0x61, 0x62, 0x63, 0x81, 0x82, 0x83, 0xc1, 0xc2, 0xc3]) {
    const sig = C.concat(secp.encodeDer(5n, 6n), Uint8Array.of(ht));
    assert.equal(secp.parseDer(sig, true).hashtype, ht, 'hash type ' + ht);
  }
  for (const ht of [0x00, 0x04, 0x20, 0x21, 0xe1, 0xff]) {
    const sig = C.concat(secp.encodeDer(5n, 6n), Uint8Array.of(ht));
    assert.throws(() => secp.parseDer(sig, true), /hash type/);
  }
});

test('parseDer rejects garbage and out-of-range scalars', () => {
  assert.throws(() => secp.parseDer(h2b('30')), /too short/);
  assert.throws(() => secp.parseDer(utf8('not-a-signature')), /DER sequence/);
  assert.throws(() => secp.parseDer(secp.encodeDer(0n, 6n)), /out of range/);
});

test('sign then verify round-trips for a fixed private key', () => {
  const d = 0x1dce8d2ec6184caf0a97297e1f2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0cn;
  const digest = C.sha256(utf8('covenant lab'));
  const sig = secp.signEcdsa(digest, d);
  assert.ok(secp.verifyEcdsa(digest, sig, secp.pubkeyFromPrivate(d)));
});

test('verifyEcdsa rejects a signature over a different digest', () => {
  const d = 3n;
  const sig = secp.signEcdsa(C.sha256(utf8('a')), d);
  assert.equal(secp.verifyEcdsa(C.sha256(utf8('b')), sig, secp.pubkeyFromPrivate(d)), false);
});

test('verifyEcdsa rejects a signature from a different key', () => {
  const sig = secp.signEcdsa(C.sha256(utf8('m')), 7n);
  assert.equal(secp.verifyEcdsa(C.sha256(utf8('m')), sig, secp.pubkeyFromPrivate(8n)), false);
});

test('signEcdsa produces low-S canonical signatures', () => {
  const sig = secp.signEcdsa(C.sha256(utf8('low-s check')), 11n);
  const parsed = secp.parseDer(sig, false);
  assert.ok(parsed.s <= secp.N / 2n);
});

test('verifyEcdsa throws on a high-S signature', () => {
  const sig = secp.signEcdsa(C.sha256(utf8('x')), 13n);
  const parsed = secp.parseDer(sig, false);
  const highS = secp.encodeDer(parsed.r, secp.N - parsed.s);
  assert.throws(() => secp.verifyEcdsa(C.sha256(utf8('x')), highS, secp.pubkeyFromPrivate(13n)), /high-S/);
});

test('verifyEcdsa throws on a malformed signature', () => {
  assert.throws(() => secp.verifyEcdsa(C.sha256(utf8('x')), utf8('bad'), secp.pubkeyFromPrivate(1n)));
});

test('bigintToBytes and bytesToBigint round-trip both endians', () => {
  const v = 0x0102030405n;
  const be = secp.bigintToBytes(v, 6);
  assert.equal(hex(be), '000102030405');
  assert.equal(secp.bytesToBigint(be, false), v);
  assert.equal(secp.bytesToBigint(h2b('0504030201'), true), v);
});
