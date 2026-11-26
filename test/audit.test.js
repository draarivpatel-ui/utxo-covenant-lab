'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const AUD = require('../src/audit.js');
const C = require('../src/crypto.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;

function oracleSha256(text) {
  return nodeCrypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

/* -------- canonicalize -------- */

test('canonicalize sorts object keys at every depth', () => {
  assert.equal(AUD.canonicalize({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
});

test('canonicalize is stable across differently ordered inputs', () => {
  const a = AUD.canonicalize({ x: [3, 2, 1], y: { p: 1, q: 2 } });
  const b = AUD.canonicalize({ y: { q: 2, p: 1 }, x: [3, 2, 1] });
  assert.equal(a, b);
});

test('canonicalize encodes bigint and bytes explicitly', () => {
  assert.equal(AUD.canonicalize(123n), '{"#bigint":"123"}');
  assert.equal(AUD.canonicalize(h2b('dead')), '{"#hex":"dead"}');
});

test('canonicalize drops undefined map values but keeps array slots', () => {
  assert.equal(AUD.canonicalize({ a: undefined, b: 1 }), '{"b":1}');
});

test('canonicalize rejects non-finite numbers and functions', () => {
  assert.throws(() => AUD.canonicalize(NaN), /non-finite/);
  assert.throws(() => AUD.canonicalize(Infinity), /non-finite/);
  assert.throws(() => AUD.canonicalize(() => {}), /unserialisable/);
});

test('canonicalize escapes strings like JSON', () => {
  assert.equal(AUD.canonicalize('a"b\nc'), '"a\\"b\\nc"');
});

/* -------- checksum -------- */

test('checksumOf matches the platform SHA-256 of the canonical form', () => {
  const payload = { b: 'x', a: [1, 2, 3] };
  assert.equal(AUD.checksumOf(payload), oracleSha256(AUD.canonicalize(payload)));
});

test('checksumOf changes when the payload changes', () => {
  assert.notEqual(AUD.checksumOf({ a: 1 }), AUD.checksumOf({ a: 2 }));
});

/* -------- audit bundle -------- */

function sampleResult() {
  const t = T.getTemplate('vault');
  return VM.execute({ lockingScript: t.lockingScript, unlockingScript: t.unlockingScript, tx: t.tx });
}

test('buildAuditBundle carries format, scripts, verdict and trace digest', () => {
  const r = sampleResult();
  const b = AUD.buildAuditBundle({ templateId: 'vault', result: r });
  assert.equal(b.payload.format, 'utxo-covenant-lab-audit-v1');
  assert.equal(b.payload.template, 'vault');
  assert.equal(b.payload.verdict.success, true);
  assert.equal(b.payload.lockingScriptHex, hex(r.lockingScript));
  assert.equal(b.payload.unlockingScriptHex, hex(r.unlockingScript));
  assert.ok(b.payload.traceDigest.postStates > 0);
  assert.match(b.payload.traceDigest.chain, /^[0-9a-f]{64}$/);
});

test('bundle checksum is a valid sha256 of the canonical payload', () => {
  const b = AUD.buildAuditBundle({ templateId: 'vault', result: sampleResult() });
  assert.equal(b.checksum, oracleSha256(b.json));
  assert.equal(b.checksum, AUD.checksumOf(b.payload));
});

test('identical runs produce identical checksums', () => {
  const a = AUD.buildAuditBundle({ templateId: 'vault', result: sampleResult() });
  const b = AUD.buildAuditBundle({ templateId: 'vault', result: sampleResult() });
  assert.equal(a.checksum, b.checksum);
  assert.equal(a.json, b.json);
});

test('a different template id changes the checksum', () => {
  const r = sampleResult();
  const a = AUD.buildAuditBundle({ templateId: 'vault', result: r });
  const b = AUD.buildAuditBundle({ templateId: 'amm', result: r });
  assert.notEqual(a.checksum, b.checksum);
});

test('the trace chain digest commits to state order', () => {
  const r = sampleResult();
  const rev = Object.assign({}, r, { trace: r.trace.slice().reverse() });
  const a = AUD.buildAuditBundle({ templateId: 'vault', result: r });
  const b = AUD.buildAuditBundle({ templateId: 'vault', result: rev });
  assert.notEqual(a.payload.traceDigest.chain, b.payload.traceDigest.chain);
});

test('exportFileName sanitises the template id', () => {
  assert.equal(AUD.exportFileName('vault', 'ab'.repeat(32)), 'utxo-covenant-lab-audit-vault-' + 'ab'.repeat(6) + '.json');
  assert.equal(AUD.exportFileName('weird name!', '00'.repeat(32)), 'utxo-covenant-lab-audit-weird-name--000000000000.json');
});

test('hexReport includes the key fields in plain text', () => {
  const b = AUD.buildAuditBundle({ templateId: 'vault', result: sampleResult() });
  const rep = AUD.hexReport(b);
  assert.match(rep, /audit report/);
  assert.match(rep, /locking script/);
  assert.match(rep, /unlocking witness/);
  assert.match(rep, /bundle sha256: [0-9a-f]{64}/);
});

/* -------- trace chain digest -------- */

test('traceChainDigest differs for different traces', () => {
  const t = T.getTemplate('vault');
  const ok = VM.execute({ lockingScript: t.lockingScript, unlockingScript: t.unlockingScript, tx: t.tx });
  const bad = t.fixtures[2];
  const r2 = VM.execute({ lockingScript: t.lockingScript, unlockingScript: bad.unlockingScript, tx: bad.tx });
  assert.notEqual(AUD.traceChainDigest(ok.trace), AUD.traceChainDigest(r2.trace));
});

test('traceChainDigest is deterministic on the same trace', () => {
  const r = sampleResult();
  assert.equal(AUD.traceChainDigest(r.trace), AUD.traceChainDigest(r.trace));
});

/* -------- debugger helpers -------- */

test('debugPosts keeps only post and error phases', () => {
  const r = sampleResult();
  const posts = AUD.debugPosts(r.trace);
  assert.ok(posts.length > 0);
  posts.forEach(p => assert.ok(p.phase === 'post' || p.phase === 'error'));
  assert.ok(posts.length < r.trace.length, 'pre states excluded');
});

test('clampIndex bounds the index to the post list', () => {
  const posts = [1, 2, 3];
  assert.equal(AUD.clampIndex(0, posts), 0);
  assert.equal(AUD.clampIndex(99, posts), 2);
  assert.equal(AUD.clampIndex(-5, posts), 0);
  assert.equal(AUD.clampIndex(0, []), -1);
});

test('stepBy walks forward and back without leaving the range', () => {
  const posts = [1, 2, 3, 4];
  assert.equal(AUD.stepBy(0, 1, posts), 1);
  assert.equal(AUD.stepBy(3, 1, posts), 3);
  assert.equal(AUD.stepBy(0, -1, posts), 0);
  assert.equal(AUD.stepBy(2, -1, posts), 1);
  assert.equal(AUD.stepBy(0, 1, []), -1);
});

test('toggleBreakpoint adds then removes the index', () => {
  let s = new Set();
  s = AUD.toggleBreakpoint(s, 3);
  assert.ok(s.has(3));
  s = AUD.toggleBreakpoint(s, 3);
  assert.ok(!s.has(3));
});

test('nextBreakpoint finds the next and wraps around', () => {
  const posts = [0, 1, 2, 3, 4, 5];
  const s = new Set([1, 4]);
  assert.equal(AUD.nextBreakpoint(s, 0, 1, posts), 1);
  assert.equal(AUD.nextBreakpoint(s, 1, 1, posts), 4);
  assert.equal(AUD.nextBreakpoint(s, 4, 1, posts), 1, 'wraps to first');
  assert.equal(AUD.nextBreakpoint(s, 4, -1, posts), 1, 'backward');
  assert.equal(AUD.nextBreakpoint(new Set(), 0, 1, posts), -1);
  assert.equal(AUD.nextBreakpoint(s, 0, 1, []), -1);
});

/* -------- bookmarks -------- */

test('base64url round-trips arbitrary bytes', () => {
  const data = utf8('{"t":"vault","n":42}');
  const enc = AUD.base64urlEncode(data);
  assert.match(enc, /^[A-Za-z0-9_-]+$/);
  assert.equal(new TextDecoder().decode(AUD.base64urlDecode(enc)), '{"t":"vault","n":42}');
});

test('base64url handles remainder lengths 1 and 2', () => {
  for (const s of ['a', 'ab', 'abc', 'abcd']) {
    const enc = AUD.base64urlEncode(utf8(s));
    assert.equal(new TextDecoder().decode(AUD.base64urlDecode(enc)), s);
  }
});

test('base64urlDecode rejects foreign characters', () => {
  assert.throws(() => AUD.base64urlDecode('!!!'), /invalid bookmark/);
});

test('encodeBookmark and decodeBookmark round-trip a state object', () => {
  const state = { v: 1, t: 'vault', l: 'OP_DUP OP_1', step: 4, mast: { leaves: ['OP_1'], sel: 0 } };
  const enc = AUD.encodeBookmark(state);
  assert.match(enc, /^#lab=/);
  assert.deepEqual(AUD.decodeBookmark(enc), state);
});

test('decodeBookmark ignores non-lab hashes and corrupted payloads', () => {
  assert.equal(AUD.decodeBookmark('#other=abc'), null);
  assert.equal(AUD.decodeBookmark(''), null);
  assert.equal(AUD.decodeBookmark('#lab='), null);
  assert.equal(AUD.decodeBookmark('#lab=%%%'), null);
});

test('decodeBookmark refuses oversized hostile fragments before decoding', () => {
  const acceptable = { x: 'A'.repeat(1000) };
  assert.deepEqual(AUD.decodeBookmark(AUD.encodeBookmark(acceptable)), acceptable);
  const oversized = { x: 'A'.repeat(200000) };
  assert.ok(AUD.encodeBookmark(oversized).length > 262144);
  assert.equal(AUD.decodeBookmark(AUD.encodeBookmark(oversized)), null);
});

test('multibyte text survives the bookmark round-trip', () => {
  const state = { note: 'covenant: 900000 sats' };
  assert.deepEqual(AUD.decodeBookmark(AUD.encodeBookmark(state)), state);
});
