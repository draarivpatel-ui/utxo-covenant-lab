'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const FEES = require('../src/fees.js');
const C = require('../src/crypto.js');
const OPC = require('../src/opcodes.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex, h2b = C.hexToBytes;

/* -------- varint / push plumbing -------- */

test('varintSize covers every boundary', () => {
  assert.equal(FEES.varintSize(0), 1);
  assert.equal(FEES.varintSize(0xfc), 1);
  assert.equal(FEES.varintSize(0xfd), 3);
  assert.equal(FEES.varintSize(0xffff), 3);
  assert.equal(FEES.varintSize(0x10000), 5);
  assert.equal(FEES.varintSize(0xffffffff), 5);
  assert.equal(FEES.varintSize(0x100000000), 9);
});

test('varintSize rejects negatives and non-integers', () => {
  assert.throws(() => FEES.varintSize(-1), /non-negative/);
  assert.throws(() => FEES.varintSize(1.5), /non-negative/);
});

test('varint encodes canonical forms', () => {
  assert.equal(hex(FEES.varint(0)), '00');
  assert.equal(hex(FEES.varint(0xfc)), 'fc');
  assert.equal(hex(FEES.varint(0xfd)), 'fdfd00');
  assert.equal(hex(FEES.varint(0x1234)), 'fd3412');
  assert.equal(hex(FEES.varint(0x12345678)), 'fe78563412');
});

test('pushPrefixSize follows the push thresholds', () => {
  assert.equal(FEES.pushPrefixSize(0), 1);
  assert.equal(FEES.pushPrefixSize(75), 1);
  assert.equal(FEES.pushPrefixSize(76), 2);
  assert.equal(FEES.pushPrefixSize(0xff), 2);
  assert.equal(FEES.pushPrefixSize(0x100), 3);
  assert.equal(FEES.pushPrefixSize(0x10000), 5);
  assert.throws(() => FEES.pushPrefixSize(-1), /negative/);
});

/* -------- witness itemisation -------- */

test('witnessItems splits pushes and opcodes correctly', () => {
  const script = OPC.compileAsm('0xdeadbeef OP_DUP 0x01');
  const items = FEES.witnessItems(script);
  assert.equal(items.length, 3);
  assert.equal(hex(items[0]), 'deadbeef');
  assert.equal(hex(items[1]), '76');
  /* 0x01 assembles minimally to OP_1 (0x51); the witness item is the
     single opcode byte, matching the SegWit itemisation rule. */
  assert.equal(hex(items[2]), '51');
});

test('witnessItems returns [] for an empty script', () => {
  assert.deepEqual(FEES.witnessItems(new Uint8Array()), []);
});

test('witnessItems falls back to one blob item on malformed scripts', () => {
  const items = FEES.witnessItems(h2b('4bff00'));
  assert.equal(items.length, 1);
  assert.equal(items[0].length, 3);
});

test('witnessStackBytes counts the item count varint plus framed items', () => {
  const items = [h2b('aa'), h2b('bbcc')];
  assert.equal(FEES.witnessStackBytes(items), 1 + 1 + 1 + 1 + 2);
});

test('witnessStackBytes uses multi-byte item lengths when needed', () => {
  assert.equal(FEES.witnessStackBytes([new Uint8Array(200)]), 1 + 1 + 200);
  assert.equal(FEES.witnessStackBytes([new Uint8Array(300)]), 1 + 3 + 300);
});

/* -------- weight arithmetic -------- */

test('weightOf prices base bytes at 4x and witness at 1x', () => {
  assert.equal(FEES.weightOf(100, 0), 400);
  assert.equal(FEES.weightOf(100, 40), 440);
  assert.equal(FEES.weightOf(0, 12), 12);
});

test('vbytesOf is the ceiling of weight over 4', () => {
  assert.equal(FEES.vbytesOf(400), 100);
  assert.equal(FEES.vbytesOf(401), 101);
  assert.equal(FEES.vbytesOf(403), 101);
  assert.equal(FEES.vbytesOf(404), 101);
  assert.equal(FEES.vbytesOf(405), 102);
});

test('feeOf multiplies vbytes by the rate and rounds up', () => {
  assert.equal(FEES.feeOf(100, 10), 1000);
  assert.equal(FEES.feeOf(101, 12.5), 1263);
  assert.equal(FEES.feeOf(1, 0.5), 1);
  assert.equal(FEES.feeOf(57, 0), 0);
  assert.throws(() => FEES.feeOf(10, -1), /non-negative/);
});

test('inputBaseBytes is outpoint + scriptSig varint + scriptSig + sequence', () => {
  assert.equal(FEES.inputBaseBytes(0), 36 + 1 + 0 + 4);
  assert.equal(FEES.inputBaseBytes(107), 36 + 1 + 107 + 4);
  assert.equal(FEES.inputBaseBytes(300), 36 + 3 + 300 + 4);
});

/* -------- profile comparison -------- */

function fixtureAnalysis(over) {
  const unlocking = C.concat(
    Uint8Array.of(0x48), new Uint8Array(0x48).fill(0x30),   /* ~71 B sig push */
    Uint8Array.of(0x21), new Uint8Array(0x21).fill(0x02),   /* 33 B pubkey push */
    Uint8Array.of(0x01, 0x00)                               /* mode push */
  );
  const locking = new Uint8Array(180).fill(0x61);
  return FEES.analyzeSpend(Object.assign({
    inputs: 1, outputs: 1, unlockingScript: unlocking,
    lockingScript: locking, feeRateSatVb: 10, mastDepth: 2
  }, over || {}));
}

test('analyzeSpend returns all four profiles with consistent fields', () => {
  const r = fixtureAnalysis();
  assert.equal(r.profiles.length, 4);
  r.profiles.forEach(p => {
    assert.equal(p.totalBytes, p.baseBytes + p.witnessBytes, p.id);
    assert.equal(p.weight, p.baseBytes * 4 + p.witnessBytes, p.id);
    assert.equal(p.vbytes, Math.ceil(p.weight / 4), p.id);
    assert.equal(p.feeSats, Math.ceil(p.vbytes * r.feeRateSatVb), p.id);
  });
});

test('legacy P2SH has zero witness and the covenant inside scriptSig', () => {
  const r = fixtureAnalysis();
  const lg = r.profiles.find(p => p.id === 'legacy-p2sh');
  assert.equal(lg.witnessBytes, 0);
  assert.ok(lg.detail.scriptSig > 180, 'redeemScript is inside scriptSig');
  assert.equal(lg.baseBytes, lg.totalBytes);
});

test('segwit P2WSH moves the unlocking payload to the witness at 1x', () => {
  const r = fixtureAnalysis();
  const sw = r.profiles.find(p => p.id === 'segwit-p2wsh');
  assert.ok(sw.witnessBytes > 0);
  assert.equal(sw.detail.scriptSig, 0);
  assert.ok(sw.witnessBytes > 180, 'witness script included');
  assert.equal(sw.detail.witnessItems, 4);
});

test('the segwit discount beats legacy on a covenant-sized spend', () => {
  const r = fixtureAnalysis();
  const lg = r.profiles.find(p => p.id === 'legacy-p2sh');
  const sw = r.profiles.find(p => p.id === 'segwit-p2wsh');
  assert.ok(sw.vbytes < lg.vbytes, sw.vbytes + ' < ' + lg.vbytes);
});

test('taproot key path is the cheapest profile', () => {
  const r = fixtureAnalysis();
  const key = r.profiles.find(p => p.id === 'taproot-keypath');
  assert.equal(key.witnessBytes, 1 + 1 + 64 + 2, 'one sig + marker/flag');
  assert.equal(r.cheapest.id, 'taproot-keypath');
});

test('taproot script path adds the control block to the witness', () => {
  const r2 = fixtureAnalysis({ mastDepth: 2 });
  const r4 = fixtureAnalysis({ mastDepth: 4 });
  const t2 = r2.profiles.find(p => p.id === 'taproot-scriptpath');
  const t4 = r4.profiles.find(p => p.id === 'taproot-scriptpath');
  assert.equal(t4.witnessBytes - t2.witnessBytes, 64, 'two extra hash hops');
  assert.equal(t2.detail.controlBlock, 33 + 64);
  assert.equal(t4.detail.controlBlock, 33 + 128);
});

test('fee scales linearly with the sat/vB rate', () => {
  const r10 = fixtureAnalysis({ feeRateSatVb: 10 });
  const r40 = fixtureAnalysis({ feeRateSatVb: 40 });
  const a = r10.profiles.find(p => p.id === 'segwit-p2wsh');
  const b = r40.profiles.find(p => p.id === 'segwit-p2wsh');
  assert.equal(b.feeSats, a.vbytes * 40);
  assert.equal(a.feeSats, a.vbytes * 10);
});

test('a second input adds base and witness cost exactly once', () => {
  const r1 = fixtureAnalysis({ inputs: 1 });
  const r2 = fixtureAnalysis({ inputs: 2 });
  const a = r1.profiles.find(p => p.id === 'segwit-p2wsh');
  const b = r2.profiles.find(p => p.id === 'segwit-p2wsh');
  const perInput = (b.baseBytes - a.baseBytes) * 4 + (b.witnessBytes - a.witnessBytes);
  assert.ok(perInput > 0);
  assert.equal(b.baseBytes - a.baseBytes, 41);
});

test('outputs beyond the first are priced as P2WSH outputs', () => {
  const r1 = fixtureAnalysis({ outputs: 1 });
  const r3 = fixtureAnalysis({ outputs: 3 });
  const a = r1.profiles.find(p => p.id === 'segwit-p2wsh');
  const b = r3.profiles.find(p => p.id === 'segwit-p2wsh');
  assert.equal(b.baseBytes - a.baseBytes, 2 * 43);
});

test('zero outputs is accepted', () => {
  const r = fixtureAnalysis({ outputs: 0 });
  assert.equal(r.outputs, 0);
  r.profiles.forEach(p => assert.ok(p.vbytes > 0));
});

test('analysis is deterministic for identical inputs', () => {
  const a = fixtureAnalysis(), b = fixtureAnalysis();
  assert.deepEqual(a.profiles.map(p => p.vbytes), b.profiles.map(p => p.vbytes));
});

test('savingsVs reports vbytes and percent saved', () => {
  const r = fixtureAnalysis();
  const s = FEES.savingsVs(r.priciest, r.cheapest);
  assert.equal(s.vbytesSaved, r.priciest.vbytes - r.cheapest.vbytes);
  assert.ok(s.pct > 0 && s.pct < 100);
});

test('savingsVs tolerates null inputs', () => {
  assert.equal(FEES.savingsVs(null, { vbytes: 1 }), null);
});

test('witness item count reflects the unlocking script pushes', () => {
  const unlocking = OPC.compileAsm('0xaa 0xbb 0xcc');
  const r = FEES.analyzeSpend({ inputs: 1, outputs: 1, unlockingScript: unlocking, lockingScript: h2b('51'), feeRateSatVb: 1 });
  assert.equal(r.witnessItemCount, 3);
});

test('a template vault spend analyzes without error', () => {
  const t = T.getTemplate('vault');
  const r = FEES.analyzeSpend({ inputs: 1, outputs: 1,
    unlockingScript: t.unlockingScript, lockingScript: t.lockingScript,
    feeRateSatVb: 8, mastDepth: 2 });
  assert.ok(r.profiles.every(p => p.vbytes > 0));
  assert.equal(r.cheapest.id, 'taproot-keypath');
});

test('crowdfund multi-input spend scales the witness per input', () => {
  const t = T.getTemplate('crowdfund');
  const r = FEES.analyzeSpend({ inputs: 3, outputs: 1,
    unlockingScript: t.unlockingScript, lockingScript: t.lockingScript,
    feeRateSatVb: 5, mastDepth: 0 });
  const sw = r.profiles.find(p => p.id === 'segwit-p2wsh');
  assert.ok(sw.witnessBytes > t.unlockingScript.length * 3);
  assert.ok(sw.vbytes > 0);
});

test('regression: sizing primitives reject fractional and nonfinite dimensions', () => {
  assert.throws(() => FEES.pushPrefixSize(1.5), /non-negative integer/);
  assert.throws(() => FEES.pushPrefixSize(NaN), /non-negative integer/);
  assert.throws(() => FEES.weightOf(-1, 0), /non-negative finite/);
  assert.throws(() => FEES.weightOf(1.5, 0), /non-negative finite/);
  assert.throws(() => FEES.vbytesOf(Infinity), /non-negative finite/);
});

test('regression: analyzeSpend rejects nonfinite counts and depths instead of emitting NaN fees', () => {
  for (const over of [{ inputs: NaN }, { outputs: Infinity }, { mastDepth: NaN }]) {
    assert.throws(() => FEES.analyzeSpend(Object.assign({ inputs: 1, outputs: 1, feeRateSatVb: 1 }, over)), /finite/);
  }
});
