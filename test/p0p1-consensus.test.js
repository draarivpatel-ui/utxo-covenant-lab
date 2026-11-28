'use strict';
/* Regression tests for the independent fintech audit findings. These tests
   are intentionally consensus-byte and state-transition tests, not existence
   or copy-shape checks. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, existsSync } = require('node:fs');
const { join } = require('node:path');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');
const FEES = require('../src/fees.js');

const hex = C.bytesToHex, h2b = C.hexToBytes;

function compile(s) { return OPC.compileAsm(s || ''); }
function run(locking, unlocking, tx) {
  return VM.execute({
    lockingScript: locking instanceof Uint8Array ? locking : compile(locking),
    unlockingScript: unlocking instanceof Uint8Array ? unlocking : compile(unlocking),
    tx: tx || null
  });
}
function txWithLock(locktime, sequence) {
  return VM.normalizeTx({
    version: 2, locktime: locktime, inputIndex: 0,
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: sequence }],
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }]
  });
}

/* ---- P1-3: consensus gates ---- */

test('push-only consensus rejects a non-push unlocking script', () => {
  const r = run('', '1 OP_DEPTH OP_DROP', txWithLock(0, 0xffffffff));
  assert.equal(r.success, false);
  assert.match(r.error || '', /PUSH_ONLY/);
});

test('cleanstack consensus rejects two truthy final stack items', () => {
  const r = run('', '1 1', txWithLock(0, 0xffffffff));
  assert.equal(r.success, false);
  assert.match(r.error || '', /CLEANSTACK/);
});

test('CSV rejects a final input sequence when the operand lacks the disable bit', () => {
  const r = run('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 0xffffffff));
  assert.equal(r.success, false);
  assert.match(r.error || '', /UNSATISFIED_SEQUENCE|SEQUENCE_DISABLE/);
});

test('CSV still passes when the operand itself carries the disable bit', () => {
  const r = run('2147483648 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 0xffffffff));
  assert.equal(r.success, true, r.error || 'no error');
});

/* ---- P1-4: real sighash type selection ---- */

const CHECKSIG_LOCK = compile('OP_CHECKSIG');
function sighashTx(inputCount, outputs, inputIndex) {
  const idx = inputIndex || 0;
  return VM.normalizeTx({
    version: 2, locktime: 0, inputIndex: idx,
    inputs: Array.from({ length: inputCount }, function (_, i) {
      return { value: 100000n, bytecode: CHECKSIG_LOCK,
        outpointTxHash: new Uint8Array(32).fill(i), outpointIndex: i,
        sequence: 0xfffffffe };
    }),
    outputs: outputs
  });
}
function out(value, seed) {
  return { value: BigInt(value), bytecode: new Uint8Array(seed === undefined ? 0 : [seed]), token: null };
}
function signTxType(role, tx, hashType) {
  const der = C.secp256k1.signEcdsa(VM.computeSighash(tx, hashType), T.KEYS[role]);
  return C.concat(der, Uint8Array.of(hashType));
}
function sigUnlock(sig) {
  return compile('0x' + hex(sig) + ' 0x' + hex(T.pub('owner')));
}

test('SIGHASH_ALL signature passes its original transaction', () => {
  const tx = sighashTx(1, [out(99000, 1)], 0);
  const sig = signTxType('owner', tx, 0x41);
  const r = run('OP_CHECKSIG', sigUnlock(sig), tx);
  assert.equal(r.success, true, r.error || 'no error');
});

test('SIGHASH_ALL rejects adding an input after signing', () => {
  const signed = sighashTx(1, [out(99000, 1)], 0);
  const sig = signTxType('owner', signed, 0x41);
  const changed = sighashTx(2, [out(99000, 1)], 0);
  const r = run('OP_CHECKSIG', sigUnlock(sig), changed);
  assert.equal(r.success, false);
});

test('SIGHASH_ANYONECANPAY allows an aggregator to add inputs', () => {
  const signed = sighashTx(1, [out(99000, 1)], 0);
  const sig = signTxType('owner', signed, 0xc1);
  const aggregated = sighashTx(3, [out(99000, 1)], 0);
  const r = run('OP_CHECKSIG', sigUnlock(sig), aggregated);
  assert.equal(r.success, true, r.error || 'no error');
});

test('SIGHASH_NONE permits output replacement but still binds inputs', () => {
  const signed = sighashTx(1, [out(99000, 1)], 0);
  const sig = signTxType('owner', signed, 0x42);
  const replacedOutputs = sighashTx(1, [out(1000, 9)], 0);
  const passReplaced = run('OP_CHECKSIG', sigUnlock(sig), replacedOutputs);
  assert.equal(passReplaced.success, true, passReplaced.error || 'no error');
  const changedInput = sighashTx(2, [out(1000, 9)], 0);
  const failInput = run('OP_CHECKSIG', sigUnlock(sig), changedInput);
  assert.equal(failInput.success, false);
});

test('SIGHASH_SINGLE permits unrelated added outputs but binds the paired output', () => {
  const signed = sighashTx(1, [out(99000, 1)], 0);
  const sig = signTxType('owner', signed, 0x43);
  const addedOutput = sighashTx(1, [out(99000, 1), out(500, 8)], 0);
  const passAdded = run('OP_CHECKSIG', sigUnlock(sig), addedOutput);
  assert.equal(passAdded.success, true, passAdded.error || 'no error');
  const pairedChanged = sighashTx(1, [out(98000, 1), out(500, 8)], 0);
  const failChanged = run('OP_CHECKSIG', sigUnlock(sig), pairedChanged);
  assert.equal(failChanged.success, false);
});

test('crowdfund AnyoneCanPay pledge survives an added input while SIGHASH_ALL does not', () => {
  const crowdfund = T.getTemplate('crowdfund');
  const pledge = crowdfund.fixtures.find((f) => f.label === 'Valid pledge aggregation');
  const addedInput = { value: 10000n, bytecode: crowdfund.lockingScript,
    outpointTxHash: new Uint8Array(32).fill(9), outpointIndex: 9, sequence: 0xfffffffe };
  const extended = VM.normalizeTx({
    version: pledge.tx.version, locktime: pledge.tx.locktime, inputIndex: 0,
    inputs: pledge.tx.inputs.concat([addedInput]),
    outputs: pledge.tx.outputs
  });
  const anyone = VM.execute({ lockingScript: crowdfund.lockingScript,
    unlockingScript: pledge.unlockingScript, tx: extended });
  assert.equal(anyone.success, true, anyone.error || 'no error');

  const allSig = T.signTx('campaign', pledge.tx);
  const allUnlock = compile('0x' + hex(allSig) + ' 0x' + hex(T.pub('campaign')) + ' 0');
  const allOriginal = VM.execute({ lockingScript: crowdfund.lockingScript,
    unlockingScript: allUnlock, tx: pledge.tx });
  assert.equal(allOriginal.success, true, allOriginal.error || 'no error');
  const allExtended = VM.execute({ lockingScript: crowdfund.lockingScript,
    unlockingScript: allUnlock, tx: extended });
  assert.equal(allExtended.success, false);
});

/* ---- P0-2: AMM state is read from the real UTXO and output ---- */

function u64le(value) {
  const outBytes = new Uint8Array(8);
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    outBytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return outBytes;
}
function reserveCommitmentHex(x, y) {
  return hex(C.concat(u64le(x), u64le(y)));
}

test('AMM covenant reads real reserve state and passes a legitimate transition', () => {
  const amm = T.getTemplate('amm');
  assert.equal(amm.tx.inputs[0].value, 25000n);
  assert.equal(amm.tx.inputs[0].token.amount, 1000n);
  assert.equal(amm.tx.outputs[0].value, 23000n);
  assert.equal(amm.tx.outputs[0].token.amount, 1100n);
  assert.equal(hex(amm.tx.inputs[0].token.commitment), reserveCommitmentHex(1000n, 25000n));
  assert.equal(hex(amm.tx.outputs[0].token.commitment), reserveCommitmentHex(1100n, 23000n));
  const r = VM.execute({ lockingScript: amm.lockingScript, unlockingScript: amm.unlockingScript, tx: amm.tx });
  assert.equal(r.success, true, r.error || 'no error');
  assert.ok(1100n * 23000n >= 1000n * 25000n);
});

test('AMM covenant rejects attacker-supplied fake reserves 1 x 25,000,000', () => {
  const amm = T.getTemplate('amm');
  const fake = compile('1 25000000 0x' + hex(T.signTx('lp', amm.tx)) + ' 0x' + hex(T.pub('lp')));
  const r = VM.execute({ lockingScript: amm.lockingScript, unlockingScript: fake, tx: amm.tx });
  assert.equal(r.success, false);
});

/* ---- P1-5: witness item-count varint is not double counted ---- */

test('minimal one-input P2WSH witness accounting is exactly 9 bytes', () => {
  const r = FEES.analyzeSpend({
    inputs: 1, outputs: 0,
    unlockingScript: new Uint8Array(),
    lockingScript: h2b('5151515151'),
    feeRateSatVb: 1, mastDepth: 0
  });
  const sw = r.profiles.find((p) => p.id === 'segwit-p2wsh');
  assert.equal(sw.witnessBytes, 9);
  const tr = r.profiles.find((p) => p.id === 'taproot-scriptpath');
  assert.equal(tr.witnessBytes, 43);
});

/* ---- P0-3 and README verification hygiene ---- */

test('packaged test command uses a portable explicit runner', () => {
  const pkg = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8'));
  assert.notEqual(pkg.scripts.test, 'node --test test/');
  assert.match(pkg.scripts.test, /run-tests\.mjs/);
  assert.ok(existsSync(join(__dirname, '..', 'scripts', 'run-tests.mjs')));
});

test('README does not carry an unverified browser audit claim', () => {
  const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf8');
  assert.doesNotMatch(readme, /headless Chromium audit/i);
});
