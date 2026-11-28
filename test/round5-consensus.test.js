'use strict';
/* Round 5 consensus regressions for transaction signature hash ordering and
   uint32 outpoint validation. */
const test = require('node:test');
const assert = require('node:assert/strict');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex;
const CHECKSIG_LOCK = OPC.compileAsm('OP_CHECKSIG');

function compile(s) { return OPC.compileAsm(s || ''); }
function run(locking, unlocking, tx) {
  return VM.execute({
    lockingScript: locking instanceof Uint8Array ? locking : compile(locking),
    unlockingScript: unlocking instanceof Uint8Array ? unlocking : compile(unlocking),
    tx: tx || null
  });
}
function sigTx(inputBytecode) {
  return VM.normalizeTx({
    version: 2, locktime: 0, inputIndex: 0,
    inputs: [{ value: 100000n, bytecode: inputBytecode || CHECKSIG_LOCK, token: null,
      outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xfffffffe }],
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }]
  });
}
function unlockWithSig(sig) {
  return compile('0x' + hex(sig) + ' 0x' + hex(T.pub('owner')));
}
function txWithOutpointIndex(outpointIndex) {
  return {
    version: 2, locktime: 0, inputIndex: 0,
    inputs: [{ value: 1000n, bytecode: new Uint8Array(), token: null,
      outpointTxHash: new Uint8Array(32), outpointIndex: outpointIndex, sequence: 0xffffffff }],
    outputs: [{ value: 900n, bytecode: new Uint8Array(), token: null }]
  };
}

test('OP_CHECKSIG rejects a missing ForkID bit before scalar range validation', () => {
  const tx = sigTx(CHECKSIG_LOCK);
  const sig = C.concat(C.secp256k1.encodeDer(0n, 6n), Uint8Array.of(0x01));
  const r = run('OP_CHECKSIG', unlockWithSig(sig), tx);
  assert.equal(r.success, false, 'an invalid scalar must not mask the missing ForkID bit');
  assert.match(r.error || '', /SIGHASH_TYPE/);
  assert.match(r.error || '', /FORKID/i);
  assert.doesNotMatch(r.error || '', /^EVAL_FALSE/);
});

test('OP_CHECKSIG keeps a valid ForkID scalar encoding failure as ordinary false', () => {
  const tx = sigTx(CHECKSIG_LOCK);
  const sig = C.concat(C.secp256k1.encodeDer(0n, 6n), Uint8Array.of(0x41));
  const r = run('OP_CHECKSIG', unlockWithSig(sig), tx);
  assert.equal(r.success, false);
  assert.match(r.error || '', /^EVAL_FALSE/);
});

test('normalizeTx rejects outpoint indexes outside the uint32 wire range', () => {
  const badIndexes = [-1, 1.5, 0x100000000, 0x100000001, NaN, Infinity, -Infinity];
  for (const bad of badIndexes) {
    assert.throws(() => VM.normalizeTx(txWithOutpointIndex(bad)), /OUTPOINT_INDEX|uint32/i,
      'outpoint index ' + String(bad) + ' must be rejected');
  }
});

test('normalizeTx preserves the maximum uint32 outpoint index in wire order', () => {
  const tx = VM.normalizeTx(txWithOutpointIndex(0xffffffff));
  assert.equal(tx.inputs[0].outpointIndex, 0xffffffff);
  const serialized = VM.serializeTx(tx);
  assert.deepEqual(Array.from(serialized.slice(37, 41)), [255, 255, 255, 255]);
});
