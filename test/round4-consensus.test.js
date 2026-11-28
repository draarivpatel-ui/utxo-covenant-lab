'use strict';
/* Round 4 consensus regressions for the independent Sol Round 3 review. */
const test = require('node:test');
const assert = require('node:assert/strict');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;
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
function token(cat, commitment, nft, amount) {
  return { category: cat, commitment: commitment, amount: amount === undefined ? 0n : BigInt(amount), nft: nft };
}
function input(seed, outpointIndex, tok, value) {
  return { value: BigInt(value === undefined ? 1000 : value), bytecode: new Uint8Array(), token: tok || null,
    outpointTxHash: new Uint8Array(32).fill(seed), outpointIndex: outpointIndex, sequence: 0xffffffff };
}
function output(value, tok) {
  return { value: BigInt(value), bytecode: new Uint8Array(), token: tok || null };
}
function multiInputTx(inputs, outputs) {
  return { version: 2, locktime: 0, inputIndex: 0, inputs: inputs, outputs: outputs };
}

test('parseDer classifies an invalid hash byte before scalar range validation', () => {
  const sig = C.concat(C.secp256k1.encodeDer(0n, 6n), Uint8Array.of(0xff));
  assert.throws(() => C.secp256k1.parseDer(sig, true), /hash type/);
});

test('OP_CHECKSIG fails an invalid hash byte even when scalars are out of range', () => {
  const tx = sigTx(CHECKSIG_LOCK);
  const sig = C.concat(C.secp256k1.encodeDer(0n, 6n), Uint8Array.of(0xff));
  const r = run('OP_CHECKSIG', unlockWithSig(sig), tx);
  assert.equal(r.success, false, 'an invalid hash type must fail the script');
  assert.match(r.error || '', /SIGHASH_TYPE|HASH TYPE|hash type/);
  assert.doesNotMatch(r.error || '', /^EVAL_FALSE/);
});

test('an exact duplicate outpoint is rejected even without tokens', () => {
  const tx = multiInputTx([input(9, 3, null, 600), input(9, 3, null, 600)], [output(1000, null)]);
  const r = run('1', '', tx);
  assert.equal(r.success, false, 'the same outpoint must not be spent twice in one transaction');
  assert.match(r.error || '', /DUPLICATE_OUTPOINT|duplicate outpoint/i);
});

test('a duplicated outpoint cannot double count fungible token inputs', () => {
  const cat = C.sha256(utf8('round4-duplicate-fungible'));
  const inTok = token(cat, null, null, 60n);
  const outTok = token(cat, null, null, 100n);
  const tx = multiInputTx([input(10, 4, inTok, 1000), input(10, 4, inTok, 1000)], [output(900, outTok)]);
  const r = run('1', '', tx);
  assert.equal(r.success, false, 'one 60 unit UTXO must not fund a 100 unit output twice');
  assert.match(r.error || '', /DUPLICATE_OUTPOINT|duplicate outpoint/i);
});

test('a duplicated outpoint cannot double count mutable NFT authority', () => {
  const cat = C.sha256(utf8('round4-duplicate-mutable'));
  const inTok = token(cat, h2b('aa'), 'mutable', 0n);
  const outputs = [
    output(400, token(cat, h2b('bb'), 'mutable', 0n)),
    output(500, token(cat, h2b('cc'), 'mutable', 0n))
  ];
  const tx = multiInputTx([input(11, 5, inTok, 1000), input(11, 5, inTok, 1000)], outputs);
  const r = run('1', '', tx);
  assert.equal(r.success, false, 'one mutable UTXO must not authorize two mutable continuations');
  assert.match(r.error || '', /DUPLICATE_OUTPOINT|duplicate outpoint/i);
});

test('distinct outpoints still count as separate token authority', () => {
  const cat = C.sha256(utf8('round4-distinct-mutable'));
  const inTok = token(cat, h2b('aa'), 'mutable', 0n);
  const outputs = [
    output(400, token(cat, h2b('bb'), 'mutable', 0n)),
    output(500, token(cat, h2b('cc'), 'mutable', 0n))
  ];
  const tx = multiInputTx([input(12, 6, inTok, 1000), input(12, 7, inTok, 1000)], outputs);
  const r = run('1', '', tx);
  assert.equal(r.success, true, r.error || 'no error');
});
