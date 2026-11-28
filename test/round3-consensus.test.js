'use strict';
/* Round 3 consensus regressions for the independent Sol Round 2 review. */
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
function category(seed) {
  return C.sha256(utf8('round3-category:' + seed));
}
function token(cat, commitment, nft, amount) {
  return { category: cat, commitment: commitment, amount: amount === undefined ? 0n : BigInt(amount), nft: nft };
}
function tokenTx(inputToken, outputTokens, options) {
  const o = options || {};
  const outs = Array.isArray(outputTokens) ? outputTokens : [outputTokens];
  const values = o.outputValues || outs.map(() => 900n / BigInt(outs.length));
  return {
    version: 2, locktime: 0, inputIndex: 0,
    inputs: [{ value: 1000n, bytecode: new Uint8Array(), token: inputToken,
      outpointTxHash: o.outpointTxHash || new Uint8Array(32).fill(7),
      outpointIndex: o.outpointIndex === undefined ? 1 : o.outpointIndex,
      sequence: 0xffffffff }],
    outputs: outs.map((tok, i) => ({ value: values[i], bytecode: new Uint8Array(), token: tok }))
  };
}
function runTokenTx(tx) {
  return run('1', '', tx);
}

/* ---- CashTokens NFT capability conservation ---- */

test('passing AMM fixtures carry a mutable pool NFT end to end', () => {
  const amm = T.getTemplate('amm');
  for (const label of ['Valid swap, invariant preserved', 'Valid swap, exact invariant']) {
    const fx = amm.fixtures.find((f) => f.label === label);
    assert.ok(fx, label);
    const pool = fx.tx.inputs.find((i) => hex(i.bytecode) === hex(amm.lockingScript));
    assert.ok(pool, label + ' pool input');
    assert.equal(pool.token.nft, 'mutable', label + ' input capability');
    assert.equal(fx.tx.outputs[0].token.nft, 'mutable', label + ' output capability');
    assert.ok(pool.token.commitment.length > 0, label + ' input commitment');
    assert.ok(fx.tx.outputs[0].token.commitment.length > 0, label + ' output commitment');
  }
});

test('an immutable NFT can move only with its exact commitment', () => {
  const cat = category('immutable-exact');
  const input = token(cat, h2b('aa'), 'none');
  const same = runTokenTx(tokenTx(input, token(cat, h2b('aa'), 'none')));
  assert.equal(same.success, true, same.error || 'no error');

  const mutated = runTokenTx(tokenTx(input, token(cat, h2b('bb'), 'none')));
  assert.equal(mutated.success, false, 'immutable commitment mutation must fail');
  assert.match(mutated.error || '', /TOKEN.*NFT|NFT.*TOKEN|EX_NIHILO/);
});

test('NFT capability rules enforce immutable, mutable and minting authority', () => {
  const cat = category('capability-hierarchy');
  const mutableInput = token(cat, h2b('aa'), 'mutable');
  const mutableEdit = runTokenTx(tokenTx(mutableInput, token(cat, h2b('bb'), 'mutable')));
  assert.equal(mutableEdit.success, true, mutableEdit.error || 'no error');

  const mutableUpgrade = runTokenTx(tokenTx(mutableInput, token(cat, h2b('bb'), 'minting')));
  assert.equal(mutableUpgrade.success, false, 'mutable authority must not create minting authority');
  assert.match(mutableUpgrade.error || '', /TOKEN.*NFT|NFT.*TOKEN|EX_NIHILO/);

  const mintingInput = token(cat, h2b('aa'), 'minting');
  const mintingDowngrade = runTokenTx(tokenTx(mintingInput, token(cat, h2b('bb'), 'mutable')));
  assert.equal(mintingDowngrade.success, true, mintingDowngrade.error || 'no error');
});

test('one mutable NFT authorizes only one non-minting output continuation', () => {
  const cat = category('mutable-count');
  const input = token(cat, h2b('aa'), 'mutable');
  const outputs = [token(cat, h2b('bb'), 'mutable'), token(cat, h2b('cc'), 'mutable')];
  const r = runTokenTx(tokenTx(input, outputs, { outputValues: [400n, 500n] }));
  assert.equal(r.success, false, 'one mutable input must not authorize two outputs');
  assert.match(r.error || '', /TOKEN.*NFT|NFT.*TOKEN|EX_NIHILO/);
});

test('token category introspection carries the mutable capability byte', () => {
  const cat = category('category-capability');
  const tok = token(cat, h2b('aa'), 'mutable');
  const tx = tokenTx(tok, token(cat, h2b('bb'), 'mutable'));
  const expected = hex(cat) + '01';
  const inputRead = run('0 OP_UTXOTOKENCATEGORY 0x' + expected + ' OP_EQUAL', '', tx);
  assert.equal(inputRead.success, true, inputRead.error || 'no error');
  const outputRead = run('0 OP_OUTPUTTOKENCATEGORY 0x' + expected + ' OP_EQUAL', '', tx);
  assert.equal(outputRead.success, true, outputRead.error || 'no error');
});

test('the AMM covenant rejects a downgraded immutable pool NFT output', () => {
  const amm = T.getTemplate('amm');
  const valid = amm.fixtures.find((f) => f.label === 'Valid swap, invariant preserved');
  const out = valid.tx.outputs[0];
  const downgraded = VM.normalizeTx({
    version: valid.tx.version, locktime: valid.tx.locktime, inputIndex: valid.tx.inputIndex,
    inputs: valid.tx.inputs,
    outputs: [{ value: out.value, bytecode: out.bytecode,
      token: Object.assign({}, out.token, { nft: 'none' }) }]
  });
  const sig = T.signTx('lp', downgraded);
  const unlock = compile('1100 23000 0x' + hex(sig) + ' 0x' + hex(T.pub('lp')));
  const r = VM.execute({ lockingScript: amm.lockingScript, unlockingScript: unlock, tx: downgraded });
  assert.equal(r.success, false, 'capability downgrade must not satisfy the pool continuation check');
});

test('fungible token amounts require a funding input or a matching genesis outpoint', () => {
  const cat = category('fungible-conservation');
  const exNihilo = runTokenTx(tokenTx(null, token(cat, null, null, 1n)));
  assert.equal(exNihilo.success, false, 'fungible tokens must not appear from nothing');
  assert.match(exNihilo.error || '', /TOKEN|CATEGORY|CONSERVATION/);

  const genesis = tokenTx(null, token(cat, null, null, 1n), {
    outpointTxHash: cat, outpointIndex: 0
  });
  const genesisResult = runTokenTx(genesis);
  assert.equal(genesisResult.success, true, genesisResult.error || 'no error');

  const wrongGenesis = tokenTx(null, token(cat, null, null, 1n), {
    outpointTxHash: category('other-genesis'), outpointIndex: 0
  });
  const wrongResult = runTokenTx(wrongGenesis);
  assert.equal(wrongResult.success, false, 'a different outpoint must not authorize this category');
});

/* ---- signature bytecode binding and hash type validation ---- */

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

test('OP_CHECKSIG rejects a spent input bytecode different from the executing script', () => {
  const foreignInputScript = compile('1');
  const tx = sigTx(foreignInputScript);
  const sig = T.signTx('owner', tx);
  const r = run('OP_CHECKSIG', unlockWithSig(sig), tx);
  assert.equal(r.success, false, 'foreign input bytecode must not be signed for this execution');
  assert.match(r.error || '', /BYTECODE|SCRIPT.*MISMATCH|MISMATCH.*SCRIPT/);
});

test('OP_CHECKSIG derives covered bytecode from the executing script after a code separator', () => {
  const locking = compile('OP_CODESEPARATOR OP_CHECKSIG');
  const tx = sigTx(locking);
  const covered = locking.slice(1);
  const der = C.secp256k1.signEcdsa(VM.computeSighash(tx, 0x41, covered), T.KEYS.owner);
  const sig = C.concat(der, Uint8Array.of(0x41));
  const r = run(locking, unlockWithSig(sig), tx);
  assert.equal(r.success, true, r.error || 'no error');
});

test('invalid or non-ForkID signature hash bytes fail the script', () => {
  const tx = sigTx(CHECKSIG_LOCK);
  for (const hashType of [0x01, 0xe1, 0xff]) {
    const invalidSig = C.concat(T.sign('owner'), Uint8Array.of(hashType));
    const r = run('OP_CHECKSIG', unlockWithSig(invalidSig), tx);
    assert.equal(r.success, false, 'hash type ' + hashType + ' must fail');
    assert.match(r.error || '', /SIGHASH_TYPE|HASH TYPE|hash type/);
    assert.doesNotMatch(r.error || '', /^EVAL_FALSE/);
  }
});

/* ---- BIP112 transaction version validation ---- */

function plainCsvTx(version, sequence) {
  return {
    version: version, locktime: 0, inputIndex: 0,
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), token: null,
      outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: sequence }],
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }]
  };
}
const CSV_SCRIPT = '100 OP_CHECKSEQUENCEVERIFY OP_DROP 1';

test('CSV compares the unsigned 32 bit wire version, including sign-bit versions', () => {
  for (const version of [-1, -2147483648, 0xffffffff]) {
    const r = run(CSV_SCRIPT, '', plainCsvTx(version, 100));
    assert.equal(r.success, true, 'version ' + version + ': ' + (r.error || 'no error'));
  }
  const low = run(CSV_SCRIPT, '', plainCsvTx(1, 100));
  assert.equal(low.success, false);
  assert.match(low.error || '', /UNSATISFIED_SEQUENCE/);
});

test('transaction versions outside the four byte wire representation are rejected', () => {
  for (const version of [-2147483649, 4294967296, 1.5, NaN]) {
    const r = run(CSV_SCRIPT, '', plainCsvTx(version, 100));
    assert.equal(r.success, false, 'version ' + version + ' must be rejected');
    assert.match(r.error || '', /INVALID_TX_VERSION|TX_VERSION/);
  }
});
