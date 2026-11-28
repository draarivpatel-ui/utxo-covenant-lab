'use strict';
/* Round 2 consensus regressions for the independent Sol review. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');
const FEES = require('../src/fees.js');

const hex = C.bytesToHex, h2b = C.hexToBytes;
const CHECKSIG_LOCK = OPC.compileAsm('OP_CHECKSIG');

function compile(s) { return OPC.compileAsm(s || ''); }
function run(locking, unlocking, tx) {
  return VM.execute({
    lockingScript: locking instanceof Uint8Array ? locking : compile(locking),
    unlockingScript: unlocking instanceof Uint8Array ? unlocking : compile(unlocking),
    tx: tx || null
  });
}
function csvTx(sequence, extra) {
  return VM.normalizeTx(Object.assign({
    version: 2, locktime: 0, inputIndex: 0,
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: sequence }],
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }]
  }, extra || {}));
}
function reverseHex(bytes) {
  return hex(Uint8Array.from(bytes).reverse());
}
function readCompactSize(bytes, at) {
  const first = bytes[at];
  if (first < 0xfd) return { value: first, size: 1 };
  if (first === 0xfd) return { value: bytes[at + 1] | (bytes[at + 2] << 8), size: 3 };
  if (first === 0xfe) {
    return { value: (bytes[at + 1] | (bytes[at + 2] << 8) | (bytes[at + 3] << 16) | (bytes[at + 4] << 24)) >>> 0, size: 5 };
  }
  throw new Error('test parser only needs compact sizes below 2^32');
}
function u32le(bytes, at) {
  return (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0;
}
function parseWireTx(rawHex, spentIndex, spentScript) {
  const b = h2b(rawHex);
  let at = 0;
  const version = u32le(b, at); at += 4;
  const inCount = readCompactSize(b, at); at += inCount.size;
  const inputs = [];
  for (let n = 0; n < inCount.value; n++) {
    const outpointTxHash = b.slice(at, at + 32); at += 32;
    const outpointIndex = u32le(b, at); at += 4;
    const scriptLen = readCompactSize(b, at); at += scriptLen.size + scriptLen.value;
    const sequence = u32le(b, at); at += 4;
    inputs.push({ value: 0n, bytecode: n === spentIndex ? spentScript : new Uint8Array(), token: null,
      outpointTxHash: outpointTxHash, outpointIndex: outpointIndex, sequence: sequence });
  }
  const outCount = readCompactSize(b, at); at += outCount.size;
  const outputs = [];
  for (let n = 0; n < outCount.value; n++) {
    let value = 0n;
    for (let k = 0; k < 8; k++) value |= BigInt(b[at + k]) << BigInt(8 * k);
    at += 8;
    const scriptLen = readCompactSize(b, at); at += scriptLen.size;
    const bytecode = b.slice(at, at + scriptLen.value); at += scriptLen.value;
    outputs.push({ value: value, bytecode: bytecode, token: null });
  }
  const locktime = u32le(b, at); at += 4;
  assert.equal(at, b.length, 'wire fixture fully consumed');
  return VM.normalizeTx({ version: version, locktime: locktime, inputIndex: spentIndex,
    inputs: inputs, outputs: outputs });
}

/* BCHN v26.1.0 src/test/data/sighash.json vectors. The hash type is a
   uint32 in the vector format; the final digest hex is the consensus
   display byte order, so these tests compare the reversed digest bytes. */
const BCHN_VECTORS = [
  {
    name: 'SIGHASH_ALL forkid',
    raw: '13938a7d011e4545c281cbd8c6c85c796194285adb908ab052755cf65b60c5f7fc7e0e125c020000000953530000ac6a526a00d36774ce04d94bb802000000000600516353ac63f9f9fe000000000000b0123a05000000000251ace0b7c10400000000055351abab6300000000',
    script: '5300655100', inputIndex: 0, hashType: 0x1be50b41,
    expected: '6bfb3e169f83f480b12c45223182650ae9dfa1e6be45e42a70b4bfdbf75cf923'
  },
  {
    name: 'SIGHASH_NONE forkid',
    raw: '84899c7602ddc570c897ee99edc6a6dc9c3a0da16f6be46f0e7195b498cdedaa3cb770c5b502000000045152635348b31c6768815b8ac924a10b821675ae9fba28197a6419fda574432561d50828dd3f77a40300000000ffbe079b0278e8f10400000000026a537850dd01000000000653006300520000000000',
    script: '5165635200', inputIndex: 0, hashType: 0xedb29442,
    expected: '50c9f573a2fad3d94513d0443becc8fc6d02d4e5733df3e1e5da973a779cfca4'
  },
  {
    name: 'SIGHASH_SINGLE forkid',
    raw: '697e29af01d275c36d6b3424db612b546ee7fcad7cbf297f32376fe9e8a92131ed89994af30300000003516363ffffffff0181b604010000000004ab6aabab002c37a9',
    script: '636a5153ac52ac6352', inputIndex: 0, hashType: 0x19cb1543,
    expected: '99dbc3ea9cf5ebb68af86d7edccebdb61e566c6fc272cbeae3b5bf75e98505bf'
  },
  {
    name: 'SIGHASH_ALL forkid anyonecanpay',
    raw: '93d8f06902da2ce38da2097a129d4c18f5232807c6b29ab1755c4847df971b9b7cb931e84b01000000075165acac006563ffffffff53f90702c960b353a1aa190c824ed00b2d54e82f5dcabe0e2c554315d842e0510300000008515153ab5253ac51b876d449016b8314000000000003ab0053ebfa6370',
    script: '6aac5353ab51ac00ac', inputIndex: 1, hashType: 0xfd3ae4c1,
    expected: '5584674cffe5d565975fa00b9ba77c75c030e37df280331c108c7fada6331636'
  }
];

test('BCHN independent digest vectors match the ForkID preimage exactly', () => {
  for (const vector of BCHN_VECTORS) {
    const script = h2b(vector.script);
    const tx = parseWireTx(vector.raw, vector.inputIndex, script);
    const digest = VM.computeSighash(tx, vector.hashType, script);
    assert.equal(reverseHex(digest), vector.expected, vector.name);
  }
});

function sigTx(inputs, outputs, inputIndex) {
  return VM.normalizeTx({ version: 2, locktime: 0, inputIndex: inputIndex || 0,
    inputs: inputs, outputs: outputs });
}
function sigInput(seed, sequence) {
  return { value: 100000n, bytecode: CHECKSIG_LOCK, token: null,
    outpointTxHash: new Uint8Array(32).fill(seed), outpointIndex: seed, sequence: sequence };
}
function sigOutput(value) {
  return { value: BigInt(value), bytecode: new Uint8Array(), token: null };
}
function signedUnlock(tx, hashType) {
  const sig = T.signTx('owner', tx, hashType);
  return compile('0x' + hex(sig) + ' 0x' + hex(T.pub('owner')));
}

test('SIGHASH_SINGLE without a paired output uses the zero output hash', () => {
  const tx = sigTx([sigInput(1, 0xfffffffe), sigInput(2, 0xfffffffd)], [sigOutput(99000)], 1);
  const unlock = signedUnlock(tx, 0x43);
  const pass = run('OP_CHECKSIG', unlock, tx);
  assert.equal(pass.success, true, pass.error || 'no error');
  const changedOutputs = sigTx(tx.inputs, [sigOutput(1234)], 1);
  const replay = run('OP_CHECKSIG', unlock, changedOutputs);
  assert.equal(replay.success, true, replay.error || 'no error');
});

test('SIGHASH_NONE excludes other input sequences from the preimage', () => {
  const tx = sigTx([sigInput(1, 0xfffffffe), sigInput(2, 0xfffffffd)], [sigOutput(99000)], 0);
  const unlock = signedUnlock(tx, 0x42);
  const mutatedInputs = [tx.inputs[0], Object.assign({}, tx.inputs[1], { sequence: 7 })];
  const mutated = sigTx(mutatedInputs, tx.outputs, 0);
  const r = run('OP_CHECKSIG', unlock, mutated);
  assert.equal(r.success, true, r.error || 'no error');
});

test('CashTokens consensus prefix encoding matches independent CHIP vectors', () => {
  const category = h2b('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
  assert.equal(hex(VM.serializeTokenPrefix({ category: category, amount: 1n })),
    'ef' + 'bb'.repeat(32) + '1001');
  assert.equal(hex(VM.serializeTokenPrefix({ category: category, commitment: h2b('cc'), nft: true, amount: 0n })),
    'ef' + 'bb'.repeat(32) + '6001cc');
  assert.equal(hex(VM.serializeTokenPrefix({ category: category, commitment: h2b('cccc'), nft: 'mutable', amount: 253n })),
    'ef' + 'bb'.repeat(32) + '7102ccccfdfd00');
});

test('SIGHASH_UTXOS commits every spent output and rejects anyonecanpay', () => {
  const tx = sigTx([sigInput(1, 0xfffffffe), sigInput(2, 0xfffffffd)], [sigOutput(99000)], 0);
  const unlock = signedUnlock(tx, 0x61);
  const pass = run('OP_CHECKSIG', unlock, tx);
  assert.equal(pass.success, true, pass.error || 'no error');
  const mutatedInputs = [tx.inputs[0], Object.assign({}, tx.inputs[1], { value: 99999n })];
  const mutated = sigTx(mutatedInputs, tx.outputs, 0);
  const replay = run('OP_CHECKSIG', unlock, mutated);
  assert.equal(replay.success, false);
  const invalidSig = C.concat(T.sign('owner'), Uint8Array.of(0xe1));
  const badType = compile('0x' + hex(invalidSig) + ' 0x' + hex(T.pub('owner')));
  const bad = run('OP_CHECKSIG', badType, tx);
  assert.equal(bad.success, false);
});

/* ---- BIP112 validation context ---- */

test('CSV rejects operands longer than the BIP112 five byte limit', () => {
  const r = run('1099511627776 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', csvTx(0));
  assert.equal(r.success, false);
  assert.match(r.error || '', /SCRIPT_NUM_OVERFLOW|5 bytes/);
});

test('CSV cannot be disabled by a transaction-supplied simulation field', () => {
  const tx = csvTx(0xffffffff, { locktimeEnforced: false });
  const r = run('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', tx);
  assert.equal(r.success, false);
  assert.match(r.error || '', /UNSATISFIED_SEQUENCE/);
});

/* ---- AMM active input and token conservation ---- */

function tokenBalance(items, categoryHex) {
  return items.reduce((sum, item) => {
    const token = item.token;
    if (!token || hex(token.category) !== categoryHex) return sum;
    return sum + token.amount;
  }, 0n);
}

test('passing AMM fixtures conserve fungible tokens with real funding inputs', () => {
  const amm = T.getTemplate('amm');
  for (const label of ['Valid swap, invariant preserved', 'Valid swap, exact invariant']) {
    const fx = amm.fixtures.find((f) => f.label === label);
    assert.ok(fx, label);
    const categoryHex = hex(fx.tx.outputs[0].token.category);
    const inputTokens = tokenBalance(fx.tx.inputs, categoryHex);
    const outputTokens = tokenBalance(fx.tx.outputs, categoryHex);
    assert.ok(outputTokens <= inputTokens, label + ' token balance ' + inputTokens + ' -> ' + outputTokens);
    const inputSats = fx.tx.inputs.reduce((a, i) => a + i.value, 0n);
    const outputSats = fx.tx.outputs.reduce((a, o) => a + o.value, 0n);
    assert.ok(outputSats <= inputSats, label + ' satoshi balance');
  }
});

test('AMM covenant reads the pool at the active input index', () => {
  const amm = T.getTemplate('amm');
  const valid = amm.fixtures.find((f) => f.label === 'Valid swap, invariant preserved');
  const categoryHex = hex(valid.tx.outputs[0].token.category);
  const pool = valid.tx.inputs.find((i) => hex(i.bytecode) === hex(amm.lockingScript));
  assert.ok(pool, 'pool input exists');
  const delta = valid.tx.outputs[0].token.amount - pool.token.amount;
  assert.ok(delta > 0n, 'test uses a token-increasing swap');
  const funding = { value: 1000n, bytecode: T.p2pkhScript('lp'), token: {
      category: pool.token.category, commitment: null, amount: delta, nft: null },
    outpointTxHash: new Uint8Array(32).fill(8), outpointIndex: 8, sequence: 0xffffffff };
  const tx = VM.normalizeTx({ version: 2, locktime: 0, inputIndex: 1,
    inputs: [funding, Object.assign({}, pool, { outpointTxHash: new Uint8Array(32).fill(7), outpointIndex: 7 })],
    outputs: valid.tx.outputs });
  const sig = T.signTx('lp', tx);
  const unlock = compile('1100 23000 0x' + hex(sig) + ' 0x' + hex(T.pub('lp')));
  const r = VM.execute({ lockingScript: amm.lockingScript, unlockingScript: unlock, tx: tx });
  assert.equal(r.success, true, r.error || 'no error');
  assert.equal(tokenBalance(tx.inputs, categoryHex) >= tokenBalance(tx.outputs, categoryHex), true);
});

/* ---- remaining review closure checks ---- */

test('workflow invokes npm test through the portable runner', () => {
  const workflow = readFileSync(join(__dirname, '..', '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(workflow, /npm test/);
  assert.doesNotMatch(workflow, /node --test test\//);
});

test('OP_0 is priced as an empty witness item', () => {
  const items = FEES.witnessItems(compile('OP_0'));
  assert.equal(items.length, 1);
  assert.equal(items[0].length, 0);
  assert.equal(FEES.witnessStackBytes(items), 2);
});

test('README qualifies the legacy shift opcode scope', () => {
  const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf8');
  assert.match(readme, /0x8d\/0x8e/);
  assert.match(readme, /0x98\/0x99/);
});
