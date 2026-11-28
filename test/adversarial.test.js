/* adversarial.test.js - regression coverage for every finding from the
   hostile audit: curve validation, sighash binding, digest substitution,
   value conservation, timelock semantics, dead-branch accounting, DER
   strictness, structured failures and ASM/decompiler edge cases. */
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const C = require('../src/crypto.js');
const OPC = require('../src/opcodes.js');
const VM = require('../src/vm.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;
const secp = C.secp256k1;

function run(locking, unlocking, tx, opts) {
  const toCode = (s) => (s instanceof Uint8Array ? s : OPC.compileAsm(s || ''));
  return VM.execute(Object.assign({
    lockingScript: toCode(locking), unlockingScript: toCode(unlocking), tx: tx || null
  }, opts));
}
function pass(l, u, tx, o) { const r = run(l, u, tx, o); assert.equal(r.success, true, 'expected success, got ' + r.error); return r; }
function fail(l, u, tx, re, o) { const r = run(l, u, tx, o); assert.equal(r.success, false, 'expected failure'); if (re) assert.match(r.error || '', re); return r; }

/* ---- finding 1: uncompressed off-curve public keys ---- */

test('uncompressed pubkeys must lie on the curve', () => {
  /* Rebuild a valid uncompressed key from a compressed fixture key. */
  const pkCompressed = T.pub('owner');
  const pt = secp.pubkeyToPoint(pkCompressed);
  const uncompressed = C.concat(
    Uint8Array.of(0x04), secp.bigintToBytes(pt.X, 32), secp.bigintToBytes(pt.Y, 32));
  assert.deepEqual(secp.pubkeyToPoint(uncompressed).X, pt.X, 'honest uncompressed key accepted');
  /* An off-curve point (x^3+7 broken by +1) must be rejected, not trusted. */
  const forged = Uint8Array.from(uncompressed);
  forged[64] ^= 0x01;
  assert.throws(() => secp.pubkeyToPoint(forged), /not on curve/);
  const digest = C.sha256(utf8('m'));
  const sig = secp.signEcdsa(digest, T.KEYS.owner);
  assert.equal(secp.verifyEcdsa(digest, sig, pkCompressed), true);
  assert.throws(() => secp.verifyEcdsa(digest, sig, forged), /not on curve/);
});

/* ---- finding 2: OP_ACTIVEBYTECODE reads the executing script ---- */

test('OP_ACTIVEBYTECODE cannot be supplied through the transaction', () => {
  const covenant = OPC.compileAsm('0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUAL');
  const tx = VM.normalizeTx({
    /* attacker claims the "active" bytecode is their own p2pkh output */
    activeBytecode: T.p2pkhScript('attacker'),
    inputs: [{ value: 100000n, bytecode: covenant, outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }],
    outputs: [{ value: 99000n, bytecode: T.p2pkhScript('attacker'), token: null }]
  });
  const r = VM.execute({ lockingScript: covenant, unlockingScript: new Uint8Array(), tx: tx });
  assert.equal(r.success, false);
});

/* ---- finding 3: signatures bind to the transaction ---- */

test('a signature cannot be replayed after the transaction changes', () => {
  const tx0 = VM.normalizeTx({ inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIG'), outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }] });
  const un = '0x' + hex(T.signTx('owner', tx0)) + ' 0x' + hex(T.pub('owner'));
  pass('OP_CHECKSIG', un, tx0);
  /* Add a theft output: the digest covers outputs so the sig breaks. */
  const tx1 = VM.normalizeTx({
    inputs: tx0.inputs,
    outputs: tx0.outputs.concat([{ value: 1n, bytecode: new Uint8Array(), token: null }])
  });
  fail('OP_CHECKSIG', un, tx1, /EVAL_FALSE/);
  /* Change the spent input bytecode: also bound. */
  const tx2 = VM.normalizeTx({
    inputs: [{ value: 100000n, bytecode: OPC.compileAsm('1'), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }]
  });
  fail('OP_CHECKSIG', un, tx2, /SCRIPT_BYTECODE_MISMATCH/);
});

test('a signature from one template does not replay on another', () => {
  const vault = T.getTemplate('vault'), oracle = T.getTemplate('oracle');
  /* The vault owner sig commits to the vault tx; the oracle's digest differs. */
  const oLock = oracle.lockingScript;
  const oTx = oracle.tx;
  const vaultSig = T.signTx('owner', vault.tx);
  const vaultPk = hex(T.pub('owner'));
  const oracleMsg = h2b(oracle.oracleMessage);
  const oSig = secp.signEcdsa(C.sha256d(oracleMsg), T.KEYS.oracle);
  const un = OPC.compileAsm('0x' + hex(oSig) + ' 0x' + hex(oracleMsg) +
    ' 0x' + hex(vaultSig) + ' 0x' + vaultPk);
  const r = VM.execute({ lockingScript: oLock, unlockingScript: un, tx: oTx });
  assert.equal(r.success, false, 'cross-template replay must fail');
});

/* ---- finding 4: CHECKDATASIG digest substitution ---- */

test('CHECKDATASIGVERIFY ignores any transaction-supplied digest table', () => {
  const oracle = T.getTemplate('oracle');
  /* The honest fixture unlocking already verifies; poison the digest table
     on the normalized tx and it must still verify, because the VM hashes
     the pushed message itself. */
  const tx = oracle.tx;
  tx.dataSigMessages = {};
  tx.dataSigMessages[oracle.oraclePubkey + ':' + oracle.oracleMessage] = C.sha256d(utf8('forged'));
  const f = oracle.fixtures.find((x) => /Valid oracle/.test(x.label));
  const r = VM.execute({ lockingScript: oracle.lockingScript,
    unlockingScript: f.unlockingScript, tx: tx });
  assert.equal(r.success, true, 'honest attestation verifies regardless of supplied table');
});

/* ---- finding 5: value conservation ---- */

test('outputs may not exceed inputs', () => {
  const tx = VM.normalizeTx({
    inputs: [{ value: 1n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }],
    outputs: [{ value: 500000n, bytecode: new Uint8Array(), token: null }]
  });
  fail('1', '', tx, /VALUE_CONSERVATION/);
});

test('negative values are rejected', () => {
  const tx = {
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }],
    outputs: [{ value: -5n, bytecode: new Uint8Array(), token: null }]
  };
  assert.throws(() => VM.normalizeTx(tx), /uint64 out of range/);
  fail('1', '', tx, /TX_MODEL/);
});

/* ---- finding 6: timelock semantics ---- */

test('CLTV with locktime zero fails a positive threshold', () => {
  const tx = VM.normalizeTx({ locktime: 0 });
  fail('900000 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', tx, /UNSATISFIED_LOCKTIME/);
});

test('negative CLTV and CSV operands are rejected', () => {
  const tx = VM.normalizeTx({
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 5 }]
  });
  fail('-5 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', tx, /NEGATIVE_LOCKTIME/);
  fail('-5 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', tx, /NEGATIVE_SEQUENCE/);
});

test('CSV with an out-of-range input index fails instead of disabling itself', () => {
  assert.throws(() => VM.normalizeTx({ inputIndex: 7 }), /out of range/);
  fail('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', { inputIndex: 7 }, /INVALID_TX/);
});

test('timelock operands require minimal encoding', () => {
  const tx = VM.normalizeTx({ locktime: 900001 });
  /* 900000 non-minimally encoded as 4 bytes: 40 e2 0d 00 */
  fail('0x40e20d00 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', tx, /MINIMAL/);
});

/* ---- finding 7: dead-branch opcode accounting ---- */

test('dead-branch opcodes still count against the op budget', () => {
  const nops = Array.from({ length: 250 }, () => 'OP_NOP').join(' ');
  fail('OP_IF ' + nops + ' OP_ENDIF 1', '0', null, /OP_COUNT/);
});

test('dead-branch conditional pairs still count and stay balanced', () => {
  const pairs = Array.from({ length: 300 }, () => 'OP_IF OP_ENDIF').join(' ');
  fail('OP_IF ' + pairs + ' OP_ENDIF 1', '0', null, /OP_COUNT/);
});

test('unknown and disabled opcodes inside dead branches are skipped', () => {
  /* Raw opcode bytes: 63=IF, ff=unknown, ae=CHECKMULTISIG, 62=VER, 68=ENDIF, 51=1. */
  pass(h2b('63ffae6851'), h2b('00'));            /* dead branch: ff and ae skipped */
  fail(h2b('63626851'), h2b('51'), null, /DISABLED_OPCODE/); /* live OP_VER fails */
  fail(h2b('63ae6851'), h2b('51'), null, /DISABLED_OPCODE/); /* live CHECKMULTISIG fails */
});

/* ---- finding 8: strict DER ---- */

test('DER sequence may not carry garbage or non-minimal integers', () => {
  const digest = C.sha256(utf8('m'));
  const sig = secp.signEcdsa(digest, T.KEYS.owner);
  assert.equal(secp.verifyEcdsa(digest, sig, T.pub('owner')), true);
  const pk = T.pub('owner');
  /* Append junk INSIDE the sequence: bump seq len, pad with a byte. */
  const garbage = Uint8Array.from(sig);
  garbage[1] += 1;
  const padded = C.concat(garbage, Uint8Array.of(0));
  assert.throws(() => secp.verifyEcdsa(digest, padded, pk));
  /* Non-minimal r: 30 len 02 rlen <r> -> 30 len+1 02 rlen+1 00 <r>. */
  const rLen = sig[3];
  const nonmin = C.concat(sig.slice(0, 3), Uint8Array.of(rLen + 1, 0), sig.slice(4));
  nonmin[1] += 1;
  assert.throws(() => secp.verifyEcdsa(digest, nonmin, pk), /non-minimal/);
  /* A bogus hashtype byte is rejected. */
  const withType = C.concat(sig, Uint8Array.of(0xff));
  assert.throws(() => secp.verifyEcdsa(digest, withType, pk), /hash type/);
});

/* ---- finding 9: structured failures on malformed input ---- */

test('malformed transactions and scripts fail structurally', () => {
  const cases = [
    { tx: { inputs: [{ value: 'abc' }] } },
    { tx: { inputs: [{ value: 1.5 }] } },
    { tx: { inputs: [{ bytecode: 'zz' }] } },
    { tx: { inputIndex: 999999 } },
    { tx: { inputIndex: -1 } },
    { lockingScript: 'OP_DUP' },
    { lockingScript: 'not hex at all' }
  ];
  cases.forEach(function (c, i) {
    const r = VM.execute({ lockingScript: c.lockingScript || OPC.compileAsm('1'),
      unlockingScript: new Uint8Array(), tx: c.tx });
    assert.equal(r.success, false, 'case ' + i + ' should fail');
    assert.ok(typeof r.error === 'string' && r.error.length > 0);
  });
});

test('a non-finite step limit falls back to the bound', () => {
  const r = run('1 ' + Array.from({ length: 30 }, () => 'OP_DEPTH OP_DROP').join(' '), '', null, { maxSteps: 'abc' });
  assert.equal(r.success, true, 'default bound applies instead of disabling limits');
});

/* ---- findings 10-12: asm, stats, decompile fidelity ---- */

test('comments never cut inside quoted ASM literals', () => {
  const a = OPC.compileAsm("'a#b' 'c//d'");
  const ins = OPC.parseBytecode(a);
  assert.equal(hex(ins[0].data), hex(utf8('a#b')));
  assert.equal(hex(ins[1].data), hex(utf8('c//d')));
});

test('scriptStats counts ops exactly like the VM', () => {
  /* Same program through both counters: only opcodes above OP_16 count. */
  const s = OPC.scriptStats(OPC.compileAsm('OP_1 OP_2 OP_3 OP_NOP'));
  assert.equal(s.ops, 1);
  const r = run('OP_1 OP_2 OP_3 OP_NOP', '');
  assert.equal(r.opCount, 1);
});

test('decompileAsm round-trips non-minimal pushes byte for byte', () => {
  const raw = h2b('4c010151'); /* OP_PUSHDATA1 0x01 ; OP_1 */
  const asm = OPC.decompileAsm(raw);
  assert.deepEqual(hex(OPC.compileAsm(asm)), '4c010151');
  const raw2 = h2b('0201ff51'); /* direct push of ff then OP_1 */
  assert.deepEqual(hex(OPC.compileAsm(OPC.decompileAsm(raw2))), '0201ff51');
});

test('getTemplate is cached and returns consistent objects', () => {
  assert.equal(T.getTemplate('vault'), T.getTemplate('vault'));
});

/* ---- template-level attacks the audit reproduced ---- */

test('vault cannot be drained through a second theft output', () => {
  const t = T.getTemplate('vault');
  const theft = t.fixtures.find((f) => /Extra output theft/.test(f.label));
  const r = VM.execute({ lockingScript: t.lockingScript,
    unlockingScript: theft.unlockingScript, tx: theft.tx });
  assert.equal(r.success, false);
});

test('every template fixture still behaves as labelled', () => {
  T.listIds().forEach(function (id) {
    const t = T.getTemplate(id);
    t.fixtures.forEach(function (f) {
      const r = VM.execute({ lockingScript: t.lockingScript,
        unlockingScript: f.unlockingScript, tx: f.tx });
      assert.equal(r.success, f.expected, id + ' / ' + f.label + ' -> ' + r.error);
    });
  });
});
