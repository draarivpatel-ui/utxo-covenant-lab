'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const VM = require('../src/vm.js');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;

function run(locking, unlocking, tx, opts) {
  const toCode = (s) => (s instanceof Uint8Array ? s : OPC.compileAsm(s || ''));
  return VM.execute(Object.assign({
    lockingScript: toCode(locking), unlockingScript: toCode(unlocking), tx: tx
  }, opts || {}));
}
function top(r) { return r.finalStackHex[r.finalStackHex.length - 1]; }
function pass(locking, unlocking, tx) {
  const r = run(locking, unlocking, tx);
  assert.equal(r.success, true, 'expected success, got ' + r.error);
  return r;
}
function fail(locking, unlocking, tx, re) {
  const r = run(locking, unlocking, tx);
  assert.equal(r.success, false, 'expected failure for ' + locking);
  if (re) assert.match(r.error, re);
  return r;
}

/* -------- stack operations -------- */

test('OP_DUP duplicates the top and OP_DROP removes it', () => {
  const r = run('OP_DUP', '0xaa');
  assert.deepEqual(r.finalStackHex, ['aa', 'aa', 'aa'].slice(0, 2));
  const r2 = run('OP_DROP OP_DUP', '0xaa 0xbb');
  assert.deepEqual(r2.finalStackHex, ['aa', 'aa']);
});

test('OP_DUP underflows on an empty stack', () => {
  fail('OP_DUP', '', null, /INVALID_STACK_OPERATION/);
});

test('OP_SWAP exchanges the top two items', () => {
  const r = run('OP_SWAP', '0xaa 0xbb');
  assert.deepEqual(r.finalStackHex, ['bb', 'aa']);
});

test('OP_OVER copies the second item', () => {
  const r = run('OP_OVER', '0xaa 0xbb');
  assert.deepEqual(r.finalStackHex, ['aa', 'bb', 'aa']);
});

test('OP_ROT brings the third item to the top', () => {
  const r = run('OP_ROT', '0x01 0x02 0x03');
  assert.deepEqual(r.finalStackHex, ['02', '03', '01']);
});

test('OP_NIP removes the second item', () => {
  const r = run('OP_NIP', '0x01 0x02');
  assert.deepEqual(r.finalStackHex, ['02']);
});

test('OP_TUCK inserts a copy of the top under the second', () => {
  const r = run('OP_TUCK', '0x01 0x02');
  assert.deepEqual(r.finalStackHex, ['02', '01', '02']);
});

test('OP_PICK copies the nth item and rejects bad indexes', () => {
  assert.deepEqual(run('0 OP_PICK', '0x01 0x02 0x03').finalStackHex, ['01', '02', '03', '03']);
  assert.deepEqual(run('2 OP_PICK', '0x01 0x02 0x03').finalStackHex, ['01', '02', '03', '01']);
  fail('9 OP_PICK', '0x01', null, /out of range/);
});

test('OP_ROLL moves the nth item to the top and rejects bad indexes', () => {
  assert.deepEqual(run('2 OP_ROLL', '0x01 0x02 0x03').finalStackHex, ['02', '03', '01']);
  fail('3 OP_ROLL', '0x01 0x02', null, /out of range/);
});

test('OP_DEPTH pushes the item count', () => {
  assert.deepEqual(run('OP_DEPTH', '0x01 0x02').finalStackHex, ['01', '02', '02']);
});

test('OP_IFDUP duplicates only a truthy top', () => {
  assert.deepEqual(run('OP_IFDUP', '0x01').finalStackHex, ['01', '01']);
  assert.deepEqual(run('OP_IFDUP 1', '0').finalStackHex, ['', '01']);
});

test('OP_SIZE pushes the byte length of the top item', () => {
  assert.deepEqual(run('OP_SIZE OP_SWAP OP_DROP 3 OP_NUMEQUAL', '0xaabbcc').success, true);
});

test('altstack round-trips and FROMALTSTACK underflows cleanly', () => {
  assert.deepEqual(run('OP_TOALTSTACK OP_FROMALTSTACK', '0xab').finalStackHex, ['ab']);
  fail('OP_TOALTSTACK OP_FROMALTSTACK OP_FROMALTSTACK', '0xab', null, /ALTSTACK/);
});

/* -------- equality and verify -------- */

test('OP_EQUAL and OP_EQUALVERIFY compare byte arrays', () => {
  pass('OP_EQUAL', '0xaabb 0xaabb');
  fail('OP_EQUAL', '0xaabb 0xaacc', null, /EVAL_FALSE/);
  pass('OP_EQUALVERIFY 1', '0xaabb 0xaabb');
  fail('OP_EQUALVERIFY', '0xaabb 0xaacc', null, /EQUALVERIFY_FAILED/);
});

test('OP_VERIFY passes a truthy top and rejects a falsy one', () => {
  pass('OP_VERIFY 1', '1');
  fail('OP_VERIFY', '0', null, /VERIFY_FAILED/);
});

/* -------- arithmetic -------- */

test('OP_ADD and OP_SUB do signed arithmetic', () => {
  pass('OP_ADD 30 OP_NUMEQUAL', '10 20');
  pass('OP_SUB -10 OP_NUMEQUAL', '5 15');
  pass('OP_ADD -9 OP_NUMEQUAL', '-5 -4');
});

test('OP_MUL multiplies', () => {
  pass('OP_MUL 42 OP_NUMEQUAL', '6 7');
  pass('OP_MUL -36 OP_NUMEQUAL', '-6 6');
});

test('OP_DIV and OP_MOD do truncated division', () => {
  pass('OP_DIV 3 OP_NUMEQUAL', '7 2');
  pass('OP_DIV -3 OP_NUMEQUAL', '-7 2');
  pass('OP_MOD 1 OP_NUMEQUAL', '7 3');
  pass('OP_MOD -1 OP_NUMEQUAL', '-7 3');
});

test('division by zero is a structured failure', () => {
  fail('OP_DIV', '1 0', null, /DIV/);
  fail('OP_MOD', '1 0', null, /MOD/);
});

test('OP_1ADD OP_1SUB OP_NEGATE OP_ABS behave', () => {
  pass('OP_1ADD 6 OP_NUMEQUAL', '5');
  pass('OP_1SUB 4 OP_NUMEQUAL', '5');
  pass('OP_NEGATE 5 OP_NUMEQUAL', '-5');
  pass('OP_ABS 5 OP_NUMEQUAL', '-5');
});

test('OP_NOT and OP_0NOTEQUAL invert numbers', () => {
  pass('OP_NOT 1 OP_NUMEQUAL', '0');
  pass('OP_NOT 0 OP_NUMEQUAL', '3');
  pass('OP_0NOTEQUAL 1 OP_NUMEQUAL', '3');
  pass('OP_0NOTEQUAL 0 OP_NUMEQUAL', '0');
});

test('numeric comparisons cover equality and ordering', () => {
  pass('OP_NUMEQUAL', '7 7');
  fail('OP_NUMEQUAL', '7 8', null, /EVAL_FALSE/);
  pass('OP_NUMEQUALVERIFY 1', '7 7');
  fail('OP_NUMEQUALVERIFY', '7 8', null, /NUMEQUALVERIFY_FAILED|VERIFY_FAILED|FAILED/);
  pass('OP_NUMNOTEQUAL', '7 8');
  pass('OP_LESSTHAN', '3 9');
  pass('OP_GREATERTHAN', '9 3');
  pass('OP_LESSTHANOREQUAL', '3 3');
  pass('OP_GREATERTHANOREQUAL', '3 3');
});

test('OP_MIN OP_MAX OP_WITHIN bound values', () => {
  pass('OP_MIN 3 OP_NUMEQUAL', '3 9');
  pass('OP_MAX 9 OP_NUMEQUAL', '3 9');
  pass('OP_WITHIN', '5 1 10');
  fail('OP_WITHIN', '11 1 10', null, /EVAL_FALSE/);
});

test('OP_BOOLAND and OP_BOOLOR combine truth values', () => {
  pass('OP_BOOLAND', '1 2');
  fail('OP_BOOLAND', '1 0', null, /EVAL_FALSE/);
  pass('OP_BOOLOR', '0 2');
  fail('OP_BOOLOR', '0 0', null, /EVAL_FALSE/);
});

test('64-bit overflow on a result is rejected', () => {
  fail('OP_ADD', '9223372036854775807 1', null, /OVERFLOW/);
  fail('OP_MUL', '9223372036854775807 2', null, /OVERFLOW/);
  fail('OP_1ADD', '9223372036854775807', null, /OVERFLOW/);
});

/* -------- byte string ops -------- */

test('OP_CAT concatenates and enforces the element limit', () => {
  pass('OP_CAT 0x01020304 OP_EQUAL', '0x0102 0x0304');
  fail('OP_CAT', '0x' + 'aa'.repeat(520) + ' 0x01', null, /PUSH_SIZE/);
});

test('OP_SPLIT divides at the position operand', () => {
  const r = run('1 OP_SPLIT', '0xaabb');
  assert.deepEqual(r.finalStackHex, ['aa', 'bb']);
  fail('-1 OP_SPLIT', '0xaabb', null, /SPLIT/);
  fail('5 OP_SPLIT', '0xaabb', null, /SPLIT/);
});

test('OP_NUM2BIN pads to a fixed width and carries the sign', () => {
  const r = run('4 OP_NUM2BIN', '258');
  assert.equal(top(r), '02010000');
  const neg = run('4 OP_NUM2BIN', '-258');
  assert.equal(top(neg), '02010080');
  fail('1 OP_NUM2BIN', '300', null, /NUM2BIN/);
  fail('521 OP_NUM2BIN', '1', null, /NUM2BIN|RANGE/);
});

test('OP_BIN2NUM decodes non-minimal forms back to numbers', () => {
  pass('OP_BIN2NUM 300 OP_NUMEQUAL', '0x2c010000');
});

test('OP_REVERSEBYTES reverses in place', () => {
  pass('OP_REVERSEBYTES 0x030201 OP_EQUAL', '0x010203');
});

test('OP_AND OP_OR OP_XOR need equal lengths and compute bitwise', () => {
  pass('OP_AND 0x0e OP_EQUAL', '0x0f 0x0e');
  pass('OP_OR 0x0f OP_EQUAL', '0x0c 0x03');
  pass('OP_XOR 0x09 OP_EQUAL', '0x0f 0x06');
  fail('OP_AND', '0x0f 0x0e0d', null, /BITWISE|match length/);
});

test('shifts move bits with the regression guard on negatives', () => {
  pass('OP_LSHIFT 8 OP_NUMEQUAL', '1 3');
  pass('OP_RSHIFT 4 OP_NUMEQUAL', '32 3');
  pass('OP_RSHIFT 0 OP_NUMEQUAL', '7 10');
  fail('OP_LSHIFT', '1 -1', null, /SHIFT/);
  fail('OP_RSHIFT', '1 -1', null, /SHIFT/);
});

test('a nonzero left shift past the numeric bound fails instead of exploding', () => {
  fail('OP_LSHIFT', '1 64', null, /OVERFLOW/);
  const r = run('OP_LSHIFT', '0 100');
  assert.equal(top(r), '');
});

test('a huge right shift settles without materialising a giant BigInt', () => {
  const r = run('OP_RSHIFT', '255 1000000');
  assert.equal(top(r), '');
  const neg = run('OP_RSHIFT', '-255 1000000');
  assert.equal(top(neg), '81');
});

/* -------- hashes -------- */

test('hash opcodes produce the standard digests', () => {
  pass('OP_SHA256 0x' + hex(C.sha256(utf8('abc'))) + ' OP_EQUAL', '0x616263');
  pass('OP_HASH256 0x' + hex(C.sha256d(utf8('abc'))) + ' OP_EQUAL', '0x616263');
  pass('OP_HASH160 0x' + hex(C.hash160(utf8('abc'))) + ' OP_EQUAL', '0x616263');
  pass('OP_SHA1 0x' + hex(C.sha1(utf8('abc'))) + ' OP_EQUAL', '0x616263');
  pass('OP_RIPEMD160 0x' + hex(C.ripemd160(utf8('abc'))) + ' OP_EQUAL', '0x616263');
});

/* -------- conditionals -------- */

test('OP_IF OP_ELSE OP_ENDIF pick branches', () => {
  pass('OP_IF 2 OP_ELSE 3 OP_ENDIF 2 OP_NUMEQUAL', '1');
  pass('OP_IF 2 OP_ELSE 3 OP_ENDIF 3 OP_NUMEQUAL', '0');
  pass('OP_NOTIF 2 OP_ENDIF 2 OP_NUMEQUAL', '0');
});

test('nested conditionals evaluate correctly', () => {
  pass('OP_IF OP_IF 9 OP_ELSE 8 OP_ENDIF OP_ELSE 7 OP_ENDIF 9 OP_NUMEQUAL', '1 1');
  pass('OP_IF OP_IF 9 OP_ELSE 8 OP_ENDIF OP_ELSE 7 OP_ENDIF 8 OP_NUMEQUAL', '0 1');
  pass('OP_IF OP_IF 9 OP_ELSE 8 OP_ENDIF OP_ELSE 7 OP_ENDIF 7 OP_NUMEQUAL', '0');
});

test('regression: pushes inside dead branches never reach the stack', () => {
  const r = run('OP_IF 0xaa 0xbb OP_ENDIF OP_DEPTH 0 OP_NUMEQUAL', '0');
  assert.equal(r.success, true, 'dead pushes must not leak: ' + r.error);
  const r2 = run('OP_IF 0xaa OP_ELSE 1 OP_ENDIF', '0');
  assert.deepEqual(r2.finalStackHex, ['01']);
});

test('regression: a dead branch still enforces conditional balance', () => {
  fail('OP_IF 0xaa OP_ENDIF OP_ENDIF 1', '0', null, /UNBALANCED/);
  fail('OP_ELSE 1', '', null, /UNBALANCED/);
  fail('OP_ENDIF 1', '', null, /UNBALANCED/);
});

test('unbalanced OP_IF left open at end of script fails', () => {
  fail('OP_IF 1', '1', null, /UNBALANCED_CONDITIONAL|missing OP_ENDIF/);
});

test('final stack must be non-empty and truthy', () => {
  fail('OP_DROP', '1', null, /EMPTY_STACK/);
  fail('', '0', null, /EVAL_FALSE/);
  fail('', '0x80', null, /EVAL_FALSE/);
});

/* -------- limits and malformed input -------- */

test('pushed elements may not exceed 520 bytes', () => {
  fail('0x' + 'aa'.repeat(521), '', null, /PUSH_SIZE/);
  const ok = run('0x' + 'aa'.repeat(520));
  assert.equal(ok.success, true);
});

test('combined stack and altstack may not exceed 1000 items', () => {
  const pushy = Array.from({ length: 1002 }, () => '0x01').join(' ');
  fail('1', pushy, null, /STACK_SIZE/);
});

test('OP_TUCK respects the stack limit', () => {
  const pushy = Array.from({ length: 999 }, () => '0x01').join(' ');
  fail('0x02 OP_TUCK', pushy, null, /STACK_SIZE/);
});

test('more than 201 non-push opcodes is rejected', () => {
  const ops = Array.from({ length: 205 }, () => 'OP_DUP OP_DROP').join(' ');
  fail('1 ' + ops, '', null, /OP_COUNT/);
});

test('step limit bounds the interpreter', () => {
  const r = run('1 ' + Array.from({ length: 50 }, () => 'OP_DEPTH OP_DROP').join(' '), '', null, { maxSteps: 10 });
  assert.equal(r.success, false);
  assert.match(r.error, /STEP_LIMIT/);
});

test('scripts over 10,000 bytes are rejected with a structured error', () => {
  const big = new Uint8Array(10001).fill(0x61);
  const r = VM.execute({ lockingScript: big, unlockingScript: new Uint8Array(), tx: {} });
  assert.equal(r.success, false);
  assert.match(r.error, /SCRIPT_SIZE/);
});

test('truncated push data is a structured failure, not a throw', () => {
  const r = VM.execute({ lockingScript: h2b('05aabb'), unlockingScript: new Uint8Array(), tx: {} });
  assert.equal(r.success, false);
  assert.match(r.error, /truncated/);
  const r2 = VM.execute({ lockingScript: new Uint8Array(), unlockingScript: h2b('4dffff'), tx: {} });
  assert.equal(r2.success, false);
  assert.match(r2.error, /truncated/);
});

test('unknown opcodes fail as disabled', () => {
  fail(new Uint8Array([0x62]), '1', null, /DISABLED_OPCODE|UNKNOWN/);
  const r = VM.execute({ lockingScript: h2b('ff'), unlockingScript: new Uint8Array(), tx: {} });
  assert.equal(r.success, false);
  assert.match(r.error, /DISABLED_OPCODE/);
});

test('OP_RETURN marks the script unspendable', () => {
  fail('OP_RETURN', '1', null, /OP_RETURN/);
});

test('OP_CHECKMULTISIG is disabled', () => {
  fail('OP_CHECKMULTISIG', '1', null, /DISABLED_OPCODE/);
});

/* -------- timelocks -------- */

function txWithLock(locktime, sequence) {
  return VM.normalizeTx({
    inputs: [{ value: 100000n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: sequence === undefined ? 0xffffffff : sequence }],
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }],
    locktime: locktime, inputIndex: 0
  });
}

test('CLTV passes when the locktime reaches the required height', () => {
  pass('900000 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', txWithLock(900000));
  pass('900000 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', txWithLock(900001));
});

test('CLTV fails below the required height', () => {
  fail('900000 OP_CHECKLOCKTIMEVERIFY OP_DROP 1', '', txWithLock(899999), /UNSATISFIED_LOCKTIME/);
});

test('CLTV keeps the operand on the stack', () => {
  const r = run('900000 OP_CHECKLOCKTIMEVERIFY 900000 OP_NUMEQUAL', '', txWithLock(900000));
  assert.equal(r.success, true);
});

test('CSV passes at or above the required sequence', () => {
  pass('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 100));
  pass('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 200));
});

test('CSV fails below the required sequence', () => {
  fail('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 99), /UNSATISFIED_SEQUENCE/);
});

test('CSV rejects a final sequence when the operand lacks the disable bit', () => {
  fail('100 OP_CHECKSEQUENCEVERIFY OP_DROP 1', '', txWithLock(0, 0xffffffff), /UNSATISFIED_SEQUENCE|SEQUENCE_DISABLE/);
});

test('CSV keeps the operand on the stack', () => {
  const r = run('100 OP_CHECKSEQUENCEVERIFY 100 OP_NUMEQUAL', '', txWithLock(0, 150));
  assert.equal(r.success, true);
});

/* -------- signatures -------- */

test('OP_CHECKSIG verifies a signature over the transaction-bound sighash', () => {
  const tx = VM.normalizeTx({ inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIG'), outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }] });
  const un = '0x' + hex(T.signTx('owner', tx)) + ' 0x' + hex(T.pub('owner'));
  pass('OP_CHECKSIG', un, tx);
});

test('OP_CHECKSIG fails a signature from another key', () => {
  const tx = VM.normalizeTx({ inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIG'), outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }] });
  const un = '0x' + hex(T.signTx('attacker', tx)) + ' 0x' + hex(T.pub('owner'));
  fail('OP_CHECKSIG', un, tx, /EVAL_FALSE/);
  const verifyTx = VM.normalizeTx({ inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIGVERIFY'), outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }] });
  const verifyUnlock = '0x' + hex(T.signTx('attacker', verifyTx)) + ' 0x' + hex(T.pub('owner'));
  fail('OP_CHECKSIGVERIFY', verifyUnlock, verifyTx, /CHECKSIGVERIFY_FAILED/);
});

test('the sighash commits to the transaction: edits break the signature', () => {
  const txA = VM.normalizeTx({ inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIG'), outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }] });
  const un = '0x' + hex(T.signTx('owner', txA)) + ' 0x' + hex(T.pub('owner'));
  pass('OP_CHECKSIG', un, txA);
  /* Same unlocking, one extra output: the digest differs, replay fails. */
  const txB = VM.normalizeTx({
    inputs: txA.inputs,
    outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null },
      { value: 999n, bytecode: OPC.compileAsm('1'), token: null }]
  });
  fail('OP_CHECKSIG', un, txB, /EVAL_FALSE/);
  /* A caller-supplied sighash field cannot replace the real preimage. */
  const txC = VM.normalizeTx({ sighash: T.SIGHASH,
    inputs: [{ value: 100000n, bytecode: OPC.compileAsm('OP_CHECKSIG'), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }] });
  const foreignSig = C.concat(T.sign('owner'), Uint8Array.of(0x41));
  const unC = '0x' + hex(foreignSig) + ' 0x' + hex(T.pub('owner'));
  fail('OP_CHECKSIG', unC, txC, /EVAL_FALSE/);
});

test('OP_CHECKDATASIG hashes the pushed message and rejects forgeries', () => {
  const msg = utf8('price:650');
  const pk = T.pub('oracle');
  const sig = C.secp256k1.signEcdsa(C.sha256d(msg), T.KEYS.oracle);
  const un = '0x' + hex(sig) + ' 0x' + hex(msg) + ' 0x' + hex(pk);
  pass('OP_CHECKDATASIG', un, VM.normalizeTx({}));
  /* A tx-supplied digest table is ignored: the message is hashed directly. */
  const msgs = {}; msgs[hex(pk) + ':' + hex(msg)] = C.sha256d(utf8('poison'));
  pass('OP_CHECKDATASIG', un, VM.normalizeTx({ dataSigMessages: msgs }));
  const forged = '0x' + hex(C.secp256k1.signEcdsa(C.sha256d(msg), T.KEYS.attacker)) + ' 0x' + hex(msg) + ' 0x' + hex(pk);
  fail('OP_CHECKDATASIGVERIFY', forged, VM.normalizeTx({}), /CHECKDATASIGVERIFY_FAILED/);
});

/* -------- introspection -------- */

test('transaction-global introspection reads version, counts and locktime', () => {
  const tx = txWithLock(777777);
  pass('OP_TXVERSION 2 OP_NUMEQUAL', '', tx);
  pass('OP_TXINPUTCOUNT 1 OP_NUMEQUAL', '', tx);
  pass('OP_TXOUTPUTCOUNT 1 OP_NUMEQUAL', '', tx);
  pass('OP_TXLOCKTIME 777777 OP_NUMEQUAL', '', tx);
  pass('OP_INPUTINDEX 0 OP_NUMEQUAL', '', tx);
});

test('input introspection reads value, bytecode, outpoint and sequence', () => {
  const tx = txWithLock(0, 42);
  pass('0 OP_UTXOVALUE 100000 OP_NUMEQUAL', '', tx);
  pass('0 OP_INPUTSEQUENCENUMBER 42 OP_NUMEQUAL', '', tx);
  pass('0 OP_INPUTBYTECODE OP_SIZE OP_SWAP OP_DROP 0 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPOINTINDEX 0 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPOINTTXHASH OP_SIZE OP_SWAP OP_DROP 32 OP_NUMEQUAL', '', tx);
  pass('0 OP_UTXOBYTECODE OP_SIZE OP_SWAP OP_DROP 0 OP_NUMEQUAL', '', tx);
});

test('output introspection reads value and bytecode', () => {
  const tx = txWithLock(0);
  pass('0 OP_OUTPUTVALUE 99000 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPUTBYTECODE OP_SIZE OP_SWAP OP_DROP 0 OP_NUMEQUAL', '', tx);
});

test('OP_ACTIVEBYTECODE pushes the executing locking script', () => {
  /* The cleanup-aware program is 6 bytes, so the pushed bytecode must
     measure 6 after the original bytecode copy is dropped. */
  pass('OP_ACTIVEBYTECODE OP_SIZE OP_SWAP OP_DROP OP_6 OP_NUMEQUAL');
  /* A caller-supplied tx.activeBytecode field can no longer spoof it. */
  const tx = VM.normalizeTx({ activeBytecode: OPC.compileAsm('1') });
  const r = run('OP_ACTIVEBYTECODE OP_SIZE OP_SWAP OP_DROP OP_6 OP_NUMEQUAL', '', tx);
  assert.equal(r.success, true);
});

test('OP_ACTIVEBYTECODE is not gamed by a forged tx field', () => {
  /* The covenant continuation pattern: output bytecode must equal the
     executing script. Forging tx.activeBytecode used to defeat it. */
  const covenant = OPC.compileAsm('0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUAL');
  const tx = VM.normalizeTx({
    activeBytecode: OPC.compileAsm('1'),
    inputs: [{ value: 100000n, bytecode: covenant, outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff }],
    outputs: [{ value: 99000n, bytecode: OPC.compileAsm('1'), token: null }]
  });
  const r = VM.execute({ lockingScript: covenant, unlockingScript: new Uint8Array(), tx: tx });
  assert.equal(r.success, false, 'forged activeBytecode must not satisfy the check');
});

test('introspection indexes outside the transaction fail cleanly', () => {
  const tx = txWithLock(0);
  fail('1 OP_UTXOVALUE', '', tx, /INTROSPECTION/);
  fail('5 OP_OUTPUTVALUE', '', tx, /INTROSPECTION/);
  fail('-1 OP_OUTPUTBYTECODE', '', tx, /INTROSPECTION|MINIMAL|RANGE|STACK/);
});

test('token introspection on a plain UTXO yields empty fields', () => {
  const tx = txWithLock(0);
  pass('0 OP_UTXOTOKENAMOUNT 0 OP_NUMEQUAL', '', tx);
  pass('0 OP_UTXOTOKENCATEGORY OP_SIZE OP_SWAP OP_DROP 0 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPUTTOKENCOMMITMENT OP_SIZE OP_SWAP OP_DROP 0 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPUTTOKENAMOUNT 0 OP_NUMEQUAL', '', tx);
});

test('token introspection reads CashToken fields', () => {
  const cat = new Uint8Array(32).fill(0x11);
  const com = utf8('meta');
  const tx = VM.normalizeTx({
    inputs: [{ value: 1n, bytecode: new Uint8Array(), outpointTxHash: new Uint8Array(32),
      outpointIndex: 0, sequence: 0xffffffff, token: { category: cat, commitment: com, amount: 7000n, nft: { x: 1 } } }],
    outputs: [{ value: 1n, bytecode: new Uint8Array(), token: { category: cat, commitment: com, amount: 7000n, nft: { x: 1 } } }]
  });
  pass('0 OP_UTXOTOKENAMOUNT 7000 OP_NUMEQUAL', '', tx);
  pass('0 OP_OUTPUTTOKENAMOUNT 7000 OP_NUMEQUAL', '', tx);
  pass('0 OP_UTXOTOKENCATEGORY 0x' + hex(cat) + ' OP_EQUAL', '', tx);
  pass('0 OP_OUTPUTTOKENCOMMITMENT 0x' + hex(com) + ' OP_EQUAL', '', tx);
});

/* -------- api surface -------- */

test('verify() returns a bare boolean', () => {
  assert.equal(VM.verify({ lockingScript: OPC.compileAsm('1'), unlockingScript: new Uint8Array() }), true);
  assert.equal(VM.verify({ lockingScript: OPC.compileAsm('0'), unlockingScript: new Uint8Array() }), false);
});

test('compileAndRun accepts hex, asm and reports compile failures', () => {
  assert.equal(VM.compileAndRun({ lockingScript: '51', unlockingScript: '' }).success, true);
  assert.equal(VM.compileAndRun({ lockingScript: 'OP_1', unlockingScript: '' }).success, true);
  const bad = VM.compileAndRun({ lockingScript: 'OP_WHATEVER', unlockingScript: '1' });
  assert.equal(bad.success, false);
  assert.match(bad.error, /COMPILE/);
});

test('the trace records per-instruction state with source attribution', () => {
  const r = run('OP_IF 0xaa OP_ELSE 1 OP_ENDIF', '0');
  const posts = r.trace.filter((t) => t.phase === 'post');
  assert.ok(posts.length > 0);
  const deadPush = posts.find((t) => t.opcode === 'PUSH' && t.executing === false);
  assert.ok(deadPush, 'dead branch push recorded as not executing');
  assert.equal(deadPush.source, 'locking');
  assert.ok(posts.every((t) => typeof t.pc === 'number'));
  const err = run('OP_RETURN', '1');
  assert.ok(err.trace.some((t) => t.phase === 'error'));
});

test('isTruthy rejects empty and negative-zero encodings', () => {
  assert.equal(VM.isTruthy(new Uint8Array()), false);
  assert.equal(VM.isTruthy(h2b('80')), false);
  assert.equal(VM.isTruthy(h2b('0080')), false);
  assert.equal(VM.isTruthy(h2b('01')), true);
  assert.equal(VM.isTruthy(h2b('008000')), true);
  assert.equal(VM.isTruthy(h2b('000080')), false);
  assert.equal(VM.isTruthy(h2b('0001')), true);
});

test('execute exposes limits and stats in the result', () => {
  const r = pass('OP_DUP OP_HASH160 0x' + hex(C.hash160(utf8('x'))) + ' OP_EQUALVERIFY OP_DROP 1', '0x78');
  assert.ok(r.stats.locking.bytes > 0);
  /* stats counts only opcodes above OP_16, matching the VM op budget:
     DUP, HASH160 and EQUALVERIFY count; the pushed 1 does not. */
  assert.equal(r.stats.locking.ops, 4);
  assert.ok(r.maxStackDepth >= 2);
  assert.ok(r.steps > 0);
});

test('execute tolerates missing tx and defaults cleanly', () => {
  const r = VM.execute({ lockingScript: OPC.compileAsm('1'), unlockingScript: new Uint8Array() });
  assert.equal(r.success, true);
  const r2 = VM.execute({});
  assert.equal(r2.success, false);
});
