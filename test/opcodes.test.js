'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const hex = C.bytesToHex, h2b = C.hexToBytes;

/* -------- script number codec -------- */

test('encodeScriptNum handles zero, one and sign boundaries', () => {
  assert.equal(OPC.encodeScriptNum(0n).length, 0);
  assert.equal(hex(OPC.encodeScriptNum(1n)), '01');
  assert.equal(hex(OPC.encodeScriptNum(-1n)), '81');
  assert.equal(hex(OPC.encodeScriptNum(127n)), '7f');
  assert.equal(hex(OPC.encodeScriptNum(128n)), '8000');
  assert.equal(hex(OPC.encodeScriptNum(-128n)), '8080');
  assert.equal(hex(OPC.encodeScriptNum(255n)), 'ff00');
  assert.equal(hex(OPC.encodeScriptNum(-255n)), 'ff80');
  assert.equal(hex(OPC.encodeScriptNum(32767n)), 'ff7f');
  assert.equal(hex(OPC.encodeScriptNum(-32767n)), 'ffff');
});

test('decodeScriptNum is the exact inverse of encodeScriptNum', () => {
  const vals = [0n, 1n, -1n, 16n, -16n, 127n, -127n, 128n, -128n, 255n, -255n,
    32767n, -32767n, 32768n, -32768n, 2147483647n, -2147483647n,
    4294967295n, -4294967295n, 1099511627776n, -1099511627776n,
    OPC.MAX_SCRIPT_NUM, OPC.MIN_SCRIPT_NUM];
  for (const v of vals) {
    assert.equal(OPC.decodeScriptNum(OPC.encodeScriptNum(v), true), v, 'round trip ' + v);
  }
});

test('decodeScriptNum of an empty byte array is zero', () => {
  assert.equal(OPC.decodeScriptNum(new Uint8Array(), true), 0n);
});

test('decodeScriptNum rejects over-sized numbers', () => {
  assert.throws(() => OPC.decodeScriptNum(new Uint8Array(9), true), /OVERFLOW/);
  assert.throws(() => OPC.decodeScriptNum(new Uint8Array(20), true, 8), /OVERFLOW/);
});

test('decodeScriptNum enforces minimal encoding when asked', () => {
  assert.throws(() => OPC.decodeScriptNum(h2b('0500'), true), /MINIMAL/);
  assert.throws(() => OPC.decodeScriptNum(h2b('050080'), true), /MINIMAL/);
  assert.equal(OPC.decodeScriptNum(h2b('0500'), false), 5n);
});

test('decodeScriptNum honours the sign bit on the last byte', () => {
  assert.equal(OPC.decodeScriptNum(h2b('81'), true), -1n);
  assert.equal(OPC.decodeScriptNum(h2b('8080'), true), -128n);
  assert.equal(OPC.decodeScriptNum(h2b('ff80'), true), -255n);
});

/* -------- minimal push encoding -------- */

test('pushBytes uses canonical opcodes for tiny payloads', () => {
  assert.equal(hex(OPC.pushBytes(new Uint8Array())), '00');
  assert.equal(hex(OPC.pushBytes(h2b('01'))), '51');
  assert.equal(hex(OPC.pushBytes(h2b('10'))), '60');
  assert.equal(hex(OPC.pushBytes(h2b('81'))), '4f');
});

test('pushBytes picks direct, PUSHDATA1 and PUSHDATA2 framing', () => {
  assert.equal(hex(OPC.pushBytes(new Uint8Array(75)))[0], '4'.charCodeAt(0) ? '4' : '');
  const d75 = OPC.pushBytes(new Uint8Array(75));
  assert.equal(d75[0], 0x4b);
  const d76 = OPC.pushBytes(new Uint8Array(76));
  assert.equal(d76[0], 0x4c); assert.equal(d76[1], 76);
  const d256 = OPC.pushBytes(new Uint8Array(256));
  assert.equal(d256[0], 0x4d); assert.equal(d256[1], 0); assert.equal(d256[2], 1);
});

/* -------- bytecode parsing -------- */

test('parseBytecode reads opcodes and pushes with positions', () => {
  const ins = OPC.parseBytecode(h2b('51516a02abcd'));
  assert.equal(ins.length, 4);
  assert.equal(ins[0].name, 'OP_1');
  assert.equal(ins[1].name, 'OP_1');
  assert.equal(ins[2].name, 'OP_RETURN');
  assert.equal(ins[3].name, 'PUSH');
  assert.equal(hex(ins[3].data), 'abcd');
  assert.equal(ins[3].pos, 3);
});

test('parseBytecode decodes PUSHDATA1, 2 and 4', () => {
  const one = OPC.parseBytecode(h2b('4c02aabb'));
  assert.equal(hex(one[0].data), 'aabb');
  const two = OPC.parseBytecode(h2b('4d0300aabbcc'));
  assert.equal(hex(two[0].data), 'aabbcc');
  const four = OPC.parseBytecode(h2b('4e02000000aabb'));
  assert.equal(hex(four[0].data), 'aabb');
});

test('parseBytecode throws on truncated pushes', () => {
  assert.throws(() => OPC.parseBytecode(h2b('05aabb')), /truncated/);
  assert.throws(() => OPC.parseBytecode(h2b('4c')), /truncated/);
  assert.throws(() => OPC.parseBytecode(h2b('4dffff00')), /truncated/);
  assert.throws(() => OPC.parseBytecode(h2b('4e02000000aa')), /truncated/);
});

test('parseBytecode names unknown opcodes OP_UNKNOWN_*', () => {
  const ins = OPC.parseBytecode(h2b('50ff'));
  assert.match(ins[0].name, /OP_UNKNOWN/);
  assert.match(ins[1].name, /OP_UNKNOWN/);
});

test('hexToBytes is whitespace and case tolerant, strict otherwise', () => {
  assert.equal(hex(h2b(' ab cd ')), 'abcd');
  assert.equal(hex(h2b('0xABCD')), 'abcd');
  assert.equal(hex(h2b('ABcd')), 'abcd');
  assert.throws(() => h2b('0xfg'), /invalid hex/);
});

/* -------- assembler -------- */

test('compileAsm encodes small numbers as OP_n', () => {
  assert.equal(hex(OPC.compileAsm('0')), '00');
  assert.equal(hex(OPC.compileAsm('1')), '51');
  assert.equal(hex(OPC.compileAsm('16')), '60');
  assert.equal(hex(OPC.compileAsm('-1')), '4f');
});

test('compileAsm pushes larger numbers as script numbers', () => {
  assert.equal(hex(OPC.compileAsm('17')), '0111');
  assert.equal(hex(OPC.compileAsm('128')), '028000');
  assert.equal(hex(OPC.compileAsm('900000')), '03a0bb0d');
});

test('compileAsm pushes hex data and quoted strings', () => {
  assert.equal(hex(OPC.compileAsm('0xaabb')), '02aabb');
  assert.equal(hex(OPC.compileAsm("'ab'")), '026162');
  assert.equal(hex(OPC.compileAsm("'\\xde\\xad'")), '02dead');
});

test('compileAsm strips line and hash comments', () => {
  const a = OPC.compileAsm('1 // one\n2 # two\n3');
  assert.equal(hex(a), '515253');
});

test('compileAsm rejects unknown opcodes and tokens', () => {
  assert.throws(() => OPC.compileAsm('OP_NOT_A_THING'), /unknown opcode/);
  assert.throws(() => OPC.compileAsm('!bad'), /cannot parse/);
});

test('compileAsm passes Uint8Array through unchanged', () => {
  const b = h2b('5151');
  assert.equal(OPC.compileAsm(b), b);
});

test('decompileAsm round-trips compiled scripts', () => {
  const asm = 'OP_DUP OP_HASH160 0x00112233445566778899aabbccddeeff00112233 OP_EQUALVERIFY OP_CHECKSIG';
  const code = OPC.compileAsm(asm);
  assert.equal(OPC.decompileAsm(code), 'OP_DUP OP_HASH160 0x00112233445566778899aabbccddeeff00112233 OP_EQUALVERIFY OP_CHECKSIG');
});

test('decompileAsm renders small pushes and empty pushes canonically', () => {
  assert.equal(OPC.decompileAsm(h2b('005160')), 'OP_0 OP_1 OP_16');
  assert.equal(OPC.decompileAsm(h2b('4f')), 'OP_1NEGATE');
});

test('parseAsmLine distinguishes ops, numbers, strings and data', () => {
  assert.equal(OPC.parseAsmLine('OP_ADD').type, 'op');
  assert.equal(OPC.parseAsmLine('-42').type, 'num');
  assert.equal(OPC.parseAsmLine("'hi'").type, 'data');
  assert.equal(OPC.parseAsmLine('0xaa').type, 'data');
  assert.equal(OPC.parseAsmLine('aa').type, 'data');
  assert.equal(OPC.parseAsmLine(''), null);
});

/* -------- stats -------- */

test('scriptStats counts ops, pushes, data bytes and sigops', () => {
  const st = OPC.scriptStats(h2b('7676aa88ac')); // DUP DUP HASH256 EQUALVERIFY CHECKSIG
  assert.equal(st.bytes, 5);
  assert.equal(st.ops, 5);
  assert.equal(st.pushes, 0);
  assert.equal(st.sigops, 1);
  const withPush = OPC.scriptStats(OPC.compileAsm('0xaabb OP_CHECKDATASIG'));
  assert.equal(withPush.pushes, 1);
  assert.equal(withPush.dataBytes, 2);
  assert.equal(withPush.sigops, 1);
});

test('opcode table covers the classic and CashVM ranges used by the lab', () => {
  for (const n of ['OP_0', 'OP_16', 'OP_IF', 'OP_NOTIF', 'OP_ELSE', 'OP_ENDIF', 'OP_VERIFY',
    'OP_RETURN', 'OP_DUP', 'OP_HASH160', 'OP_CHECKSIG', 'OP_CHECKSIGVERIFY',
    'OP_CHECKLOCKTIMEVERIFY', 'OP_CHECKSEQUENCEVERIFY', 'OP_CHECKDATASIG', 'OP_CHECKDATASIGVERIFY',
    'OP_CAT', 'OP_SPLIT', 'OP_NUM2BIN', 'OP_BIN2NUM', 'OP_LSHIFT', 'OP_RSHIFT',
    'OP_INPUTINDEX', 'OP_ACTIVEBYTECODE', 'OP_UTXOVALUE', 'OP_OUTPUTBYTECODE',
    'OP_UTXOTOKENCATEGORY', 'OP_OUTPUTTOKENAMOUNT']) {
    assert.notEqual(OPC.NAME_TO_CODE[n], undefined, n + ' is defined');
  }
});
