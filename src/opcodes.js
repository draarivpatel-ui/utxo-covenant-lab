/*
 * utxo-covenant-lab / src/opcodes.js
 * Bitcoin Cash Script opcode table, script-number codec, and a small
 * ASM/hex compiler. A UMD module: browser global UTXOpcodes, Node exports.
 *
 * Opcode byte values follow the BCH VM (CashTokens era). Introspection
 * opcodes use the CashVM / CHIP-2021-02 and CashTokens allocations.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOpcodes = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var CODE_TO_NAME = {};
  var NAME_TO_CODE = {};
  function def(code, name) {
    CODE_TO_NAME[code] = name;
    NAME_TO_CODE[name] = code;
  }

  /* constants and stack */
  def(0x00, 'OP_0'); def(0x4f, 'OP_1NEGATE');
  def(0x51, 'OP_1'); def(0x52, 'OP_2'); def(0x53, 'OP_3'); def(0x54, 'OP_4');
  def(0x55, 'OP_5'); def(0x56, 'OP_6'); def(0x57, 'OP_7'); def(0x58, 'OP_8');
  def(0x59, 'OP_9'); def(0x5a, 'OP_10'); def(0x5b, 'OP_11'); def(0x5c, 'OP_12');
  def(0x5d, 'OP_13'); def(0x5e, 'OP_14'); def(0x5f, 'OP_15'); def(0x60, 'OP_16');
  def(0x61, 'OP_NOP');
  def(0x63, 'OP_IF'); def(0x64, 'OP_NOTIF'); def(0x67, 'OP_ELSE'); def(0x68, 'OP_ENDIF');
  def(0x69, 'OP_VERIFY'); def(0x6a, 'OP_RETURN');
  def(0x6b, 'OP_TOALTSTACK'); def(0x6c, 'OP_FROMALTSTACK');
  def(0x73, 'OP_IFDUP'); def(0x74, 'OP_DEPTH'); def(0x75, 'OP_DROP'); def(0x76, 'OP_DUP');
  def(0x77, 'OP_NIP'); def(0x78, 'OP_OVER'); def(0x79, 'OP_PICK'); def(0x7a, 'OP_ROLL');
  def(0x7b, 'OP_ROT'); def(0x7c, 'OP_SWAP'); def(0x7d, 'OP_TUCK');
  def(0x82, 'OP_SIZE');
  def(0x87, 'OP_EQUAL'); def(0x88, 'OP_EQUALVERIFY');
  def(0x8b, 'OP_1ADD'); def(0x8c, 'OP_1SUB'); def(0x8f, 'OP_NEGATE');
  def(0x90, 'OP_ABS'); def(0x91, 'OP_NOT'); def(0x92, 'OP_0NOTEQUAL');
  def(0x93, 'OP_ADD'); def(0x94, 'OP_SUB'); def(0x95, 'OP_MUL');
  def(0x96, 'OP_DIV'); def(0x97, 'OP_MOD');
  def(0x98, 'OP_LSHIFT'); def(0x99, 'OP_RSHIFT');
  def(0x9a, 'OP_BOOLAND'); def(0x9b, 'OP_BOOLOR');
  def(0x9c, 'OP_NUMEQUAL'); def(0x9d, 'OP_NUMEQUALVERIFY');
  def(0x9e, 'OP_NUMNOTEQUAL'); def(0x9f, 'OP_LESSTHAN');
  def(0xa0, 'OP_GREATERTHAN'); def(0xa1, 'OP_LESSTHANOREQUAL');
  def(0xa2, 'OP_GREATERTHANOREQUAL'); def(0xa3, 'OP_MIN'); def(0xa4, 'OP_MAX');
  def(0xa5, 'OP_WITHIN');
  def(0xa6, 'OP_RIPEMD160'); def(0xa7, 'OP_SHA1'); def(0xa8, 'OP_SHA256');
  def(0xa9, 'OP_HASH160'); def(0xaa, 'OP_HASH256');
  def(0xab, 'OP_CODESEPARATOR'); def(0xac, 'OP_CHECKSIG');
  def(0xad, 'OP_CHECKSIGVERIFY'); def(0xae, 'OP_CHECKMULTISIG');
  def(0xaf, 'OP_CHECKMULTISIGVERIFY');
  def(0xb0, 'OP_NOP1'); def(0xb1, 'OP_CHECKLOCKTIMEVERIFY'); def(0xb2, 'OP_CHECKSEQUENCEVERIFY');

  /* May 2018 / Nov 2018 re-enabled bitwise and numeric opcodes */
  def(0xbb, 'OP_AND'); def(0xbc, 'OP_OR'); def(0xbd, 'OP_XOR');
  def(0xbe, 'OP_BIN2NUM'); def(0xbf, 'OP_NUM2BIN');
  def(0xc0, 'OP_CAT'); def(0xc1, 'OP_SPLIT');
  def(0xc2, 'OP_REVERSEBYTES');

  /* native introspection (CashVM / CHIP-2021-02 "Native Introspection") */
  def(0xc3, 'OP_INPUTINDEX');       def(0xc4, 'OP_ACTIVEBYTECODE');
  def(0xc5, 'OP_TXVERSION');        def(0xc6, 'OP_TXINPUTCOUNT');
  def(0xc7, 'OP_TXOUTPUTCOUNT');    def(0xc8, 'OP_TXLOCKTIME');
  def(0xc9, 'OP_UTXOVALUE');        def(0xca, 'OP_UTXOBYTECODE');
  def(0xcb, 'OP_OUTPOINTTXHASH');   def(0xcc, 'OP_OUTPOINTINDEX');
  def(0xcd, 'OP_INPUTBYTECODE');    def(0xce, 'OP_INPUTSEQUENCENUMBER');
  def(0xcf, 'OP_OUTPUTVALUE');      def(0xd0, 'OP_OUTPUTBYTECODE');

  /* CashTokens introspection (CHIP-2022-02) */
  def(0xd1, 'OP_UTXOTOKENCATEGORY');       def(0xd2, 'OP_UTXOTOKENCOMMITMENT');
  def(0xd3, 'OP_UTXOTOKENAMOUNT');         def(0xd4, 'OP_OUTPUTTOKENCATEGORY');
  def(0xd5, 'OP_OUTPUTTOKENCOMMITMENT');   def(0xd6, 'OP_OUTPUTTOKENAMOUNT');

  /* OP_CHECKDATASIG is 0xba in BCH (OP_CHECKDATASIG / OP_CHECKDATASIGVERIFY) */
  def(0xba, 'OP_CHECKDATASIG'); def(0xb3, 'OP_CHECKDATASIGVERIFY');
  def(0xb4, 'OP_REVERSEBYTES_LEGACY'); /* unused alias, kept out of scripts */

  /* pseudo-opcodes used by the ASM compiler, never serialized */
  NAME_TO_CODE['OP_FALSE'] = 0x00;
  NAME_TO_CODE['OP_TRUE'] = 0x51;

  var PUSH_DATA = { 0x4c: 1, 0x4d: 2, 0x4e: 4 };

  /* Sigops cost per opcode (BCH sigops accounting for the studio meter). */
  var SIGOPS = { OP_CHECKSIG: 1, OP_CHECKSIGVERIFY: 1, OP_CHECKDATASIG: 1,
    OP_CHECKDATASIGVERIFY: 1, OP_CHECKMULTISIG: 20, OP_CHECKMULTISIGVERIFY: 20 };

  /* Consensus limits. */
  var MAX_SCRIPT_ELEMENT_SIZE = 520;
  var MAX_SCRIPT_SIZE = 10000;
  var MAX_STACK_SIZE = 1000;
  var MAX_NUM_SIZE = 8;          /* 64-bit BigInt script numbers */
  var MAX_OPS = 201;
  var MAX_SCRIPT_NUM = 9223372036854775807n;
  var MIN_SCRIPT_NUM = -9223372036854775807n;

  function encodeScriptNum(n) {
    var v = BigInt(n);
    if (v === 0n) return new Uint8Array(0);
    var neg = v < 0n;
    var abs = neg ? -v : v;
    var bytes = [];
    while (abs > 0n) { bytes.push(Number(abs & 0xffn)); abs >>= 8n; }
    if (bytes[bytes.length - 1] & 0x80) bytes.push(neg ? 0x80 : 0);
    else if (neg) bytes[bytes.length - 1] |= 0x80;
    return Uint8Array.from(bytes);
  }

  function decodeScriptNum(raw, requireMinimal, maxNumSize) {
    var b = raw;
    if (!(b instanceof Uint8Array)) b = Uint8Array.from(b);
    var limit = maxNumSize === undefined ? MAX_NUM_SIZE : maxNumSize;
    if (b.length > limit) throw new Error('SCRIPT_NUM_OVERFLOW: ' + b.length + ' bytes exceeds ' + limit);
    if (b.length === 0) return 0n;
    if (requireMinimal && (b[b.length - 1] & 0x7f) === 0 &&
        !(b.length > 1 && (b[b.length - 2] & 0x80) !== 0)) {
      throw new Error('SCRIPT_NUM_MINIMAL: non-minimally encoded number');
    }
    var result = 0n;
    for (var i = 0; i < b.length; i++) result |= BigInt(b[i]) << BigInt(8 * i);
    var neg = (b[b.length - 1] & 0x80) !== 0;
    if (neg) {
      result &= ~(0x80n << BigInt(8 * (b.length - 1)));
      return -result;
    }
    return result;
  }

  function pushDataPrefix(code, length) {
    if (code === 0x4c) return Uint8Array.of(0x4c, length);
    if (code === 0x4d) { var d = new Uint8Array(3); d[0] = 0x4d; d[1] = length & 255; d[2] = (length >> 8) & 255; return d; }
    var q = new Uint8Array(5); q[0] = 0x4e;
    q[1] = length & 255; q[2] = (length >> 8) & 255;
    q[3] = (length >> 16) & 255; q[4] = (length >>> 24) & 255;
    return q;
  }

  function pushBytes(bytes) {
    var b = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
    if (b.length === 0) return Uint8Array.of(0x00);
    if (b.length === 1 && b[0] >= 1 && b[0] <= 16) return Uint8Array.of(0x50 + b[0]);
    if (b.length === 1 && b[0] === 0x81) return Uint8Array.of(0x4f);
    if (b.length <= 75) return concat(Uint8Array.of(b.length), b);
    if (b.length <= 255) return concat(pushDataPrefix(0x4c, b.length), b);
    if (b.length <= 65535) return concat(pushDataPrefix(0x4d, b.length), b);
    return concat(pushDataPrefix(0x4e, b.length), b);
  }

  function concat() {
    var parts = [], total = 0, i;
    for (i = 0; i < arguments.length; i++) { parts[i] = arguments[i]; total += parts[i].length; }
    var out = new Uint8Array(total), at = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], at); at += parts[i].length; }
    return out;
  }

  function hexToBytes(hex) {
    var h = String(hex).replace(/^0x/i, '').replace(/\s+/g, '');
    if (h.length % 2) throw new Error('odd-length hex literal: ' + hex);
    if (!/^[0-9a-f]*$/i.test(h)) throw new Error('invalid hex literal: ' + hex);
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function bytesToHex(b) {
    var s = '';
    for (var i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }

  /* An instruction is { op, name, data(Uint8Array|null), pushCode, pos, size } */
  function parseBytecode(script) {
    var b = script instanceof Uint8Array ? script : hexToBytes(script);
    var out = [], i = 0;
    while (i < b.length) {
      var code = b[i], start = i;
      if (code >= 0x01 && code <= 0x4b) {
        var len = code; i++;
        if (i + len > b.length) throw new Error('PUSH truncated at byte ' + start);
        out.push({ op: code, name: 'PUSH', data: b.slice(i, i + len), pushCode: null,
          pos: start, size: 1 + len });
        i += len;
      } else if (PUSH_DATA[code]) {
        var nbytes = PUSH_DATA[code]; i++;
        if (i + nbytes > b.length) throw new Error('PUSHDATA length truncated at byte ' + start);
        var pl = 0;
        for (var k = 0; k < nbytes; k++) pl += b[i + k] * Math.pow(256, k);
        i += nbytes;
        if (i + pl > b.length) throw new Error('PUSHDATA payload truncated at byte ' + start);
        out.push({ op: code, name: 'PUSH', data: b.slice(i, i + pl), pushCode: code,
          pos: start, size: i + pl - start });
        i += pl;
      } else {
        out.push({ op: code, name: CODE_TO_NAME[code] || ('OP_UNKNOWN_' + code.toString(16)),
          data: null, pushCode: null, pos: start, size: 1 });
        i++;
      }
    }
    return out;
  }

  function parseAsmLine(token) {
    var t = String(token).trim();
    if (t === '') return null;
    if (/^OP_[A-Z0-9_]+$/i.test(t)) {
      var upper = t.toUpperCase();
      if (NAME_TO_CODE[upper] === undefined) throw new Error('unknown opcode ' + t);
      return { type: 'op', code: NAME_TO_CODE[upper], name: upper };
    }
    if (/^-?\d+$/.test(t)) {
      return { type: 'num', value: BigInt(t) };
    }
    if (t[0] === "'" && t[t.length - 1] === "'") {
      var str = t.slice(1, -1).replace(/\\x([0-9a-f]{2})/gi, function (_, h) {
        return String.fromCharCode(parseInt(h, 16));
      });
      var bytes = [];
      for (var i = 0; i < str.length; i++) bytes.push(str.charCodeAt(i) & 255);
      return { type: 'data', bytes: Uint8Array.from(bytes) };
    }
    if (/^0r[0-9a-f]+$/i.test(t)) return { type: 'raw', bytes: hexToBytes(t.slice(2)) };
    if (/^(0x)?[0-9a-f]+$/i.test(t)) return { type: 'data', bytes: hexToBytes(t) };
    throw new Error('cannot parse ASM token: ' + t);
  }

  /* Strip a comment from one ASM line without cutting inside a '...' literal. */
  function stripAsmComment(line) {
    var inQuote = false;
    for (var i = 0; i < line.length; i++) {
      var ch = line[i];
      if (ch === "'") { inQuote = !inQuote; continue; }
      if (inQuote) continue;
      if (ch === '#') return line.slice(0, i);
      if (ch === '/' && line[i + 1] === '/') return line.slice(0, i);
    }
    return line;
  }

  function compileAsm(asm) {
    if (asm instanceof Uint8Array) return asm;
    var lines = String(asm).split(/\n/).map(function (l) {
      return stripAsmComment(l).trim();
    }).filter(function (l) { return l !== ''; });
    var parts = [];
    lines.forEach(function (line) {
      line.split(/\s+/).forEach(function (token) {
        var item = parseAsmLine(token);
        if (!item) return;
        if (item.type === 'op') parts.push(Uint8Array.of(item.code));
        else if (item.type === 'num') parts.push(pushBytes(encodeScriptNum(item.value)));
        else if (item.type === 'raw') parts.push(item.bytes);
        else parts.push(pushBytes(item.bytes));
      });
    });
    return concat.apply(null, parts);
  }

  function decompileAsm(script) {
    var b = script instanceof Uint8Array ? script : hexToBytes(script);
    var ins = parseBytecode(b), out = [];
    ins.forEach(function (it) {
      if (it.name === 'PUSH') {
        var h = bytesToHex(it.data);
        /* Byte-faithful output: a non-minimal encoding (PUSHDATA* or a
           direct-length push of a value that has a shorter opcode form)
           is emitted as raw instruction bytes so it recompiles exactly. */
        var minimal = pushBytes(it.data);
        if (it.size !== minimal.length) {
          out.push('0r' + bytesToHex(b.slice(it.pos, it.pos + it.size)));
        }
        else if (it.data.length === 0) out.push('OP_0');
        else if (it.data.length === 1 && it.data[0] >= 1 && it.data[0] <= 16) out.push('OP_' + it.data[0]);
        else out.push('0x' + (h || '00'));
      } else out.push(it.name);
    });
    return out.join(' ');
  }

  function scriptStats(script) {
    var b = script instanceof Uint8Array ? script : hexToBytes(script);
    var ins = parseBytecode(b), ops = 0, sigops = 0, pushes = 0, dataBytes = 0;
    ins.forEach(function (it) {
      if (it.name === 'PUSH') { pushes++; dataBytes += it.data.length; }
      else {
        /* Matches the VM's rule: only opcodes above OP_16 count against
           the operation budget. */
        if (it.op > 0x60) ops++;
        if (SIGOPS[it.name]) sigops += SIGOPS[it.name];
      }
    });
    return { bytes: b.length, ops: ops, sigops: sigops, pushes: pushes,
      dataBytes: dataBytes, instructions: ins.length };
  }

  return {
    CODE_TO_NAME: CODE_TO_NAME, NAME_TO_CODE: NAME_TO_CODE,
    PUSH_DATA: PUSH_DATA, SIGOPS: SIGOPS,
    MAX_SCRIPT_ELEMENT_SIZE: MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_SIZE: MAX_SCRIPT_SIZE,
    MAX_STACK_SIZE: MAX_STACK_SIZE, MAX_NUM_SIZE: MAX_NUM_SIZE, MAX_OPS: MAX_OPS,
    MAX_SCRIPT_NUM: MAX_SCRIPT_NUM, MIN_SCRIPT_NUM: MIN_SCRIPT_NUM,
    encodeScriptNum: encodeScriptNum, decodeScriptNum: decodeScriptNum,
    pushBytes: pushBytes, concat: concat, hexToBytes: hexToBytes, bytesToHex: bytesToHex,
    parseBytecode: parseBytecode, parseAsmLine: parseAsmLine, compileAsm: compileAsm,
    decompileAsm: decompileAsm, scriptStats: scriptStats
  };
});
