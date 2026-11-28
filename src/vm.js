/*
 * utxo-covenant-lab / src/vm.js
 * A deterministic Bitcoin Cash / CashVM stack interpreter with native
 * transaction introspection, CashTokens introspection, 64-bit BigInt
 * arithmetic, and an opcode-by-opcode execution trace.
 *
 * UMD: browser global UTXOVM, Node CommonJS exports. Zero dependencies.
 *
 * This is an educational model of BCH Script consensus semantics, not a
 * full node. It implements the opcode subset used by the studio templates:
 * pushes, stack/altstack flow, conditionals, hashing, signature checks,
 * numeric operators, bitwise/byte operators, and introspection.
 */
(function (root, factory) {
  var OPC = (typeof module === 'object' && module.exports)
    ? require('./opcodes.js') : root.UTXOpcodes;
  var CRYPTO = (typeof module === 'object' && module.exports)
    ? require('./crypto.js') : root.UTXOCrypto;
  var api = factory(OPC, CRYPTO);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOVM = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (OPC, C) {
  'use strict';

  var N = OPC.NAME_TO_CODE;
  var toBytes = C.toBytes, bytesToHex = C.bytesToHex, concat = C.concat;
  var secp = C.secp256k1;
  var B64MAX = OPC.MAX_SCRIPT_NUM, B64MIN = OPC.MIN_SCRIPT_NUM;

  /* ---------------- transaction model ---------------- */

  function defaultTx() {
    return {
      version: 2, locktime: 0,
      inputs: [{ value: 100000n, bytecode: new Uint8Array(), token: null,
        outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }],
      outputs: [{ value: 99000n, bytecode: new Uint8Array(), token: null }],
      /* introspection context */
      inputIndex: 0,
      activeBytecode: new Uint8Array(),
      /* signing: informational default-type digest; verification always
         recomputes the preimage selected by the signature hash byte. */
      sighash: null
    };
  }

  var DEFAULT_SIGHASH_TYPE = C.SIGHASH_ALL | C.SIGHASH_FORKID;

  function u32leBytes(v) {
    var n = Number(v) >>> 0;
    return Uint8Array.of(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255);
  }
  function normalizeOutpointIndex(value) {
    var n = value === undefined || value === null ? 0 : Number(value);
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
      throw new Error('INVALID_TX_OUTPOINT_INDEX: outpoint index must be a uint32 wire value');
    }
    return n;
  }
  function u64leBytes(v) {
    var n = BigInt(v), out = new Uint8Array(8);
    if (n < 0n || n > 0xffffffffffffffffn) throw new Error('uint64 out of range');
    for (var i = 0; i < 8; i++) { out[i] = Number(n & 255n); n >>= 8n; }
    return out;
  }
  function compactSizeBytes(v) {
    var n = typeof v === 'bigint' ? v : BigInt(v);
    if (n < 0n) throw new Error('CompactSize out of range');
    if (n < 253n) return Uint8Array.of(Number(n));
    if (n <= 0xffffn) {
      var x = Number(n);
      return Uint8Array.of(0xfd, x & 255, (x >>> 8) & 255);
    }
    if (n <= 0xffffffffn) {
      var y = Number(n);
      return Uint8Array.of(0xfe, y & 255, (y >>> 8) & 255, (y >>> 16) & 255, (y >>> 24) & 255);
    }
    if (n > 0xffffffffffffffffn) throw new Error('CompactSize out of range');
    var z = u64leBytes(n), out = new Uint8Array(9);
    out[0] = 0xff; out.set(z, 1);
    return out;
  }

  function nftCapability(tok) {
    if (!tok || tok.nft === null || tok.nft === undefined || tok.nft === false) return null;
    if (tok.nft === 'minting' || (tok.nft && tok.nft.capability === 'minting')) return 'minting';
    if (tok.nft === 'mutable' || (tok.nft && tok.nft.capability === 'mutable')) return 'mutable';
    return 'none';
  }
  function tokenHasNft(tok) {
    if (!tok) return false;
    if (tok.nft !== null && tok.nft !== undefined && tok.nft !== false) return true;
    return !!(tok.commitment && tok.commitment.length > 0);
  }

  /* CashTokens OutputData serialization, without the leading PREFIX_TOKEN
     byte: category, bitfield, optional commitment and optional fungible
     amount. Amounts use minimal consensus CompactSize encoding. */
  function serializeTokenData(token) {
    var tok = token || null;
    if (!tok) return new Uint8Array();
    var category = toBytes(tok.category || new Uint8Array());
    if (category.length !== 32) throw new Error('token category must be 32 bytes');
    var commitment = tok.commitment === null || tok.commitment === undefined
      ? new Uint8Array() : toBytes(tok.commitment);
    if (commitment.length > 40) throw new Error('token commitment exceeds 40 bytes');
    var amount = tok.amount === undefined || tok.amount === null ? 0n : BigInt(tok.amount);
    if (amount < 0n || amount > B64MAX) throw new Error('token amount out of range');
    var cap = nftCapability(tok), hasNft = tokenHasNft(tok);
    var bitfield = 0;
    if (amount > 0n) bitfield |= 0x10;
    if (hasNft) {
      bitfield |= 0x20;
      if (commitment.length > 0) bitfield |= 0x40;
      if (cap === 'mutable') bitfield |= 1;
      else if (cap === 'minting') bitfield |= 2;
    }
    if (!hasNft && amount === 0n) throw new Error('token prefix encodes no token');
    var parts = [category, Uint8Array.of(bitfield)];
    if ((bitfield & 0x40) !== 0) parts.push(compactSizeBytes(commitment.length), commitment);
    if ((bitfield & 0x10) !== 0) parts.push(compactSizeBytes(amount));
    return concat.apply(null, parts);
  }
  function serializeTokenPrefix(token) {
    if (!token) return new Uint8Array();
    return concat(Uint8Array.of(0xef), serializeTokenData(token));
  }

  /* Transaction output serialization in the post-CashTokens wire format:
     satoshis, one CompactSize covering token prefix plus locking bytecode,
     then the concatenated token prefix and locking bytecode. */
  function serializeTxOut(output) {
    var prefix = serializeTokenPrefix(output.token);
    var wrapped = concat(prefix, toBytes(output.bytecode));
    return concat(u64leBytes(output.value), compactSizeBytes(wrapped.length), wrapped);
  }

  function txWriter() {
    var out = [];
    function bytes(b) { for (var i = 0; i < b.length; i++) out.push(b[i]); }
    return {
      u32: function (v) { bytes(u32leBytes(v)); },
      u64: function (v) { bytes(u64leBytes(v)); },
      compactSize: function (v) { bytes(compactSizeBytes(v)); },
      raw: bytes,
      bytes: function () { return Uint8Array.from(out); }
    };
  }

  /* Deterministic transaction-shaped serialization retained for audit
     tooling. Input unlocking scripts are outside this UTXO-state model, so
     this is not a network transaction encoder; consensus signing uses the
     exact serializers below. */
  function serializeTx(t) {
    var w = txWriter();
    w.u32(t.version);
    w.compactSize(t.inputs.length);
    t.inputs.forEach(function (i) {
      w.raw(i.outpointTxHash); w.u32(i.outpointIndex);
      w.compactSize(0); w.u32(i.sequence);
    });
    w.compactSize(t.outputs.length);
    t.outputs.forEach(function (o) { w.raw(serializeTxOut(o)); });
    w.u32(t.locktime);
    return w.bytes();
  }

  function zero32() { return new Uint8Array(32); }
  function hashBytes(parts) { return C.sha256d(concat.apply(null, parts)); }
  function serializeOutpoint(input) {
    return concat(toBytes(input.outpointTxHash), u32leBytes(input.outpointIndex));
  }

  /* BCH BIP143 ForkID signing preimage, including the post-CashTokens
     token prefix commitment and optional SIGHASH_UTXOS hash. hashType is a
     uint32 here so independently published consensus vectors can be run
     byte for byte; OP_CHECKSIG separately enforces the one-byte valid type
     rules for transaction signatures. */
  function serializeSighashPreimage(t, hashType, scriptCode) {
    var ht = Number(hashType === undefined ? DEFAULT_SIGHASH_TYPE : hashType);
    if (!Number.isInteger(ht) || ht < 0 || ht > 0xffffffff) {
      throw new Error('SIGHASH_TYPE: hash type outside uint32');
    }
    if ((ht & C.SIGHASH_FORKID) === 0) {
      throw new Error('SIGHASH_TYPE: BCH signatures must use SIGHASH_FORKID');
    }
    var base = ht & 0x1f;
    if (base < C.SIGHASH_ALL || base > C.SIGHASH_SINGLE) {
      throw new Error('SIGHASH_TYPE: unsupported base type ' + base);
    }
    var anyone = (ht & C.SIGHASH_ANYONECANPAY) !== 0;
    var utxos = (ht & C.SIGHASH_UTXOS) !== 0;
    if (utxos && anyone) throw new Error('SIGHASH_TYPE: UTXOS and ANYONECANPAY may not be combined');

    var input = t.inputs[t.inputIndex];
    if (!input) throw new Error('SIGHASH_TYPE: input index out of range');
    var covered = scriptCode === undefined || scriptCode === null ? input.bytecode : toBytes(scriptCode);
    var prevouts = anyone ? zero32() : hashBytes(t.inputs.map(serializeOutpoint));
    var sequences = (anyone || base === C.SIGHASH_SINGLE || base === C.SIGHASH_NONE)
      ? zero32() : hashBytes(t.inputs.map(function (i) { return u32leBytes(i.sequence); }));
    var outputsHash;
    if (base === C.SIGHASH_ALL) {
      outputsHash = hashBytes(t.outputs.map(serializeTxOut));
    } else if (base === C.SIGHASH_SINGLE && t.inputIndex < t.outputs.length) {
      outputsHash = hashBytes([serializeTxOut(t.outputs[t.inputIndex])]);
    } else {
      outputsHash = zero32();
    }

    var parts = [u32leBytes(t.version), prevouts];
    if (utxos) {
      parts.push(hashBytes(t.inputs.map(function (i) {
        return serializeTxOut({ value: i.value, bytecode: i.bytecode, token: i.token });
      })));
    }
    parts.push(sequences, serializeOutpoint(input), serializeTokenPrefix(input.token),
      compactSizeBytes(covered.length), covered, u64leBytes(input.value), u32leBytes(input.sequence),
      outputsHash, u32leBytes(t.locktime), u32leBytes(ht));
    return concat.apply(null, parts);
  }

  function computeSighash(t, hashType, scriptCode) {
    var txx = t && t.inputs ? t : normalizeTx(t);
    return C.sha256d(serializeSighashPreimage(txx, hashType, scriptCode));
  }

  function normalizeToken(tok) {
    if (!tok) return null;
    var commitment = tok.commitment === undefined || tok.commitment === null ? null : toBytes(tok.commitment);
    var amount = tok.amount === undefined || tok.amount === null ? 0n : BigInt(tok.amount);
    var normalized = {
      category: toBytes(tok.category),
      commitment: commitment,
      amount: amount,
      nft: tok.nft === undefined || tok.nft === null || tok.nft === false
        ? (commitment && commitment.length > 0 ? 'none' : null)
        : (tok.nft === 'minting' || tok.nft === 'mutable' || tok.nft === 'none' ? tok.nft : 'none')
    };
    serializeTokenData(normalized);
    return normalized;
  }

  function normalizeTx(tx) {
    var base = defaultTx();
    if (!tx) return base;
    var out = Object.assign({}, base, tx);
    out.version = Number(out.version);
    if (!Number.isInteger(out.version) || out.version < -0x80000000 || out.version > 0xffffffff) {
      throw new Error('INVALID_TX_VERSION: transaction version outside the four byte wire representation');
    }
    out.locktime = Number(out.locktime);
    out.inputIndex = Number(out.inputIndex);
    out.inputs = (tx.inputs || base.inputs).map(function (i) {
      return {
        value: BigInt(i.value === undefined ? 0 : i.value),
        bytecode: toBytes(i.bytecode || new Uint8Array()),
        token: normalizeToken(i.token),
        outpointTxHash: toBytes(i.outpointTxHash || new Uint8Array(32)),
        outpointIndex: normalizeOutpointIndex(i.outpointIndex),
        sequence: Number(i.sequence === undefined ? 0xffffffff : i.sequence)
      };
    });
    out.outputs = (tx.outputs || base.outputs).map(function (o) {
      return {
        value: BigInt(o.value === undefined ? 0 : o.value),
        bytecode: toBytes(o.bytecode || new Uint8Array()),
        token: normalizeToken(o.token)
      };
    });
    /* The spent input must exist: an out-of-range index would otherwise
       disable checks that read the input, or slip past normalization. */
    if (!Number.isInteger(out.inputIndex) || out.inputIndex < 0 || out.inputIndex >= out.inputs.length) {
      throw new Error('INVALID_TX: inputIndex ' + out.inputIndex + ' out of range for ' + out.inputs.length + ' inputs');
    }
    /* The informational digest is always derived from the transaction.
       OP_CHECKSIG recomputes the exact preimage requested by each
       signature hash byte, so a caller cannot substitute a digest. */
    out.sighash = computeSighash(out);
    out.activeBytecode = toBytes(tx.activeBytecode || new Uint8Array());
    return out;
  }

  function validateUniqueOutpoints(tx) {
    var seen = Object.create(null);
    for (var inputIndex = 0; inputIndex < tx.inputs.length; inputIndex++) {
      var input = tx.inputs[inputIndex];
      var key = bytesToHex(serializeOutpoint(input));
      if (Object.prototype.hasOwnProperty.call(seen, key)) {
        return 'TX_DUPLICATE_OUTPOINT: inputs spend the same outpoint more than once';
      }
      seen[key] = true;
    }
    return null;
  }

  function validateSatoshiConsensus(tx) {
    /* Consensus-style transaction validity: outputs may not spend more
       than the inputs provide, and no field may hold a negative value. */
    var totalIn = 0n, totalOut = 0n, badValue = false;
    tx.inputs.forEach(function (i) { totalIn += i.value; if (i.value < 0n) badValue = true; });
    tx.outputs.forEach(function (o) { totalOut += o.value; if (o.value < 0n) badValue = true; });
    if (badValue) return 'VALUE_CONSERVATION: negative input or output value';
    if (totalOut > totalIn) {
      return 'VALUE_CONSERVATION: outputs (' + totalOut +
        ' sats) exceed inputs (' + totalIn + ' sats)';
    }
    return null;
  }

  function validateTransactionConsensus(tx) {
    /* Exact wire outpoint duplicates are transaction-invalid before any
       satoshi or token accounting may observe the double spend. */
    var duplicateOutpointError = validateUniqueOutpoints(tx);
    if (duplicateOutpointError) return duplicateOutpointError;
    var conservationError = validateSatoshiConsensus(tx);
    if (conservationError) return conservationError;
    return validateTokenConsensus(tx);
  }

  function validateTokenConsensus(tx) {
    var inputAmounts = Object.create(null), genesisAmounts = Object.create(null);
    var inputImmutables = Object.create(null), inputMutables = Object.create(null);
    var inputMinting = Object.create(null), potentialGenesis = Object.create(null);
    function has(map, key) { return Object.prototype.hasOwnProperty.call(map, key); }
    function idOf(bytes) { return bytesToHex(bytes); }
    function commitmentOf(tok) { return tok.commitment ? bytesToHex(tok.commitment) : ''; }
    function checkedAdd(a, b) {
      var next = a + b;
      return next > B64MAX ? null : next;
    }

    for (var inputIndex = 0; inputIndex < tx.inputs.length; inputIndex++) {
      var input = tx.inputs[inputIndex];
      if (input.outpointIndex === 0) potentialGenesis[idOf(input.outpointTxHash)] = true;
      var inTok = input.token;
      if (!inTok) continue;
      var inId = idOf(inTok.category);
      var inTotal = checkedAdd(has(inputAmounts, inId) ? inputAmounts[inId] : 0n, inTok.amount);
      if (inTotal === null) return 'TOKEN_AMOUNT_OVERFLOW: input fungible amount exceeds the consensus range';
      inputAmounts[inId] = inTotal;
      if (!tokenHasNft(inTok)) continue;
      var inCap = nftCapability(inTok) || 'none';
      if (inCap === 'none') {
        if (!has(inputImmutables, inId)) inputImmutables[inId] = Object.create(null);
        var inCommitment = commitmentOf(inTok);
        inputImmutables[inId][inCommitment] = (inputImmutables[inId][inCommitment] || 0) + 1;
      } else if (inCap === 'mutable') {
        inputMutables[inId] = (inputMutables[inId] || 0) + 1;
      } else if (inCap === 'minting') {
        inputMinting[inId] = true;
      }
    }

    for (var outputIndex = 0; outputIndex < tx.outputs.length; outputIndex++) {
      var outTok = tx.outputs[outputIndex].token;
      if (!outTok) continue;
      var outId = idOf(outTok.category);
      var inputHasCategory = has(inputAmounts, outId);
      var genesisPossible = has(potentialGenesis, outId);
      var isGenesis = false;
      if (inputHasCategory && genesisPossible) {
        return 'TOKEN_DUPLICATE_GENESIS: token category is both spent and generated';
      }
      if (inputHasCategory) {
        inputAmounts[outId] -= outTok.amount;
        if (inputAmounts[outId] < 0n) {
          return 'TOKEN_AMOUNT_CONSERVATION: output fungible amount exceeds inputs for category ' + outId;
        }
      } else if (genesisPossible) {
        isGenesis = true;
        var genesisTotal = checkedAdd(has(genesisAmounts, outId) ? genesisAmounts[outId] : 0n, outTok.amount);
        if (genesisTotal === null) return 'TOKEN_AMOUNT_OVERFLOW: genesis fungible amount exceeds the consensus range';
        genesisAmounts[outId] = genesisTotal;
      } else {
        return 'TOKEN_INVALID_CATEGORY: output token category ' + outId + ' has no input or genesis authority';
      }

      if (!tokenHasNft(outTok) || isGenesis) continue;
      var outCap = nftCapability(outTok) || 'none';
      var found = false;
      if (outCap === 'none' && has(inputImmutables, outId)) {
        var outCommitment = commitmentOf(outTok);
        var immutableCount = inputImmutables[outId][outCommitment] || 0;
        if (immutableCount > 0) {
          inputImmutables[outId][outCommitment] = immutableCount - 1;
          found = true;
        }
      }
      if (!found && outCap !== 'minting' && (inputMutables[outId] || 0) > 0) {
        inputMutables[outId] -= 1;
        found = true;
      }
      if (!found && has(inputMinting, outId)) found = true;
      if (!found) {
        return 'TOKEN_NFT_EX_NIHILO: output NFT capability or commitment has no input authority for category ' + outId;
      }
    }
    return null;
  }

  /* ---------------- helpers ---------------- */

  function isTruthy(raw) {
    var b = toBytes(raw);
    for (var i = 0; i < b.length; i++) {
      if (b[i] !== 0) return !(i === b.length - 1 && b[i] === 0x80);
    }
    return false;
  }
  function boolBytes(v) { return v ? Uint8Array.of(1) : new Uint8Array(0); }

  function checkRange(v) {
    if (v > B64MAX || v < B64MIN) throw new Error('SCRIPT_NUM_OVERFLOW: 64-bit range exceeded');
    return v;
  }

  function ScriptError(message, opcode, step) {
    var e = new Error(message);
    e.name = 'ScriptError';
    e.opcode = opcode;
    e.step = step;
    e.scriptError = message;
    return e;
  }

  function cloneBytes(arr) { return arr.map(function (b) { return toBytes(b); }); }
  function bytesEqual(a, b) {
    var aa = toBytes(a), bb = toBytes(b);
    if (aa.length !== bb.length) return false;
    for (var i = 0; i < aa.length; i++) if (aa[i] !== bb[i]) return false;
    return true;
  }

  /* ---------------- interpreter ---------------- */

  function executeInner(options) {
    var opts = options || {};
    var locking = toBytes(opts.lockingScript || new Uint8Array());
    var unlocking = toBytes(opts.unlockingScript || new Uint8Array());
    var tx = normalizeTx(opts.tx);
    var rawTrace = [];
    var maxSteps = opts.maxSteps === undefined || opts.maxSteps === null ? 4000 : Number(opts.maxSteps);
    if (!Number.isFinite(maxSteps) || maxSteps < 1) maxSteps = 4000;

    var txConsensusError = validateTransactionConsensus(tx);

    var stack = [], altstack = [], execStack = [];
    var pc = 0, opCount = 0, stepIndex = 0, sigops = 0, lastCodeSeparator = 0;
    var failed = false, failReason = null, failOpcode = null, success = false;

    /* Introspection opcode "0xc0 range" is the BCH 2018 schedule; the
       native introspection ops are the 0xc3-0xd6 range. */
    var INTROSPECTION_OPS = {};
    [N.OP_INPUTINDEX, N.OP_ACTIVEBYTECODE, N.OP_TXVERSION, N.OP_TXINPUTCOUNT,
      N.OP_TXOUTPUTCOUNT, N.OP_TXLOCKTIME, N.OP_UTXOVALUE, N.OP_UTXOBYTECODE,
      N.OP_OUTPOINTTXHASH, N.OP_OUTPOINTINDEX, N.OP_INPUTBYTECODE,
      N.OP_INPUTSEQUENCENUMBER, N.OP_OUTPUTVALUE, N.OP_OUTPUTBYTECODE,
      N.OP_UTXOTOKENCATEGORY, N.OP_UTXOTOKENCOMMITMENT, N.OP_UTXOTOKENAMOUNT,
      N.OP_OUTPUTTOKENCATEGORY, N.OP_OUTPUTTOKENCOMMITMENT,
      N.OP_OUTPUTTOKENAMOUNT].forEach(function (c) { INTROSPECTION_OPS[c] = true; });

    var ARITH_OPS = {};
    [N.OP_1ADD, N.OP_1SUB, N.OP_NEGATE, N.OP_ABS, N.OP_NOT, N.OP_0NOTEQUAL,
      N.OP_ADD, N.OP_SUB, N.OP_MUL, N.OP_DIV, N.OP_MOD, N.OP_BOOLAND,
      N.OP_BOOLOR, N.OP_NUMEQUAL, N.OP_NUMEQUALVERIFY, N.OP_NUMNOTEQUAL,
      N.OP_LESSTHAN, N.OP_GREATERTHAN, N.OP_LESSTHANOREQUAL,
      N.OP_GREATERTHANOREQUAL, N.OP_MIN, N.OP_MAX, N.OP_WITHIN,
      N.OP_BIN2NUM, N.OP_NUM2BIN, N.OP_LSHIFT, N.OP_RSHIFT].forEach(function (c) { ARITH_OPS[c] = true; });

    function need(n, name) {
      if (stack.length < n) throw ScriptError('INVALID_STACK_OPERATION: ' + name + ' needs ' + n + ' item(s)', name, stepIndex);
    }
    function popNum(name, requireMinimal) {
      need(1, name);
      var raw = stack.pop();
      return checkRange(OPC.decodeScriptNum(raw, requireMinimal !== false, OPC.MAX_NUM_SIZE));
    }
    function popBytes(name) { need(1, name); return stack.pop(); }
    function pushBytesSafe(b, name) {
      if (b.length > OPC.MAX_SCRIPT_ELEMENT_SIZE) throw ScriptError('PUSH_SIZE: element exceeds 520 bytes', name, stepIndex);
      stack.push(b);
      if (stack.length + altstack.length > OPC.MAX_STACK_SIZE) throw ScriptError('STACK_SIZE: too many items', name, stepIndex);
    }
    function pushNum(v, name) { pushBytesSafe(OPC.encodeScriptNum(checkRange(BigInt(v))), name); }
    function checkStackRoom(name) {
      if (stack.length + altstack.length >= OPC.MAX_STACK_SIZE) throw ScriptError('STACK_SIZE: too many items', name, stepIndex);
    }

    function executing() {
      for (var i = 0; i < execStack.length; i++) if (!execStack[i]) return false;
      return true;
    }

    function runError(e) {
      failed = true;
      failReason = e.scriptError || e.message;
      failOpcode = e.opcode || null;
      rawTrace.push({
        step: stepIndex, pc: -1, opcode: failOpcode || 'ERROR', source: 'vm',
        stack: cloneBytes(stack), altstack: cloneBytes(altstack),
        execDepth: execStack.length, executing: false,
        opCount: opCount, sigops: sigops, bytes: 0,
        note: failReason, phase: 'error'
      });
    }

    function hashOp(ins, fn, name) {
      need(1, name);
      pushBytesSafe(fn(stack.pop()), name);
    }

    function verifyTop(name) {
      need(1, name);
      if (!isTruthy(stack.pop())) throw ScriptError('VERIFY_FAILED: ' + name, name, stepIndex);
    }

    /* Build the list of instructions from unlocking + locking scripts. */
    function decodeProgram(script, source) {
      var parsed = OPC.parseBytecode(script), out = [];
      parsed.forEach(function (it) {
        if (it.name === 'PUSH') {
          out.push({ opcode: 'PUSH', pushBytes: it.data, bytes: it.size,
            pc: it.pos, source: source, isDisabled: false, rawOp: it.op });
        } else {
          out.push({ opcode: it.name, pushBytes: null, bytes: 1, pc: it.pos,
            source: source, isDisabled: /^OP_UNKNOWN/.test(it.name), rawOp: it.op });
        }
      });
      return out;
    }

    /* Decode both scripts up front. A malformed push or an oversized script
       is reported as a structured failure rather than an exception, matching
       every other consensus-style rejection this VM produces. */
    var program = null, programError = txConsensusError
      ? ScriptError(txConsensusError, 'TX', 0) : null;
    try {
      if (locking.length > OPC.MAX_SCRIPT_SIZE)
        throw ScriptError('SCRIPT_SIZE: locking script ' + locking.length + ' bytes exceeds ' + OPC.MAX_SCRIPT_SIZE, 'OP_SIZE', 0);
      if (unlocking.length > OPC.MAX_SCRIPT_SIZE)
        throw ScriptError('SCRIPT_SIZE: unlocking script ' + unlocking.length + ' bytes exceeds ' + OPC.MAX_SCRIPT_SIZE, 'OP_SIZE', 0);
      var unlockingProgram = decodeProgram(unlocking, 'unlocking');
      unlockingProgram.forEach(function (ins) {
        if (ins.rawOp > N.OP_16) {
          throw ScriptError('PUSH_ONLY: unlocking script contains non-push opcode ' + ins.opcode, ins.opcode, 0);
        }
      });
      program = unlockingProgram.concat(decodeProgram(locking, 'locking'));
    } catch (e) {
      programError = e.scriptError ? e : ScriptError(e.message, 'OP_DECODE', 0);
    }

    /* A combined pc keeps source attribution while the exec stack walks
       conditional branches over the concatenated program. */
    var pcIndex = 0;

    /* Introspection opcodes that read transaction-global state take no
       index operand. All others pop an index from the stack first (the
       CashVM native introspection convention). */
    var NO_INDEX_OPS = {};
    [N.OP_INPUTINDEX, N.OP_ACTIVEBYTECODE, N.OP_TXVERSION, N.OP_TXINPUTCOUNT,
      N.OP_TXOUTPUTCOUNT, N.OP_TXLOCKTIME].forEach(function (c) { NO_INDEX_OPS[c] = true; });

    function introspect(ins, name) {
      var idx = 0;
      if (!NO_INDEX_OPS[ins.rawOp]) idx = Number(popNum(name));
      var ii = tx.inputIndex;
      function inpAt(k) {
        var i = tx.inputs[k];
        if (!i) throw ScriptError('INVALID_INTROSPECTION: input index ' + k + ' out of range', name, stepIndex);
        return i;
      }
      function outAt(k) {
        var o = tx.outputs[k];
        if (!o) throw ScriptError('INVALID_INTROSPECTION: output index ' + k + ' out of range', name, stepIndex);
        return o;
      }
      function tokBytes(tok, field) {
        if (!tok || tok[field] === null || tok[field] === undefined) return null;
        return tok[field];
      }
      function tokCategory(tok) {
        var categoryBytes = tokBytes(tok, 'category') || new Uint8Array();
        var cap = nftCapability(tok);
        if (cap === 'mutable') return concat(categoryBytes, Uint8Array.of(1));
        if (cap === 'minting') return concat(categoryBytes, Uint8Array.of(2));
        return categoryBytes;
      }
      switch (name) {
        case 'OP_INPUTINDEX': pushNum(BigInt(ii), name); break;
        case 'OP_ACTIVEBYTECODE':
          /* The executing locking script itself, taken from the VM's own
             program bytes, never from a caller-supplied transaction field.
             Introspected bytecode may exceed the 520-byte element limit. */
          checkStackRoom(name);
          stack.push(toBytes(locking));
          break;
        case 'OP_TXVERSION': pushNum(BigInt(tx.version), name); break;
        case 'OP_TXINPUTCOUNT': pushNum(BigInt(tx.inputs.length), name); break;
        case 'OP_TXOUTPUTCOUNT': pushNum(BigInt(tx.outputs.length), name); break;
        case 'OP_TXLOCKTIME': pushNum(BigInt(tx.locktime), name); break;
        case 'OP_UTXOVALUE': pushNum(inpAt(idx).value, name); break;
        case 'OP_UTXOBYTECODE': pushBytesSafe(inpAt(idx).bytecode, name); break;
        case 'OP_OUTPOINTTXHASH': pushBytesSafe(inpAt(idx).outpointTxHash, name); break;
        case 'OP_OUTPOINTINDEX': pushNum(BigInt(inpAt(idx).outpointIndex), name); break;
        case 'OP_INPUTBYTECODE': pushBytesSafe(inpAt(idx).bytecode, name); break;
        case 'OP_INPUTSEQUENCENUMBER': pushNum(BigInt(inpAt(idx).sequence), name); break;
        case 'OP_OUTPUTVALUE': pushNum(outAt(idx).value, name); break;
        case 'OP_OUTPUTBYTECODE': pushBytesSafe(outAt(idx).bytecode, name); break;
        case 'OP_UTXOTOKENCATEGORY': pushBytesSafe(tokCategory(inpAt(idx).token), name); break;
        case 'OP_UTXOTOKENCOMMITMENT': pushBytesSafe(tokBytes(inpAt(idx).token, 'commitment') || new Uint8Array(), name); break;
        case 'OP_UTXOTOKENAMOUNT': pushNum(tokBytes(inpAt(idx).token, 'amount') === null ? 0n : inpAt(idx).token.amount, name); break;
        case 'OP_OUTPUTTOKENCATEGORY': pushBytesSafe(tokCategory(outAt(idx).token), name); break;
        case 'OP_OUTPUTTOKENCOMMITMENT': pushBytesSafe(tokBytes(outAt(idx).token, 'commitment') || new Uint8Array(), name); break;
        case 'OP_OUTPUTTOKENAMOUNT': pushNum(tokBytes(outAt(idx).token, 'amount') === null ? 0n : outAt(idx).token.amount, name); break;
        default:
          throw ScriptError('UNKNOWN_INTROSPECTION_OP: ' + name, name, stepIndex);
      }
    }

    function doCheckSig(ins, name, verify) {
      need(2, name);
      var pk = stack.pop(), sig = stack.pop();
      sigops += 1;
      var ok = false;
      var parsed = null;
      if (sig.length > 0) {
        /* A transaction signature's final byte is its complete BCH hash
           type. Validate it before DER scalar validation so a bad scalar
           cannot mask a missing ForkID bit as a false stack result. */
        var sigHashType = sig[sig.length - 1];
        if (!C.isValidSighashType(sigHashType)) {
          throw ScriptError('SIGHASH_TYPE: unsupported signature hash type', name, stepIndex);
        }
        if ((sigHashType & C.SIGHASH_FORKID) === 0) {
          throw ScriptError('SIGHASH_TYPE: BCH signatures must use SIGHASH_FORKID', name, stepIndex);
        }
      }
      try {
        parsed = secp.parseDer(sig, true);
      } catch (parseError) {
        if (parseError && /hash type/i.test(parseError.message || '')) {
          throw ScriptError('SIGHASH_TYPE: unsupported signature hash type', name, stepIndex);
        }
      }
      if (parsed && parsed.hashtype !== null) {
        /* The trailing hash-type byte selects the transaction preimage.
           It is not part of the DER integer pair verified by ECDSA. */
        if ((parsed.hashtype & C.SIGHASH_FORKID) === 0) {
          throw ScriptError('SIGHASH_TYPE: BCH signatures must use SIGHASH_FORKID', name, stepIndex);
        }
        var spentInput = tx.inputs[tx.inputIndex];
        if (!spentInput) {
          throw ScriptError('INVALID_INTROSPECTION: input index ' + tx.inputIndex + ' out of range', name, stepIndex);
        }
        if (!bytesEqual(spentInput.bytecode, locking)) {
          throw ScriptError('SCRIPT_BYTECODE_MISMATCH: spent input bytecode does not match the executing script', name, stepIndex);
        }
        try {
          var digest = computeSighash(tx, parsed.hashtype, locking.slice(lastCodeSeparator));
          ok = secp.verifyEcdsa(digest, sig.slice(0, sig.length - 1), pk);
        } catch (verifyError) {
          ok = false;
        }
      }
      if (verify) {
        if (!ok) throw ScriptError('CHECKSIGVERIFY_FAILED: invalid signature', name, stepIndex);
      } else {
        pushBytesSafe(boolBytes(ok), name);
      }
    }

    function doCheckDataSig(ins, name, verify) {
      need(3, name);
      var pk = stack.pop(), msg = stack.pop(), sig = stack.pop();
      sigops += 1;
      /* The digest is always the double-SHA256 of the pushed message
         bytes, matching the BCH OP_CHECKDATASIG rule. There is no
         transaction-supplied override a spender could substitute. */
      var digest = C.sha256d(msg);
      var ok = false;
      try { ok = secp.verifyEcdsa(digest, sig, pk); } catch (e) { ok = false; }
      if (verify) {
        if (!ok) throw ScriptError('CHECKDATASIGVERIFY_FAILED: oracle signature invalid', name, stepIndex);
      } else pushBytesSafe(boolBytes(ok), name);
    }

    function bumpOpCount(name) {
      if (++opCount > OPC.MAX_OPS) throw ScriptError('OP_COUNT: exceeded 201 non-push opcodes', name, stepIndex);
    }

    function doOp(ins) {
      var name = ins.opcode, code = ins.rawOp;

      /* Bitcoin Core parity: every non-push opcode above OP_16 counts
         against the budget even inside a dead branch. Conditionals are
         always processed so the exec stack stays balanced; a disabled or
         unknown opcode inside a dead branch is skipped, never executed. */
      if (name !== 'PUSH' && code > N.OP_16) bumpOpCount(name);

      var live = executing();
      if (code === N.OP_IF || code === N.OP_NOTIF) {
        var cond = false;
        if (live) {
          need(1, name);
          cond = isTruthy(stack.pop());
          if (code === N.OP_NOTIF) cond = !cond;
        }
        execStack.push(live ? cond : false);
        return;
      }
      if (code === N.OP_ELSE) {
        if (execStack.length === 0) throw ScriptError('UNBALANCED_CONDITIONAL: OP_ELSE', name, stepIndex);
        execStack[execStack.length - 1] = !execStack[execStack.length - 1];
        return;
      }
      if (code === N.OP_ENDIF) {
        if (execStack.length === 0) throw ScriptError('UNBALANCED_CONDITIONAL: OP_ENDIF', name, stepIndex);
        execStack.pop();
        return;
      }

      if (!live) return; /* skipped branch: no side effects, pushes included */

      if (ins.isDisabled) throw ScriptError('DISABLED_OPCODE: ' + name, name, stepIndex);

      if (name === 'PUSH') {
        pushBytesSafe(ins.pushBytes, 'PUSH');
        return;
      }

      switch (code) {
        case N.OP_0: pushBytesSafe(new Uint8Array(), name); break;
        case N.OP_1NEGATE: pushNum(-1n, name); break;
        case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56:
        case 0x57: case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c:
        case 0x5d: case 0x5e: case 0x5f: case 0x60:
          pushNum(BigInt(code - 0x50), name); break;
        case N.OP_NOP: case N.OP_NOP1: break;
        case N.OP_CODESEPARATOR:
          if (ins.source === 'locking') lastCodeSeparator = ins.pc + 1;
          break;
        case N.OP_CHECKLOCKTIMEVERIFY: {
          need(1, name);
          var required = OPC.decodeScriptNum(stack[stack.length - 1], true, 5);
          /* BCH CLTV semantics: a negative operand fails the script; a
             positive threshold requires the transaction locktime to reach
             it, and locktime 0 (unset) never satisfies a positive
             threshold. The stack top is left in place, matching
             consensus behaviour. */
          if (required < 0n) throw ScriptError('NEGATIVE_LOCKTIME: operand below zero', name, stepIndex);
          if (required > 0n && BigInt(tx.locktime) < required) {
            throw ScriptError('UNSATISFIED_LOCKTIME: tx locktime ' + tx.locktime +
              ' is below required ' + required, name, stepIndex);
          }
          break;
        }
        case N.OP_CHECKSEQUENCEVERIFY: {
          need(1, name);
          var requiredSeq = OPC.decodeScriptNum(stack[stack.length - 1], true, 5);
          /* BIP112 CSV semantics. A disable bit on the operand makes the
             check a no-op. Otherwise a version below 2, a disable bit on
             the input sequence (including final sequence 0xffffffff), a
             time or height type mismatch, or a masked input sequence below
             the operand all fail the script. The operand stays on stack. */
          if (requiredSeq < 0n) throw ScriptError('NEGATIVE_SEQUENCE: operand below zero', name, stepIndex);
          {
            var SEQUENCE_DISABLE = 1n << 31n;
            var SEQUENCE_TYPE = 1n << 22n;
            var SEQUENCE_MASK = 0xffffn;
            if ((requiredSeq & SEQUENCE_DISABLE) === 0n) {
              var txVersionWire = tx.version >>> 0;
              if (txVersionWire < 2) {
                throw ScriptError('UNSATISFIED_SEQUENCE: transaction version ' + txVersionWire + ' does not enforce CSV', name, stepIndex);
              }
              var spentInput = tx.inputs[tx.inputIndex];
              if (!spentInput) {
                throw ScriptError('INVALID_INTROSPECTION: input index ' + tx.inputIndex + ' out of range', name, stepIndex);
              }
              var seq = BigInt(spentInput.sequence >>> 0);
              if ((seq & SEQUENCE_DISABLE) !== 0n) {
                throw ScriptError('UNSATISFIED_SEQUENCE: input sequence disable bit is set', name, stepIndex);
              }
              if ((seq & SEQUENCE_TYPE) !== (requiredSeq & SEQUENCE_TYPE)) {
                throw ScriptError('UNSATISFIED_SEQUENCE: input sequence type does not match operand', name, stepIndex);
              }
              if ((seq & SEQUENCE_MASK) < (requiredSeq & SEQUENCE_MASK)) {
                throw ScriptError('UNSATISFIED_SEQUENCE: input sequence ' + seq +
                  ' is below required ' + requiredSeq, name, stepIndex);
              }
            }
          }
          break;
        }
        case N.OP_RETURN:
          throw ScriptError('OP_RETURN: script marked unspendable', name, stepIndex);

        case N.OP_TOALTSTACK:
          need(1, name); altstack.push(stack.pop()); break;
        case N.OP_FROMALTSTACK:
          if (!altstack.length) throw ScriptError('INVALID_ALTSTACK_OPERATION: OP_FROMALTSTACK', name, stepIndex);
          pushBytesSafe(altstack.pop(), name); break;
        case N.OP_IFDUP:
          need(1, name);
          if (isTruthy(stack[stack.length - 1])) pushBytesSafe(toBytes(stack[stack.length - 1]), name);
          break;
        case N.OP_DEPTH: pushNum(BigInt(stack.length), name); break;
        case N.OP_DROP: need(1, name); stack.pop(); break;
        case N.OP_DUP: need(1, name); pushBytesSafe(toBytes(stack[stack.length - 1]), name); break;
        case N.OP_NIP: need(2, name); stack.splice(stack.length - 2, 1); break;
        case N.OP_OVER: need(2, name); pushBytesSafe(toBytes(stack[stack.length - 2]), name); break;
        case N.OP_PICK: {
          var pn = Number(popNum(name));
          if (pn < 0 || pn >= stack.length) throw ScriptError('INVALID_STACK_OPERATION: OP_PICK out of range', name, stepIndex);
          pushBytesSafe(toBytes(stack[stack.length - 1 - pn]), name); break;
        }
        case N.OP_ROLL: {
          var rn = Number(popNum(name));
          if (rn < 0 || rn >= stack.length) throw ScriptError('INVALID_STACK_OPERATION: OP_ROLL out of range', name, stepIndex);
          var at = stack.length - 1 - rn;
          pushBytesSafe(toBytes(stack.splice(at, 1)[0]), name); break;
        }
        case N.OP_ROT: need(3, name); stack.push(stack.splice(stack.length - 3, 1)[0]); break;
        case N.OP_SWAP: need(2, name); stack.push(stack.splice(stack.length - 2, 1)[0]); break;
        case N.OP_TUCK: need(2, name); checkStackRoom(name); stack.splice(stack.length - 2, 0, toBytes(stack[stack.length - 1])); break;
        case N.OP_SIZE:
          need(1, name); pushNum(BigInt(stack[stack.length - 1].length), name); break;
        case N.OP_EQUAL:
          need(2, name);
          pushBytesSafe(boolBytes(bytesToHex(stack.pop()) === bytesToHex(stack.pop())), name); break;
        case N.OP_EQUALVERIFY: {
          need(2, name);
          var a = bytesToHex(stack.pop()), b = bytesToHex(stack.pop());
          if (a !== b) throw ScriptError('EQUALVERIFY_FAILED: values differ', name, stepIndex);
          break;
        }
        case N.OP_VERIFY: verifyTop(name); break;

        case N.OP_1ADD: pushNum(popNum(name) + 1n, name); break;
        case N.OP_1SUB: pushNum(popNum(name) - 1n, name); break;
        case N.OP_NEGATE: pushNum(-popNum(name), name); break;
        case N.OP_ABS: { var av = popNum(name); pushNum(av < 0n ? -av : av, name); break; }
        case N.OP_NOT: pushNum(popNum(name) === 0n ? 1n : 0n, name); break;
        case N.OP_0NOTEQUAL: pushNum(popNum(name) === 0n ? 0n : 1n, name); break;
        case N.OP_ADD: { var b1 = popNum(name), a1 = popNum(name); pushNum(a1 + b1, name); break; }
        case N.OP_SUB: { var b2 = popNum(name), a2 = popNum(name); pushNum(a2 - b2, name); break; }
        case N.OP_MUL: { var b3 = popNum(name), a3 = popNum(name); pushNum(a3 * b3, name); break; }
        case N.OP_DIV: {
          var bd = popNum(name), ad = popNum(name);
          if (bd === 0n) throw ScriptError('DIV_BY_ZERO: OP_DIV', name, stepIndex);
          pushNum(ad / bd, name); break;
        }
        case N.OP_MOD: {
          var bm = popNum(name), am = popNum(name);
          if (bm === 0n) throw ScriptError('DIV_BY_ZERO: OP_MOD', name, stepIndex);
          pushNum(am % bm, name); break;
        }
        case N.OP_BOOLAND: { var bb = popNum(name), ab = popNum(name); pushNum(ab !== 0n && bb !== 0n ? 1n : 0n, name); break; }
        case N.OP_BOOLOR: { var bo = popNum(name), ao = popNum(name); pushNum(ao !== 0n || bo !== 0n ? 1n : 0n, name); break; }
        case N.OP_NUMEQUAL: { var be = popNum(name), ae = popNum(name); pushNum(ae === be ? 1n : 0n, name); break; }
        case N.OP_NUMEQUALVERIFY: {
          var bev = popNum(name), aev = popNum(name);
          if (aev !== bev) throw ScriptError('NUMEQUALVERIFY_FAILED: numbers differ', name, stepIndex);
          break;
        }
        case N.OP_NUMNOTEQUAL: { var bn = popNum(name), an = popNum(name); pushNum(an !== bn ? 1n : 0n, name); break; }
        case N.OP_LESSTHAN: { var bl = popNum(name), al = popNum(name); pushNum(al < bl ? 1n : 0n, name); break; }
        case N.OP_GREATERTHAN: { var bg = popNum(name), ag = popNum(name); pushNum(ag > bg ? 1n : 0n, name); break; }
        case N.OP_LESSTHANOREQUAL: { var ble = popNum(name), ale = popNum(name); pushNum(ale <= ble ? 1n : 0n, name); break; }
        case N.OP_GREATERTHANOREQUAL: { var bge = popNum(name), age = popNum(name); pushNum(age >= bge ? 1n : 0n, name); break; }
        case N.OP_MIN: { var bmin = popNum(name), amin = popNum(name); pushNum(amin < bmin ? amin : bmin, name); break; }
        case N.OP_MAX: { var bmax = popNum(name), amax = popNum(name); pushNum(amax > bmax ? amax : bmax, name); break; }
        case N.OP_WITHIN: {
          var mx = popNum(name), mn = popNum(name), x = popNum(name);
          pushNum(x >= mn && x < mx ? 1n : 0n, name); break;
        }

        case N.OP_RIPEMD160: hashOp(ins, C.ripemd160, name); break;
        case N.OP_SHA1: hashOp(ins, C.sha1, name); break;
        case N.OP_SHA256: hashOp(ins, C.sha256, name); break;
        case N.OP_HASH160: hashOp(ins, C.hash160, name); break;
        case N.OP_HASH256: hashOp(ins, C.sha256d, name); break;

        case N.OP_CAT: {
          need(2, name);
          var right = stack.pop(), left = stack.pop();
          pushBytesSafe(concat(left, right), name); break;
        }
        case N.OP_SPLIT: {
          var splitAt = Number(popNum(name));
          need(1, name);
          var data = stack.pop();
          if (splitAt < 0 || splitAt > data.length) throw ScriptError('INVALID_SPLIT_RANGE: OP_SPLIT', name, stepIndex);
          pushBytesSafe(data.slice(0, splitAt), name);
          pushBytesSafe(data.slice(splitAt), name);
          break;
        }
        case N.OP_NUM2BIN: {
          var size = Number(popNum(name));
          var val = popNum(name);
          if (size < 0 || size > OPC.MAX_SCRIPT_ELEMENT_SIZE) throw ScriptError('INVALID_NUM2BIN_RANGE', name, stepIndex);
          /* BCH NUM2BIN: encode the absolute magnitude little-endian, pad
             with zero bytes up to 'size', then set the sign bit on the most
             significant byte when the value is negative. */
          var abs = val < 0n ? -val : val;
          var magnitude = OPC.encodeScriptNum(abs); /* never negative */
          if (magnitude.length > size) throw ScriptError('NUM2BIN_IMPOSSIBLE: value does not fit', name, stepIndex);
          var buf = new Uint8Array(size);
          buf.set(magnitude, 0);
          if (val < 0n) buf[size - 1] |= 0x80;
          pushBytesSafe(buf, name); break;
        }
        case N.OP_BIN2NUM: {
          need(1, name);
          var bin = stack.pop();
          if (bin.length > OPC.MAX_NUM_SIZE) {
            /* BCH allows minimally-encoded numbers up to 8 bytes after BIN2NUM */
          }
          pushNum(OPC.decodeScriptNum(bin, false, OPC.MAX_NUM_SIZE), name); break;
        }
        case N.OP_REVERSEBYTES: {
          need(1, name);
          pushBytesSafe(Uint8Array.from(stack.pop()).reverse(), name); break;
        }
        case N.OP_AND: case N.OP_OR: case N.OP_XOR: {
          need(2, name);
          var aBits = stack.pop(), bBits = stack.pop();
          if (aBits.length !== bBits.length) throw ScriptError('INVALID_BITWISE_RANGE: operands must match length', name, stepIndex);
          var r = new Uint8Array(aBits.length);
          for (var i = 0; i < r.length; i++) {
            if (code === N.OP_AND) r[i] = aBits[i] & bBits[i];
            else if (code === N.OP_OR) r[i] = aBits[i] | bBits[i];
            else r[i] = aBits[i] ^ bBits[i];
          }
          pushBytesSafe(r, name); break;
        }
        case N.OP_LSHIFT: case N.OP_RSHIFT: {
          var bits = popNum(name);
          need(1, name);
          var src = stack.pop();
          var num = OPC.decodeScriptNum(src, false, OPC.MAX_NUM_SIZE);
          if (bits < 0n) throw ScriptError('INVALID_SHIFT_RANGE: negative shift count', name, stepIndex);
          if (code === N.OP_LSHIFT) {
            /* A nonzero value shifted past the 63-bit magnitude bound cannot
               fit; reject before materialising a giant BigInt. */
            if (bits > 63n) {
              if (num !== 0n) throw ScriptError('SCRIPT_NUM_OVERFLOW: 64-bit range exceeded', name, stepIndex);
              pushNum(0n, name);
            } else pushNum(num << bits, name);
          } else {
            /* Right shifts only ever shrink the magnitude; very large counts
               settle at 0 (or -1 for negative inputs) without big work. */
            var shifted = bits > 1000n ? (num < 0n ? -1n : 0n) : num >> bits;
            pushNum(shifted, name);
          }
          break;
        }

        case N.OP_CHECKSIG: doCheckSig(ins, name, false); break;
        case N.OP_CHECKSIGVERIFY: doCheckSig(ins, name, true); break;
        case N.OP_CHECKDATASIG: doCheckDataSig(ins, name, false); break;
        case N.OP_CHECKDATASIGVERIFY: doCheckDataSig(ins, name, true); break;
        case N.OP_CHECKMULTISIG: case N.OP_CHECKMULTISIGVERIFY:
          throw ScriptError('DISABLED_OPCODE: OP_CHECKMULTISIG is unavailable', name, stepIndex);

        default:
          if (INTROSPECTION_OPS[code]) introspect(ins, name);
          else throw ScriptError('UNKNOWN_OPCODE: ' + name + ' (0x' + code.toString(16) + ')', name, stepIndex);
      }
    }

    /* main loop */
    try {
      if (programError) throw programError;
      for (; pcIndex < program.length && failed === false; pcIndex++) {
        if (stepIndex >= maxSteps) { runError(ScriptError('STEP_LIMIT: exceeded ' + maxSteps + ' steps', 'STEP_LIMIT', stepIndex)); break; }
        var ins = program[pcIndex];
        var before = {
          step: stepIndex, pc: ins.pc, opcode: ins.opcode, source: ins.source,
          stack: cloneBytes(stack), altstack: cloneBytes(altstack),
          execDepth: execStack.length, executing: executing(),
          opCount: opCount, sigops: sigops, bytes: ins.bytes,
          note: '', phase: 'pre'
        };
        stepIndex++;
        try {
          doOp(ins);
        } catch (e) {
          runError(e.opcode ? e : ScriptError(e.scriptError || e.message, ins.opcode, stepIndex));
          break;
        }
        rawTrace.push(before);
        rawTrace.push({
          step: stepIndex - 1, pc: ins.pc, opcode: ins.opcode, source: ins.source,
          stack: cloneBytes(stack), altstack: cloneBytes(altstack),
          execDepth: execStack.length, executing: executing(),
          opCount: opCount, sigops: sigops, bytes: ins.bytes,
          note: '', phase: 'post'
        });
      }

      if (!failed) {
        if (execStack.length) throw ScriptError('UNBALANCED_CONDITIONAL: missing OP_ENDIF', 'OP_ENDIF', stepIndex);
        if (stack.length === 0) throw ScriptError('EMPTY_STACK: script left no result', 'VERIFY', stepIndex);
        if (stack.length !== 1) {
          throw ScriptError('CLEANSTACK: script left ' + stack.length + ' stack items instead of exactly one', 'VERIFY', stepIndex);
        }
        if (!isTruthy(stack[stack.length - 1])) {
          throw ScriptError('EVAL_FALSE: final stack top is false', 'VERIFY', stepIndex);
        }
        success = true;
      }
    } catch (e) {
      runError(e);
    }

    if (failed && !rawTrace.some(function (t) { return t.phase === 'error'; })) {
      runError(ScriptError(failReason || 'SCRIPT_FAILED', failOpcode, stepIndex));
    }

    var finalStack = stack.length ? cloneBytes(stack) : [];
    var result = {
      success: success,
      error: failed ? failReason : null,
      errorOpcode: failOpcode,
      finalStack: finalStack,
      finalStackHex: finalStack.map(bytesToHex),
      trace: rawTrace,
      steps: rawTrace.filter(function (t) { return t.phase === 'post'; }).length,
      opCount: opCount,
      sigops: sigops,
      maxStackDepth: rawTrace.reduce(function (m, t) { return Math.max(m, t.stack.length); }, 0),
      maxAltStackDepth: rawTrace.reduce(function (m, t) { return Math.max(m, t.altstack.length); }, 0),
      lockingScript: locking,
      unlockingScript: unlocking,
      stats: {
        locking: safeStats(locking),
        unlocking: safeStats(unlocking),
        combined: safeStats(concat(unlocking, locking))
      },
      tx: tx
    };
    return result;
  }

  /* Malformed caller input (non-integer values, bad hex, bad token
     shapes, strings where bytecode belongs) is reported as a structured
     script failure instead of escaping as a raw JS exception. */
  function execute(options) {
    try {
      return executeInner(options);
    } catch (e) {
      var msg = e && e.message ? e.message : String(e);
      return {
        success: false,
        error: 'TX_MODEL: ' + msg,
        errorOpcode: 'TX',
        finalStack: [], finalStackHex: [], trace: [], steps: 0,
        opCount: 0, sigops: 0, maxStackDepth: 0, maxAltStackDepth: 0,
        lockingScript: new Uint8Array(), unlockingScript: new Uint8Array(),
        stats: {
          locking: safeStats(new Uint8Array()),
          unlocking: safeStats(new Uint8Array()),
          combined: safeStats(new Uint8Array())
        },
        tx: null
      };
    }
  }

  function safeStats(bytes) {
    try {
      return OPC.scriptStats(bytes);
    } catch (e) {
      return { size: bytes.length, ops: 0, pushes: 0, sigops: 0, malformed: true };
    }
  }

  function verify(options) {
    return execute(options).success;
  }

  function compileAndRun(options) {
    var o = Object.assign({}, options);
    try {
      if (typeof o.lockingScript === 'string' && o.lockingScript.indexOf('OP_') === -1 && /^[0-9a-f\s]+$/i.test(o.lockingScript)) {
        o.lockingScript = OPC.hexToBytes(o.lockingScript);
      } else if (typeof o.lockingScript === 'string') {
        o.lockingScript = OPC.compileAsm(o.lockingScript);
      }
      if (typeof o.unlockingScript === 'string') o.unlockingScript = OPC.compileAsm(o.unlockingScript);
    } catch (e) {
      return {
        success: false, error: 'COMPILE: ' + (e && e.message ? e.message : 'invalid script source'),
        errorOpcode: null, finalStack: [], finalStackHex: [], trace: [], steps: 0,
        opCount: 0, sigops: 0, maxStackDepth: 0, maxAltStackDepth: 0,
        lockingScript: new Uint8Array(), unlockingScript: new Uint8Array(),
        stats: { locking: safeStats(new Uint8Array()), unlocking: safeStats(new Uint8Array()), combined: safeStats(new Uint8Array()) },
        tx: null
      };
    }
    return execute(o);
  }

  return {
    defaultTx: defaultTx,
    normalizeTx: normalizeTx,
    serializeTx: serializeTx,
    serializeTokenData: serializeTokenData,
    serializeTokenPrefix: serializeTokenPrefix,
    serializeTxOut: serializeTxOut,
    compactSizeBytes: compactSizeBytes,
    serializeSighashPreimage: serializeSighashPreimage,
    computeSighash: computeSighash,
    execute: execute,
    verify: verify,
    compileAndRun: compileAndRun,
    isTruthy: isTruthy,
    ScriptError: ScriptError
  };
});
