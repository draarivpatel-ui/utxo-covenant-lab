/*
 * utxo-covenant-lab / src/fees.js
 * BIP-141 transaction weight engine. Computes stripped base bytes,
 * witness bytes, weight units (4x non-witness, 1x witness), virtual
 * bytes (ceil(weight / 4)) and fee in satoshis for equivalent spends of
 * one covenant across four locking profiles: legacy P2SH, SegWit
 * P2WSH, Taproot P2TR script path and Taproot P2TR key path.
 *
 * UMD: browser global UTXOFees, Node CommonJS exports. Zero deps.
 */
(function (root, factory) {
  var OPC = (typeof module === 'object' && module.exports) ? require('./opcodes.js') : root.UTXOpcodes;
  var C = (typeof module === 'object' && module.exports) ? require('./crypto.js') : root.UTXOCrypto;
  var api = factory(OPC, C);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOFees = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (OPC, C) {
  'use strict';

  var TX_VERSION_BYTES = 4;
  var TX_LOCKTIME_BYTES = 4;
  var SEGWIT_MARKER_FLAG = 2;      /* marker + flag, witness side */
  var OUTPOINT_BYTES = 36;         /* 32-byte txid + 4-byte vout */
  var SEQUENCE_BYTES = 4;
  var OUTPUT_VALUE_BYTES = 8;

  var P2SH_SPK = 23;               /* a914 <20> 87 */
  var P2WSH_SPK = 34;              /* 0020 <32> */
  var P2TR_SPK = 34;               /* 5120 <32> */
  var SCHNORR_SIG = 64;            /* key-path spend, SIGHASH_DEFAULT */

  function varintSize(n) {
    var v = Number(n);
    if (!Number.isInteger(v) || v < 0) throw new Error('varint needs a non-negative integer');
    if (v < 0xfd) return 1;
    if (v <= 0xffff) return 3;
    if (v <= 0xffffffff) return 5;
    return 9;
  }

  function varint(n) {
    var v = Number(n);
    if (!Number.isInteger(v) || v < 0) throw new Error('varint needs a non-negative integer');
    if (v < 0xfd) return Uint8Array.of(v);
    if (v <= 0xffff) return Uint8Array.of(0xfd, v & 0xff, (v >>> 8) & 0xff);
    if (v <= 0xffffffff) {
      return Uint8Array.of(0xfe, v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    }
    throw new Error('varint too large');
  }

  /* Length of a push op carrying `len` bytes inside a script:
     1-byte length up to 75, then PUSHDATA1/2/4. */
  function pushPrefixSize(len) {
    var n = Number(len);
    if (!Number.isInteger(n) || n < 0) throw new Error('push length needs a non-negative integer');
    if (n <= 75) return 1;
    if (n <= 0xff) return 2;
    if (n <= 0xffff) return 3;
    return 5;
  }

  /* Split a scriptSig/unlocking script into witness items. Every parsed
     instruction becomes one witness element: pushes carry their data,
     bare opcodes carry the single opcode byte (the SegWit rule that a
     witness stack holds only byte strings). A script too malformed to
     parse is priced as one blob item rather than rejected. */
  function witnessItems(script) {
    var b = C.toBytes(script || new Uint8Array());
    if (b.length === 0) return [];
    try {
      var parsed = OPC.parseBytecode(b);
      return parsed.map(function (ins) {
        if (ins.name === 'PUSH') return ins.data;
        if (ins.op === 0x00) return new Uint8Array();
        return b.slice(ins.pos, ins.pos + 1);
      });
    } catch (e) {
      return [b];
    }
  }

  function witnessStackBytes(items) {
    var total = varintSize(items.length);
    items.forEach(function (it) { total += varintSize(it.length) + it.length; });
    return total;
  }

  function nonNegativeFinite(v, label) {
    var n = Number(v);
    if (!Number.isInteger(n) || n < 0) throw new RangeError(label + ' needs a non-negative finite integer');
    return n;
  }
  function weightOf(baseBytes, witnessBytes) {
    return nonNegativeFinite(baseBytes, 'base bytes') * 4 + nonNegativeFinite(witnessBytes, 'witness bytes');
  }
  function vbytesOf(weight) {
    return Math.ceil(nonNegativeFinite(weight, 'weight') / 4);
  }
  function feeOf(vbytes, satPerVb) {
    var rate = Number(satPerVb);
    if (!Number.isFinite(rate) || rate < 0) throw new Error('fee rate must be a non-negative number');
    return Math.ceil(vbytes * rate);
  }

  /* One input's stripped (non-witness) size for a given scriptSig. */
  function inputBaseBytes(scriptSigLen) {
    return OUTPOINT_BYTES + varintSize(scriptSigLen) + scriptSigLen + SEQUENCE_BYTES;
  }

  /* Approximate item sizes for a profile without concrete scripts, so
     callers can price a profile before scripts exist. */
  function approxItems(profile) {
    if (profile === 'legacy-p2sh') return [];
    if (profile === 'taproot-keypath') return [new Uint8Array(SCHNORR_SIG)];
    return [];
  }

  /*
   * analyzeSpend(opts)
   *   inputs, outputs: integers >= 1 / >= 0 (outputs default 1)
   *   unlockingScript: scriptSig-equivalent bytes (witness items)
   *   lockingScript: the covenant / witness script bytes
   *   feeRateSatVb: fee rate in sat per vByte
   *   mastDepth: Merkle path length for the P2TR script-path control
   *              block (0 for a single-leaf tree)
   *   Returns per-profile {id, name, baseBytes, witnessBytes, totalBytes,
   *   weight, vbytes, feeSats, details} sorted by vbytes.
   */
  function analyzeSpend(opts) {
    var o = opts || {};
    function countField(value, fallback, minimum, label) {
      var raw = value === undefined ? fallback : value;
      var n = Number(raw);
      if (!Number.isFinite(n)) throw new RangeError(label + ' must be finite');
      return Math.max(minimum, Math.floor(n));
    }
    var inputs = countField(o.inputs, 1, 1, 'inputs');
    var outputs = countField(o.outputs, 1, 0, 'outputs');
    var unlocking = C.toBytes(o.unlockingScript || new Uint8Array());
    var locking = C.toBytes(o.lockingScript || new Uint8Array());
    var rate = o.feeRateSatVb === undefined ? 10 : Number(o.feeRateSatVb);
    var mastDepth = countField(o.mastDepth, 0, 0, 'mastDepth');

    var items = witnessItems(unlocking);
    var witnessStack = witnessStackBytes(items);

    var overhead = TX_VERSION_BYTES + TX_LOCKTIME_BYTES + varintSize(inputs) + varintSize(outputs);

    /* Output byte accounts: one output per profile priced at that
       profile's scriptPubKey size; extra outputs are priced as P2WSH
       (a neutral 34-byte scriptPubKey) in every profile. */
    function outputBytes(spk) {
      return OUTPUT_VALUE_BYTES + varintSize(spk) + spk;
    }
    function outputsBase(spkFirst) {
      if (outputs === 0) return 0;
      var n = outputBytes(spkFirst);
      for (var i = 1; i < outputs; i++) n += outputBytes(P2WSH_SPK);
      return n;
    }

    /* Legacy P2SH: the unlocking pushes plus the covenant script (the
       redeemScript) all live in the base-weight scriptSig. */
    var scriptSigLen = unlocking.length +
      pushPrefixSize(locking.length) + locking.length;
    var legacy = {
      id: 'legacy-p2sh',
      name: 'Legacy P2SH covenant',
      baseBytes: overhead + inputs * inputBaseBytes(scriptSigLen) + outputsBase(P2SH_SPK),
      witnessBytes: 0,
      detail: {
        scriptSig: scriptSigLen,
        witnessItems: 0,
        note: 'redeemScript (' + locking.length + ' B) is pushed inside scriptSig at 4x weight'
      }
    };

    /* SegWit P2WSH: empty scriptSig at base weight; the unlocking items
       plus the locking script become the witness stack at 1x weight. */
    var wshWitnessItems = items.length + 1; /* + witness script */
    var wshWitnessStack = witnessStackBytes(items.concat([locking]));
    var segwitWitness = inputs * wshWitnessStack + SEGWIT_MARKER_FLAG;
    var segwit = {
      id: 'segwit-p2wsh',
      name: 'SegWit v0 P2WSH',
      baseBytes: overhead + inputs * inputBaseBytes(0) + outputsBase(P2WSH_SPK),
      witnessBytes: segwitWitness,
      detail: {
        scriptSig: 0,
        witnessItems: wshWitnessItems,
        witnessStackBytes: witnessStack,
        note: 'witness holds ' + wshWitnessItems + ' items incl. the ' + locking.length + ' B witness script'
      }
    };

    /* Taproot P2TR script path: witness = unlocking items + the leaf
       script + a control block of 33 + 32*mastDepth bytes. */
    var controlBlockBytes = 33 + 32 * mastDepth;
    var trItems = items.length + 2; /* + leaf script + control block */
    var trWitnessStack = witnessStackBytes(items.concat([locking, new Uint8Array(controlBlockBytes)]));
    var trWitness = inputs * trWitnessStack + SEGWIT_MARKER_FLAG;
    var trScript = {
      id: 'taproot-scriptpath',
      name: 'Taproot P2TR script path',
      baseBytes: overhead + inputs * inputBaseBytes(0) + outputsBase(P2TR_SPK),
      witnessBytes: trWitness,
      detail: {
        scriptSig: 0,
        witnessItems: trItems,
        controlBlock: controlBlockBytes,
        mastDepth: mastDepth,
        note: 'control block ' + controlBlockBytes + ' B (depth ' + mastDepth + ') + ' + locking.length + ' B leaf script'
      }
    };

    /* Taproot P2TR key path: one Schnorr signature in the witness. */
    var keyItems = 1;
    var keyWitness = inputs * (varintSize(keyItems) + varintSize(SCHNORR_SIG) + SCHNORR_SIG) + SEGWIT_MARKER_FLAG;
    var trKey = {
      id: 'taproot-keypath',
      name: 'Taproot P2TR key path',
      baseBytes: overhead + inputs * inputBaseBytes(0) + outputsBase(P2TR_SPK),
      witnessBytes: keyWitness,
      detail: {
        scriptSig: 0,
        witnessItems: keyItems,
        note: 'single ' + SCHNORR_SIG + ' B signature; the MAST stays hidden'
      }
    };

    var profiles = [legacy, segwit, trScript, trKey].map(function (p) {
      p.totalBytes = p.baseBytes + p.witnessBytes;
      p.weight = weightOf(p.baseBytes, p.witnessBytes);
      p.vbytes = vbytesOf(p.weight);
      p.feeSats = feeOf(p.vbytes, rate);
      return p;
    });

    return {
      inputs: inputs, outputs: outputs, feeRateSatVb: rate,
      mastDepth: mastDepth,
      witnessItemCount: items.length,
      unlockingBytes: unlocking.length, lockingBytes: locking.length,
      profiles: profiles,
      cheapest: profiles.reduce(function (a, b) { return b.vbytes < a.vbytes ? b : a; }, profiles[0]),
      priciest: profiles.reduce(function (a, b) { return b.vbytes > a.vbytes ? b : a; }, profiles[0])
    };
  }

  /* Relative weight discount of a segwit spend vs its legacy equivalent
     for the same payload: useful headline stat for judges. */
  function savingsVs(a, b) {
    if (!a || !b || !a.vbytes) return null;
    var saved = a.vbytes - b.vbytes;
    return {
      vbytesSaved: saved,
      pct: Math.round((saved / a.vbytes) * 1000) / 10
    };
  }

  return {
    TX_VERSION_BYTES: TX_VERSION_BYTES, TX_LOCKTIME_BYTES: TX_LOCKTIME_BYTES,
    SEGWIT_MARKER_FLAG: SEGWIT_MARKER_FLAG, OUTPOINT_BYTES: OUTPOINT_BYTES,
    SEQUENCE_BYTES: SEQUENCE_BYTES, OUTPUT_VALUE_BYTES: OUTPUT_VALUE_BYTES,
    P2SH_SPK: P2SH_SPK, P2WSH_SPK: P2WSH_SPK, P2TR_SPK: P2TR_SPK,
    SCHNORR_SIG: SCHNORR_SIG,
    varintSize: varintSize, varint: varint, pushPrefixSize: pushPrefixSize,
    witnessItems: witnessItems, witnessStackBytes: witnessStackBytes,
    inputBaseBytes: inputBaseBytes, approxItems: approxItems,
    weightOf: weightOf, vbytesOf: vbytesOf, feeOf: feeOf,
    analyzeSpend: analyzeSpend, savingsVs: savingsVs
  };
});
