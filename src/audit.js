/*
 * utxo-covenant-lab / src/audit.js
 * Deterministic audit tooling for the debugger workbench:
 *
 *  - canonical JSON serialisation (sorted keys, explicit BigInt and
 *    Uint8Array encodings) so a bundle checksum is stable across runs,
 *    browsers and platforms,
 *  - a pure-JS SHA-256 checksum over that canonical form,
 *  - step-history helpers for the debugger (step back / forward /
 *    breakpoint navigation over the recorded VM trace),
 *  - compact URL-hash bookmark encode/decode for sharing a workbench
 *    state.
 *
 * UMD: browser global UTXOAudit, Node CommonJS exports. Zero deps.
 */
(function (root, factory) {
  var C = (typeof module === 'object' && module.exports) ? require('./crypto.js') : root.UTXOCrypto;
  var api = factory(C);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOAudit = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (C) {
  'use strict';

  var hex = C.bytesToHex, utf8 = C.utf8ToBytes;

  /* Canonical JSON: object keys sorted lexicographically at every
     depth; BigInt becomes {"#bigint":"<decimal>"}; Uint8Array becomes
     {"#hex":"<hex>"}; undefined map values are dropped. Two bundles with
     identical content stringify identically, which is what makes the
     checksum meaningful for audit comparison. */
  function canonicalize(value) {
    if (value === null) return 'null';
    var t = typeof value;
    if (t === 'bigint') return '{"#bigint":"' + value.toString() + '"}';
    if (t === 'number') {
      if (!Number.isFinite(value)) throw new Error('non-finite number is not serialisable');
      return JSON.stringify(value);
    }
    if (t === 'string') return JSON.stringify(value);
    if (t === 'boolean') return value ? 'true' : 'false';
    if (value instanceof Uint8Array) return '{"#hex":"' + hex(value) + '"}';
    if (Array.isArray(value)) {
      return '[' + value.map(canonicalize).join(',') + ']';
    }
    if (t === 'object') {
      var keys = Object.keys(value).filter(function (k) { return value[k] !== undefined; }).sort();
      return '{' + keys.map(function (k) {
        return JSON.stringify(k) + ':' + canonicalize(value[k]);
      }).join(',') + '}';
    }
    throw new Error('unserialisable value of type ' + t);
  }

  function checksumOf(payload) {
    return hex(C.sha256(utf8(canonicalize(payload))));
  }

  /* Build the deterministic audit bundle for one spend evaluation.
     Every byte field is stored as hex so the exported file is plain
     text and fully self-describing. */
  function buildAuditBundle(o) {
    var result = o.result || {};
    var trace = result.trace || [];
    var posts = trace.filter(function (t) { return t.phase === 'post'; });
    var errors = trace.filter(function (t) { return t.phase === 'error'; });
    var payload = {
      format: 'utxo-covenant-lab-audit-v1',
      template: o.templateId || null,
      lockingScriptHex: o.lockingHex || (result.lockingScript ? hex(result.lockingScript) : ''),
      unlockingScriptHex: o.unlockingHex || (result.unlockingScript ? hex(result.unlockingScript) : ''),
      verdict: {
        success: !!result.success,
        error: result.error || null,
        errorOpcode: result.errorOpcode || null,
        steps: result.steps || 0,
        opCount: result.opCount || 0,
        sigops: result.sigops || 0,
        maxStackDepth: result.maxStackDepth || 0
      },
      transaction: o.txSpec || null,
      traceDigest: {
        postStates: posts.length,
        errorStates: errors.length,
        /* A chain commitment: each state is folded in order so a swap or
           drop inside the trace changes the digest. */
        chain: traceChainDigest(trace)
      },
      analysis: o.analysis || null
    };
    return {
      payload: payload,
      checksum: checksumOf(payload),
      json: canonicalize(payload)
    };
  }

  /* Fold each trace state into one SHA-256 chain:
     d0 = sha256('utxo-trace'), d_i = sha256(d_{i-1} || canonical(state)). */
  function traceChainDigest(trace) {
    var acc = C.sha256(utf8('utxo-covenant-lab-trace'));
    (trace || []).forEach(function (state) {
      acc = C.sha256(C.concat(acc, utf8(canonicalize(state))));
    });
    return hex(acc);
  }

  function exportFileName(templateId, checksum) {
    var tpl = String(templateId || 'lab').replace(/[^a-z0-9_-]+/gi, '-');
    return 'utxo-covenant-lab-audit-' + tpl + '-' + String(checksum).slice(0, 12) + '.json';
  }

  /* A plain-text hex witness/script report, for judges who want the raw
     bytes next to the checksum. */
  function hexReport(bundle) {
    var p = bundle.payload || bundle;
    var lines = [
      'UTXO Covenant Lab audit report',
      'format: ' + (p.format || 'utxo-covenant-lab-audit-v1'),
      'template: ' + (p.template || 'custom'),
      'verdict: ' + (p.verdict && p.verdict.success ? 'accepted' : 'rejected' +
        (p.verdict && p.verdict.error ? ' (' + p.verdict.error + ')' : '')),
      'locking script (' + ((p.lockingScriptHex || '').length / 2) + ' bytes):',
      '  ' + (p.lockingScriptHex || '(empty)'),
      'unlocking witness (' + ((p.unlockingScriptHex || '').length / 2) + ' bytes):',
      '  ' + (p.unlockingScriptHex || '(empty)'),
      'trace chain digest: ' + (p.traceDigest ? p.traceDigest.chain : ''),
      'bundle sha256: ' + (bundle.checksum || checksumOf(p))
    ];
    return lines.join('\n');
  }

  /* ---- debugger history helpers ---- */

  /* The post/error phase rows are the navigable instruction history. */
  function debugPosts(trace) {
    return (trace || []).filter(function (t) { return t.phase === 'post' || t.phase === 'error'; });
  }

  function clampIndex(i, posts) {
    if (!posts || posts.length === 0) return -1;
    return Math.max(0, Math.min(posts.length - 1, Number(i) || 0));
  }

  /* Step the viewer by `delta` (+1 forward, -1 back). Returns the new
     index, or the current one when the move would leave the range. */
  function stepBy(current, delta, posts) {
    if (!posts || posts.length === 0) return -1;
    var cur = clampIndex(current, posts);
    var next = cur + delta;
    if (next < 0 || next >= posts.length) return cur;
    return next;
  }

  /* Breakpoints are a set of post-phase indices. Toggling returns a new
     Set so the UI can diff cheaply. */
  function toggleBreakpoint(set, index) {
    var next = new Set(set || []);
    if (next.has(index)) next.delete(index);
    else next.add(index);
    return next;
  }

  /* Find the next breakpointed index strictly after `from` in `dir`
     (+1 / -1). Wraps to the far end so "run to breakpoint" always lands
     somewhere when breakpoints exist. */
  function nextBreakpoint(set, from, dir, posts) {
    if (!set || set.size === 0 || !posts || posts.length === 0) return -1;
    var n = posts.length;
    var start = clampIndex(from, posts);
    for (var i = 1; i <= n; i++) {
      var cand = ((start + dir * i) % n + n) % n;
      if (set.has(cand)) return cand;
    }
    return -1;
  }

  /* ---- URL-hash bookmarks ---- */

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  function base64urlEncode(bytes) {
    var out = '', i;
    for (i = 0; i + 2 < bytes.length; i += 3) {
      var v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(v >>> 18) & 63] + B64[(v >>> 12) & 63] + B64[(v >>> 6) & 63] + B64[v & 63];
    }
    var rem = bytes.length - i;
    if (rem === 1) {
      var v1 = bytes[i] << 16;
      out += B64[(v1 >>> 18) & 63] + B64[(v1 >>> 12) & 63];
    } else if (rem === 2) {
      var v2 = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64[(v2 >>> 18) & 63] + B64[(v2 >>> 12) & 63] + B64[(v2 >>> 6) & 63];
    }
    return out;
  }
  function base64urlDecode(str) {
    var vals = [], acc = 0, bits = 0;
    for (var i = 0; i < str.length; i++) {
      var d = B64.indexOf(str[i]);
      if (d === -1) throw new Error('invalid bookmark character');
      acc = (acc << 6) | d; bits += 6;
      if (bits >= 8) { bits -= 8; vals.push((acc >>> bits) & 0xff); }
    }
    return Uint8Array.from(vals);
  }

  function utf8Decode(bytes) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
    var s = '', i = 0;
    while (i < bytes.length) {
      var c = bytes[i];
      if (c < 0x80) { s += String.fromCharCode(c); i += 1; }
      else if (c < 0xe0) { s += String.fromCharCode(((c & 31) << 6) | (bytes[i + 1] & 63)); i += 2; }
      else { s += String.fromCharCode(((c & 15) << 12) | ((bytes[i + 1] & 63) << 6) | (bytes[i + 2] & 63)); i += 3; }
    }
    return s;
  }

  /* Compact bookmark: '#lab=' + base64url(JSON). Encoding is
     deterministic; decoding validates the marker and JSON. */
  function encodeBookmark(state) {
    return '#lab=' + base64urlEncode(utf8(JSON.stringify(state)));
  }
  function decodeBookmark(hash) {
    var h = String(hash || '');
    if (h.indexOf('#lab=') !== 0 || h.length > 262144) return null;
    try {
      var obj = JSON.parse(utf8Decode(base64urlDecode(h.slice(5))));
      return obj && typeof obj === 'object' ? obj : null;
    } catch (e) {
      return null;
    }
  }

  return {
    canonicalize: canonicalize, checksumOf: checksumOf,
    buildAuditBundle: buildAuditBundle, traceChainDigest: traceChainDigest,
    exportFileName: exportFileName, hexReport: hexReport,
    debugPosts: debugPosts, clampIndex: clampIndex, stepBy: stepBy,
    toggleBreakpoint: toggleBreakpoint, nextBreakpoint: nextBreakpoint,
    base64urlEncode: base64urlEncode, base64urlDecode: base64urlDecode,
    encodeBookmark: encodeBookmark, decodeBookmark: decodeBookmark
  };
});
