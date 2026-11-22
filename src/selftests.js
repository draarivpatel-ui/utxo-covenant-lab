/*
 * utxo-covenant-lab / src/selftests.js
 * In-page self-test battery. Runs a fixed set of protocol checks inside
 * the browser tab so a judge can watch the primitives verify live:
 *
 *   - FIPS 180-4 SHA-256 and double-SHA256 vectors
 *   - BIP-341 tagged-hash, TapLeaf/TapBranch and output-key vectors
 *   - MAST Merkle inclusion proof acceptance and tamper detection
 *   - BIP-141 weight and vByte arithmetic
 *   - a full covenant VM spend plus a hostile replay rejection
 *   - audit bundle checksum determinism
 *
 * UMD: browser global UTXOSelfTests, Node CommonJS exports. Zero deps.
 */
(function (root, factory) {
  var deps = (typeof module === 'object' && module.exports) ? {
    C: require('./crypto.js'), OPC: require('./opcodes.js'),
    VM: require('./vm.js'), TAP: require('./taproot.js'),
    FEES: require('./fees.js'), AUD: require('./audit.js'),
    T: require('./templates.js')
  } : {
    C: root.UTXOCrypto, OPC: root.UTXOpcodes, VM: root.UTXOVM,
    TAP: root.UTXOTaproot, FEES: root.UTXOFees, AUD: root.UTXOAudit,
    T: root.UTXOTemplates
  };
  var api = factory(deps);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOSelfTests = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (D) {
  'use strict';

  var C = D.C, OPC = D.OPC, VM = D.VM, TAP = D.TAP, FEES = D.FEES, AUD = D.AUD, T = D.T;
  var hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;

  function check(name, fn) {
    try {
      var detail = fn();
      return { name: name, pass: true, detail: detail || 'ok' };
    } catch (e) {
      return { name: name, pass: false, detail: e && e.message ? e.message : String(e) };
    }
  }
  function eq(a, b, what) {
    if (a !== b) throw new Error((what || 'mismatch') + ': expected ' + b + ', got ' + a);
    return true;
  }

  /* The BIP-341 single-leaf vector: the published internal key, leaf
     script, expected leaf hash, tweak and tweaked output key. */
  var VEC = {
    internalKey: '187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27',
    leafScript: '20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac',
    leafVersion: 192,
    leafHash: '5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21',
    tweak: 'cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001',
    tweaked: '147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3',
    control: 'c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27'
  };

  function all() {
    var out = [];

    out.push(check('SHA-256 matches FIPS 180-4 ("abc")', function () {
      return eq(hex(C.sha256(utf8('abc'))),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256');
    }));

    out.push(check('SHA-256 of empty input', function () {
      return eq(hex(C.sha256(new Uint8Array())),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'sha256 empty');
    }));

    out.push(check('double SHA-256 (hash256) of 0x80', function () {
      var once = C.sha256(h2b('80'));
      return eq(hex(C.sha256d(h2b('80'))), hex(C.sha256(once)), 'sha256d != sha256(sha256())');
    }));

    out.push(check('BIP-341 tagged hash: TapLeaf differs from plain SHA-256', function () {
      var leaf = TAP.tapLeafHash(h2b(VEC.leafScript), VEC.leafVersion);
      var plain = C.sha256(h2b(VEC.leafScript));
      if (hex(leaf) === hex(plain)) throw new Error('tagged hash equals plain hash');
      return eq(hex(leaf), VEC.leafHash, 'tapleaf vector');
    }));

    out.push(check('TapBranch hash is order-insensitive (sorted children)', function () {
      var a = h2b('8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7');
      var b = h2b('f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a');
      return eq(hex(TAP.tapBranchHash(a, b)), hex(TAP.tapBranchHash(b, a)), 'branch order');
    }));

    out.push(check('BIP-341 tweak and tweaked output key vector', function () {
      var t = TAP.tweakPubkey(h2b(VEC.internalKey), h2b(VEC.leafHash));
      eq(hex(t.tweak), VEC.tweak, 'tweak');
      return eq(t.xHex, VEC.tweaked, 'tweaked key');
    }));

    out.push(check('Control block vector matches BIP-341 byte for byte', function () {
      var tree = TAP.buildTreeFromSpec({ script: VEC.leafScript, leafVersion: VEC.leafVersion });
      var v = TAP.tweakPubkey(h2b(VEC.internalKey), tree.hash);
      var cb = TAP.controlBlock(h2b(VEC.internalKey), v.yParity, VEC.leafVersion, TAP.merklePath(tree, 0));
      return eq(hex(cb), VEC.control, 'control block');
    }));

    out.push(check('MAST proof verifies and tampering is detected', function () {
      var tree = TAP.buildBalancedTree([
        { script: OPC.compileAsm('OP_1'), leafVersion: 0xc0 },
        { script: OPC.compileAsm('OP_2'), leafVersion: 0xc0 },
        { script: OPC.compileAsm('OP_3'), leafVersion: 0xc0 }
      ]);
      var path = TAP.merklePath(tree, 1);
      var leaf = TAP.leavesOf(tree)[1];
      if (!TAP.verifyProof(leaf.hash, path, tree.hash)) throw new Error('valid proof rejected');
      var bad = path.map(function (s, i) {
        if (i !== 0) return s;
        var copy = Uint8Array.from(s.hash); copy[0] ^= 1;
        return { hash: copy, side: s.side, type: s.type };
      });
      if (TAP.verifyProof(leaf.hash, bad, tree.hash)) throw new Error('tampered proof accepted');
      return 'proof ok, tamper rejected';
    }));

    out.push(check('BIP-141 weight: base counts 4x, witness counts 1x', function () {
      eq(FEES.weightOf(100, 40), 440, 'weight');
      eq(FEES.vbytesOf(441), 111, 'vbytes rounding');
      var unlocking = C.concat(Uint8Array.of(0x4c, 118), new Uint8Array(118));
      var r = FEES.analyzeSpend({ inputs: 1, outputs: 1,
        unlockingScript: unlocking, lockingScript: new Uint8Array(180), feeRateSatVb: 10 });
      var sw = r.profiles.filter(function (p) { return p.id === 'segwit-p2wsh'; })[0];
      var lg = r.profiles.filter(function (p) { return p.id === 'legacy-p2sh'; })[0];
      var key = r.profiles.filter(function (p) { return p.id === 'taproot-keypath'; })[0];
      if (!(sw.vbytes < lg.vbytes)) throw new Error('segwit not cheaper than legacy');
      if (!(key.vbytes < sw.vbytes)) throw new Error('key path not cheapest');
      return 'key ' + key.vbytes + ' < segwit ' + sw.vbytes + ' < legacy ' + lg.vbytes + ' vB';
    }));

    out.push(check('Covenant VM accepts the valid vault spend', function () {
      var t = T.getTemplate('vault');
      var r = VM.execute({ lockingScript: t.lockingScript,
        unlockingScript: t.unlockingScript, tx: t.tx });
      if (!r.success) throw new Error('vault spend rejected: ' + r.error);
      return r.steps + ' instructions';
    }));

    out.push(check('Covenant VM rejects a signature replay', function () {
      var t = T.getTemplate('vault');
      var fx = t.fixtures.filter(function (f) { return /replay/i.test(f.label); })[0];
      var r = VM.execute({ lockingScript: t.lockingScript,
        unlockingScript: fx.unlockingScript, tx: fx.tx });
      if (r.success === fx.expected && r.success === false) return 'replay rejected: ' + r.error.split(':')[0];
      throw new Error('replay attack was not rejected');
    }));

    out.push(check('Audit bundle checksum is deterministic and content-bound', function () {
      var t = T.getTemplate('vault');
      var r = VM.execute({ lockingScript: t.lockingScript,
        unlockingScript: t.unlockingScript, tx: t.tx });
      var b1 = AUD.buildAuditBundle({ templateId: 'vault', result: r });
      var b2 = AUD.buildAuditBundle({ templateId: 'vault', result: r });
      var b3 = AUD.buildAuditBundle({ templateId: 'amm', result: r });
      if (b1.checksum !== b2.checksum) throw new Error('same input, different checksum');
      if (b1.checksum === b3.checksum) throw new Error('different input, same checksum');
      return b1.checksum.slice(0, 16) + '...';
    }));

    return out;
  }

  function runAll() {
    var results = all();
    var passed = results.filter(function (r) { return r.pass; }).length;
    return {
      total: results.length,
      passed: passed,
      failed: results.length - passed,
      results: results
    };
  }

  return { runAll: runAll, all: all };
});
