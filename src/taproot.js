/*
 * utxo-covenant-lab / src/taproot.js
 * BIP-341 Taproot building blocks in pure JavaScript: tagged hashes,
 * TapLeaf / TapBranch Merkelized Alternative Script Tree construction,
 * Merkle inclusion proofs, control block assembly and verification, and
 * the x-only output key tweak Q = P + hash(P || m) * G.
 *
 * UMD: browser global UTXOTaproot, Node CommonJS exports. Zero deps.
 */
(function (root, factory) {
  var C = (typeof module === 'object' && module.exports) ? require('./crypto.js') : root.UTXOCrypto;
  var api = factory(C);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOTaproot = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (C) {
  'use strict';

  var hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes, concat = C.concat;
  var secp = C.secp256k1;

  var TAPROOT_LEAF_VERSION = 0xc0;
  var TAPBRANCH_TAG = 'TapBranch';
  var TAPLEAF_TAG = 'TapLeaf';
  var TAPTWEAK_TAG = 'TapTweak';

  /* BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg). The
     tag digest is computed once per tag, matching every production
     implementation's cached-tag optimisation. */
  var tagCache = {};
  function taggedHash(tag, msg) {
    if (!tagCache[tag]) tagCache[tag] = C.sha256(utf8(tag));
    return C.sha256(concat(tagCache[tag], tagCache[tag], C.toBytes(msg)));
  }

  function compactSize(n) {
    var v = Number(n);
    if (!Number.isInteger(v) || v < 0) throw new Error('compactSize needs a non-negative integer');
    if (v < 0xfd) return Uint8Array.of(v);
    if (v <= 0xffff) return Uint8Array.of(0xfd, v & 0xff, (v >>> 8) & 0xff);
    if (v <= 0xffffffff) {
      return Uint8Array.of(0xfe, v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    }
    throw new Error('compactSize too large: ' + v);
  }

  /* tapleaf_hash = taggedHash('TapLeaf', version || compactSize(len) || script) */
  function tapLeafHash(script, leafVersion) {
    var s = C.toBytes(script);
    var v = leafVersion === undefined || leafVersion === null ? TAPROOT_LEAF_VERSION : Number(leafVersion);
    if (!Number.isInteger(v) || v < 0 || v > 0xfe || (v & 1) !== 0) {
      throw new Error('leaf version must be an even byte: ' + v);
    }
    return taggedHash(TAPLEAF_TAG, concat(Uint8Array.of(v), compactSize(s.length), s));
  }

  function cmpBytes(a, b) {
    var n = Math.min(a.length, b.length);
    for (var i = 0; i < n; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  }

  /* tapbranch_hash = taggedHash('TapBranch', a || b) with the two child
     hashes committed in lexicographic order (BIP-341 ordering rule: the
     lower hash is always placed first, so the tree is order-agnostic). */
  function tapBranchHash(a, b) {
    var ha = C.toBytes(a), hb = C.toBytes(b);
    if (ha.length !== 32 || hb.length !== 32) throw new Error('branch children must be 32-byte hashes');
    return cmpBytes(ha, hb) <= 0 ? taggedHash(TAPBRANCH_TAG, concat(ha, hb))
      : taggedHash(TAPBRANCH_TAG, concat(hb, ha));
  }

  /* t = taggedHash('TapTweak', P || m). With no script tree the tweak
     hashes the 32-byte internal key alone. */
  function tapTweak(internalKeyX, merkleRoot) {
    var p = C.toBytes(internalKeyX);
    if (p.length !== 32) throw new Error('internal key must be 32 bytes (x-only)');
    var msg = p;
    if (merkleRoot !== null && merkleRoot !== undefined) {
      var rootBytes = C.toBytes(merkleRoot);
      if (rootBytes.length !== 32) throw new Error('merkle root must be a 32-byte hash');
      msg = concat(p, rootBytes);
    }
    return taggedHash(TAPTWEAK_TAG, msg);
  }

  /* ---- tree structures ---- */
  /* Leaf: {type:'leaf', hash, script, leafVersion, index}
     Branch: {type:'branch', hash, left, right, depth}
     `index` is the leaf's position in left-to-right traversal order and
     `depth` is 0 at the root, increasing downward. */

  function finalizeTree(tree) {
    var ref = { i: 0 };
    (function walk(n, d) {
      n.depth = d;
      if (n.type === 'branch') { walk(n.left, d + 1); walk(n.right, d + 1); }
      else n.index = ref.i++;
    })(tree, 0);
    return tree;
  }

  function specNode(spec) {
    if (spec === null || spec === undefined) return null;
    if (Array.isArray(spec)) {
      if (spec.length !== 2) throw new Error('a MAST branch needs exactly 2 children');
      var left = specNode(spec[0]);
      var right = specNode(spec[1]);
      if (!left || !right) throw new Error('a MAST branch needs two non-empty children');
      return { type: 'branch', hash: tapBranchHash(left.hash, right.hash), left: left, right: right };
    }
    if (typeof spec === 'object' && spec.script !== undefined) {
      var script = typeof spec.script === 'string' ? h2b(spec.script) : C.toBytes(spec.script);
      var version = spec.leafVersion === undefined ? TAPROOT_LEAF_VERSION : spec.leafVersion;
      return { type: 'leaf', hash: tapLeafHash(script, version),
        script: script, leafVersion: version };
    }
    throw new Error('unsupported scriptTree node');
  }

  /* Build from the BIP-341 JSON tree encoding: a leaf object
     {script, leafVersion} or a 2-element array [left, right]. A single
     leaf's hash is itself the Merkle root, matching the BIP-341 rule. */
  function buildTreeFromSpec(spec) {
    var t = specNode(spec);
    return t ? finalizeTree(t) : null;
  }

  /* Depth-first leaf ordering used for proof indices. */
  function leavesOf(tree) {
    var out = [];
    (function walk(n) {
      if (!n) return;
      if (n.type === 'leaf') out.push(n);
      else { walk(n.left); walk(n.right); }
    })(tree);
    return out;
  }

  /* Balanced pairing for the studio tree: adjacent nodes pair each level
     and an odd trailing node is promoted unchanged to the next level.
     BIP-341 permits any tree shape; promotion keeps short paths short
     (a promoted leaf ends up one level closer to the root). */
  function buildBalancedTree(leafSpecs) {
    if (!leafSpecs || leafSpecs.length === 0) throw new Error('a MAST needs at least one leaf');
    var level = leafSpecs.map(function (s) {
      if (typeof s === 'object' && s !== null && s.type === 'leaf') return s;
      var script = typeof s === 'string' ? h2b(s) : C.toBytes(s.script);
      var version = (typeof s === 'object' && s !== null && s.leafVersion !== undefined)
        ? s.leafVersion : TAPROOT_LEAF_VERSION;
      return { type: 'leaf', hash: tapLeafHash(script, version), script: script, leafVersion: version };
    });
    if (level.length === 1) return finalizeTree(level[0]);
    while (level.length > 1) {
      var next = [];
      for (var i = 0; i + 1 < level.length; i += 2) {
        var l = level[i], r = level[i + 1];
        next.push({ type: 'branch', hash: tapBranchHash(l.hash, r.hash), left: l, right: r });
      }
      if (level.length % 2 === 1) next.push(level[level.length - 1]);
      level = next;
    }
    return finalizeTree(level[0]);
  }

  /* Merkle inclusion path for one leaf: sibling hashes ordered from the
     leaf's own level up to the root (the control block's bottom-up
     order), each tagged with which side the sibling sits. */
  function merklePath(tree, leafIndex) {
    var leaves = leavesOf(tree);
    if (leafIndex < 0 || leafIndex >= leaves.length) {
      throw new Error('leaf index ' + leafIndex + ' out of range for ' + leaves.length + ' leaves');
    }
    var descent = [];
    (function walk(node) {
      if (node.type === 'leaf') return;
      var leftLeaves = leavesOf(node.left);
      var goLeft = leftLeaves.indexOf(leaves[leafIndex]) !== -1;
      var sibling = goLeft ? node.right : node.left;
      descent.push({ hash: sibling.hash, side: goLeft ? 'right' : 'left', type: sibling.type });
      walk(goLeft ? node.left : node.right);
    })(tree);
    return descent.reverse();
  }

  /* Recompute a candidate root from a leaf hash and an inclusion path.
     Child order inside each TapBranch hash is sorted, so direction data
     is advisory for the display only, never for the commitment. */
  function foldPath(leafHash, path) {
    var acc = C.toBytes(leafHash);
    path.forEach(function (step) { acc = tapBranchHash(acc, step.hash); });
    return acc;
  }

  function verifyProof(leafHash, path, expectedRoot) {
    return hex(foldPath(leafHash, path)) === hex(C.toBytes(expectedRoot));
  }

  /* ---- output key tweak ---- */

  /* Q = P + int(t)G where t = hashTapTweak(P || m), reduced mod n.
     Returns the x-only output key plus the parity bit that BIP-341
     commits to inside every control block. */
  function tweakPubkey(internalKeyX, merkleRoot) {
    var p = secp.liftX(C.toBytes(internalKeyX));
    var t = C.secp256k1.bytesToBigint(tapTweak(internalKeyX, merkleRoot), false);
    if (t >= secp.N) throw new Error('tweak out of range (cryptographically unreachable)');
    var q = secp.pointAffine(secp.pointAdd(p, secp.scalarMul(t, secp.G)));
    if (!q) throw new Error('tweaked key is the point at infinity');
    return {
      x: secp.bigintToBytes(q.x, 32),
      yParity: Number(q.y & 1n),
      xHex: hex(secp.bigintToBytes(q.x, 32)),
      tweak: tapTweak(internalKeyX, merkleRoot),
      tweakHex: hex(tapTweak(internalKeyX, merkleRoot))
    };
  }

  /* SegWit v1 scriptPubKey: OP_1 <32-byte output key>. */
  function scriptPubKey(outputKeyX) {
    var key = C.toBytes(outputKeyX);
    if (key.length !== 32) throw new Error('output key must be a 32-byte x-only witness program');
    return concat(Uint8Array.of(0x51, 0x20), key);
  }

  /* ---- control blocks ---- */

  /* c = (leafVersion & 0xfe | parity) || internalKey || path hashes
     bottom-up. Total length is 33 + 32m bytes. */
  function controlBlock(internalKeyX, outputKeyParity, leafVersion, path) {
    var first = (Number(leafVersion) & 0xfe) | (outputKeyParity & 1);
    var parts = [Uint8Array.of(first), C.toBytes(internalKeyX)];
    (path || []).forEach(function (step) { parts.push(C.toBytes(step.hash)); });
    return concat.apply(null, parts);
  }

  function parseControlBlock(cb) {
    var c = C.toBytes(cb);
    if (c.length < 33 || (c.length - 33) % 32 !== 0) {
      throw new Error('control block length must be 33 + 32m bytes');
    }
    var path = [];
    for (var i = 33; i < c.length; i += 32) path.push({ hash: c.slice(i, i + 32), side: null, type: 'hash' });
    return {
      leafVersion: c[0] & 0xfe,
      outputKeyParity: c[0] & 1,
      internalKey: c.slice(1, 33),
      path: path,
      m: (c.length - 33) / 32
    };
  }

  /* Full BIP-341 script-path verification against the witness program:
     hash the revealed script at the control block's leaf version, fold
     the Merkle path, tweak the internal key by the resulting root, and
     require both the x coordinate and the parity bit to match. */
  function verifyControlBlock(controlBlockBytes, script, outputKeyX) {
    try {
      var cb = parseControlBlock(controlBlockBytes);
      var leafHash = tapLeafHash(C.toBytes(script), cb.leafVersion);
      var root = foldPath(leafHash, cb.path);
      var tweaked = tweakPubkey(cb.internalKey, root);
      var ok = tweaked.xHex === hex(C.toBytes(outputKeyX)) && tweaked.yParity === cb.outputKeyParity;
      return {
        ok: ok, leafHash: leafHash, merkleRoot: root, merkleRootHex: hex(root),
        tweakedXHex: tweaked.xHex, tweakedParity: tweaked.yParity,
        leafVersion: cb.leafVersion, internalKeyHex: hex(cb.internalKey)
      };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }

  /* Node and edge lists for a top-down rendering: leaves spread evenly
     across the bottom row, branches sit at the midpoint of their
     children. Depth 0 is the root row. */
  function treeLayout(tree) {
    var nodes = [], edges = [];
    var leaves = leavesOf(tree);
    var maxDepth = 0;
    (function measure(n) {
      if (n.depth > maxDepth) maxDepth = n.depth;
      if (n.type === 'branch') { measure(n.left); measure(n.right); }
    })(tree);
    (function place(n) {
      var myIndex = nodes.length;
      var x;
      if (n.type === 'leaf') x = (n.index + 0.5) / leaves.length;
      else {
        var ll = leavesOf(n.left), rr = leavesOf(n.right);
        x = ((ll[ll.length - 1].index + 0.5) / leaves.length +
             (rr[0].index + 0.5) / leaves.length) / 2;
      }
      nodes.push({ node: n, x: x, y: maxDepth === 0 ? 0.5 : n.depth / maxDepth });
      if (n.type === 'branch') {
        var leftIndex = nodes.length;
        place(n.left);
        edges.push({ from: myIndex, to: leftIndex });
        var rightIndex = nodes.length;
        place(n.right);
        edges.push({ from: myIndex, to: rightIndex });
      }
    })(tree);
    return { nodes: nodes, edges: edges, leaves: leaves.length, depth: maxDepth };
  }

  return {
    TAPROOT_LEAF_VERSION: TAPROOT_LEAF_VERSION,
    taggedHash: taggedHash, compactSize: compactSize,
    tapLeafHash: tapLeafHash, tapBranchHash: tapBranchHash, tapTweak: tapTweak,
    buildTreeFromSpec: buildTreeFromSpec, buildBalancedTree: buildBalancedTree,
    leavesOf: leavesOf, merklePath: merklePath, foldPath: foldPath,
    verifyProof: verifyProof, tweakPubkey: tweakPubkey,
    scriptPubKey: scriptPubKey, controlBlock: controlBlock,
    parseControlBlock: parseControlBlock, verifyControlBlock: verifyControlBlock,
    treeLayout: treeLayout, cmpBytes: cmpBytes
  };
});
