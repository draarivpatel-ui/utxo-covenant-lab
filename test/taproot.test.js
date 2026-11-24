'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const TAP = require('../src/taproot.js');
const C = require('../src/crypto.js');
const OPC = require('../src/opcodes.js');

const hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;

/* Independent oracle: recompute tagged hashes with Node's own SHA-256
   so these tests verify the pure-JS implementation against a second
   implementation, not against itself. */
function oracleTagged(tag, msg) {
  const t = nodeCrypto.createHash('sha256').update(Buffer.from(tag, 'utf8')).digest();
  return nodeCrypto.createHash('sha256')
    .update(Buffer.concat([t, t, Buffer.from(msg)])).digest('hex');
}

/* ---- BIP-341 wallet test vectors (subset of the official set) ---- */
const V = {
  keyOnly: {
    internal: 'd6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d',
    tweak: 'b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70',
    tweaked: '53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343',
    spk: '512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343'
  },
  single1: {
    internal: '187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27',
    script: '20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac',
    leafVersion: 192,
    leafHash: '5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21',
    tweak: 'cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001',
    tweaked: '147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3',
    spk: '5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3',
    control: 'c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27'
  },
  single2: {
    internal: '93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820',
    script: '20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac',
    leafVersion: 192,
    leafHash: 'c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b',
    tweak: '6af9e28dbf9d6aaf027696e2598a5b3d056f5fd2355a7fd5a37a0e5008132d30',
    tweaked: 'e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e',
    control: 'c093478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820'
  },
  two: {
    internal: 'ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592',
    scripts: ['20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac', '06424950333431'],
    versions: [192, 250],
    leafHashes: ['8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7',
      'f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a'],
    merkleRoot: '6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef',
    tweak: '9e0517edc8259bb3359255400b23ca9507f2a91cd1e4250ba068b4eafceba4a9',
    tweaked: '712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5',
    controls: [
      'c0ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a',
      'faee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf37865928ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7'
    ]
  },
  twoOdd: {
    internal: 'f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8',
    scripts: ['2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac', '07546170726f6f74'],
    versions: [192, 192],
    leafHashes: ['64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89',
      '2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb'],
    merkleRoot: 'ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc',
    tweaked: '77e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220',
    controls: [
      'c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd82cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb',
      'c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd864512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89'
    ]
  },
  nested3: {
    internal: 'e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f',
    scripts: ['2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac',
      '202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac',
      '207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac'],
    leafHashes: ['2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817',
      'ba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c',
      '9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf6'],
    merkleRoot: 'ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2',
    tweaked: '91b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605',
    controls: [
      'c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553',
      'c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817',
      'c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817'
    ]
  }
};

/* -------- tagged hash -------- */

test('taggedHash matches an independent SHA-256 oracle for all three tags', () => {
  const msg = h2b('00'.repeat(31) + 'ff');
  for (const tag of ['TapLeaf', 'TapBranch', 'TapTweak']) {
    assert.equal(hex(TAP.taggedHash(tag, msg)), oracleTagged(tag, msg), tag);
  }
});

test('taggedHash differs between tags and from a plain hash', () => {
  const msg = utf8('lab');
  const leaf = hex(TAP.taggedHash('TapLeaf', msg));
  const branch = hex(TAP.taggedHash('TapBranch', msg));
  const plain = hex(C.sha256(msg));
  assert.notEqual(leaf, branch);
  assert.notEqual(leaf, plain);
});

test('taggedHash is deterministic across calls', () => {
  const a = hex(TAP.taggedHash('TapTweak', utf8('x')));
  const b = hex(TAP.taggedHash('TapTweak', utf8('x')));
  assert.equal(a, b);
});

/* -------- compactSize -------- */

test('compactSize covers the 1, 3, 5 byte boundaries', () => {
  assert.deepEqual(Array.from(TAP.compactSize(0)), [0]);
  assert.deepEqual(Array.from(TAP.compactSize(0xfc)), [0xfc]);
  assert.deepEqual(Array.from(TAP.compactSize(0xfd)), [0xfd, 0xfd, 0]);
  assert.deepEqual(Array.from(TAP.compactSize(0xffff)), [0xfd, 0xff, 0xff]);
  assert.deepEqual(Array.from(TAP.compactSize(0x10000)), [0xfe, 0, 0, 1, 0]);
  assert.deepEqual(Array.from(TAP.compactSize(0xffffffff)), [0xfe, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => TAP.compactSize(0x100000000), /too large/);
  assert.throws(() => TAP.compactSize(-1), /non-negative/);
});

/* -------- TapLeaf / TapBranch -------- */

test('tapLeafHash matches BIP-341 vector 1', () => {
  const h = TAP.tapLeafHash(h2b(V.single1.script), V.single1.leafVersion);
  assert.equal(hex(h), V.single1.leafHash);
});

test('tapLeafHash matches BIP-341 vector 2', () => {
  const h = TAP.tapLeafHash(h2b(V.single2.script), V.single2.leafVersion);
  assert.equal(hex(h), V.single2.leafHash);
});

test('tapLeafHash defaults to the 0xc0 tapscript leaf version', () => {
  const h1 = TAP.tapLeafHash(h2b('51'));
  const h2 = TAP.tapLeafHash(h2b('51'), 0xc0);
  assert.equal(hex(h1), hex(h2));
});

test('tapLeafHash rejects odd or out-of-range leaf versions', () => {
  assert.throws(() => TAP.tapLeafHash(h2b('51'), 0xc1), /even byte/);
  assert.throws(() => TAP.tapLeafHash(h2b('51'), 0xff), /even byte/);
  assert.throws(() => TAP.tapLeafHash(h2b('51'), 0x100), /even byte/);
  assert.throws(() => TAP.tapLeafHash(h2b('51'), -2), /even byte/);
});

test('tapBranchHash commits children in lexicographic order', () => {
  const a = h2b(V.two.leafHashes[0]);
  const b = h2b(V.two.leafHashes[1]);
  assert.equal(hex(TAP.tapBranchHash(a, b)), V.two.merkleRoot);
  assert.equal(hex(TAP.tapBranchHash(b, a)), V.two.merkleRoot);
});

test('tapBranchHash requires 32-byte children', () => {
  assert.throws(() => TAP.tapBranchHash(h2b('00'), h2b('00'.repeat(32))), /32-byte/);
});

test('tapTweak without a tree hashes the key alone', () => {
  const t = TAP.tapTweak(h2b(V.keyOnly.internal), null);
  assert.equal(hex(t), V.keyOnly.tweak);
});

test('tapTweak with a tree commits the merkle root', () => {
  const t = TAP.tapTweak(h2b(V.single1.internal), h2b(V.single1.leafHash));
  assert.equal(hex(t), V.single1.tweak);
});

test('tapTweak requires a 32-byte internal key', () => {
  assert.throws(() => TAP.tapTweak(h2b('0102'), null), /32 bytes/);
});

/* -------- output key tweak -------- */

test('key-path-only tweak matches BIP-341 vector 0', () => {
  const v = TAP.tweakPubkey(h2b(V.keyOnly.internal), null);
  assert.equal(v.xHex, V.keyOnly.tweaked);
  assert.equal(hex(v.tweak), V.keyOnly.tweak);
  assert.ok(v.yParity === 0 || v.yParity === 1);
});

test('tweaked key drives the v1 scriptPubKey', () => {
  const v = TAP.tweakPubkey(h2b(V.keyOnly.internal), null);
  assert.equal(hex(TAP.scriptPubKey(v.x)), V.keyOnly.spk);
});

test('single-leaf tweak matches BIP-341 vector 1', () => {
  const v = TAP.tweakPubkey(h2b(V.single1.internal), h2b(V.single1.leafHash));
  assert.equal(v.xHex, V.single1.tweaked);
});

test('single-leaf tweak matches BIP-341 vector 2', () => {
  const v = TAP.tweakPubkey(h2b(V.single2.internal), h2b(V.single2.leafHash));
  assert.equal(v.xHex, V.single2.tweaked);
});

test('liftX rejects an x coordinate past the field order', () => {
  const tooBig = C.secp256k1.bigintToBytes(C.secp256k1.P, 32);
  assert.throws(() => C.secp256k1.liftX(tooBig), /out of range/);
});

/* -------- tree building -------- */

test('a single leaf is its own merkle root (BIP-341)', () => {
  const tree = TAP.buildTreeFromSpec({ script: V.single1.script, leafVersion: V.single1.leafVersion });
  assert.equal(tree.type, 'leaf');
  assert.equal(hex(tree.hash), V.single1.leafHash);
});

test('buildTreeFromSpec nested two-leaf tree matches vector 3', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.two.scripts[0], leafVersion: V.two.versions[0] },
    { script: V.two.scripts[1], leafVersion: V.two.versions[1] }
  ]);
  assert.equal(hex(tree.hash), V.two.merkleRoot);
  assert.equal(hex(tree.left.hash), V.two.leafHashes[0]);
  assert.equal(hex(tree.right.hash), V.two.leafHashes[1]);
});

test('buildTreeFromSpec nested three-leaf tree matches vector 5', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.nested3.scripts[0], leafVersion: 192 },
    [{ script: V.nested3.scripts[1], leafVersion: 192 },
     { script: V.nested3.scripts[2], leafVersion: 192 }]
  ]);
  assert.equal(hex(tree.hash), V.nested3.merkleRoot);
  assert.equal(hex(tree.left.hash), V.nested3.leafHashes[0]);
  assert.equal(hex(tree.right.hash), hex(TAP.tapBranchHash(h2b(V.nested3.leafHashes[1]), h2b(V.nested3.leafHashes[2]))));
});

test('buildTreeFromSpec rejects malformed nodes', () => {
  assert.throws(() => TAP.buildTreeFromSpec([{ script: '51' }]), /exactly 2/);
  assert.throws(() => TAP.buildTreeFromSpec([{ script: '51' }, { script: '51' }, { script: '51' }]), /exactly 2/);
  assert.throws(() => TAP.buildTreeFromSpec(42), /unsupported/);
  assert.equal(TAP.buildTreeFromSpec(null), null);
});

test('buildBalancedTree orders leaves left to right with indices', () => {
  const tree = TAP.buildBalancedTree([
    { script: h2b('51') }, { script: h2b('52') }, { script: h2b('53') }
  ]);
  const leaves = TAP.leavesOf(tree);
  assert.equal(leaves.length, 3);
  assert.deepEqual(leaves.map(l => l.index), [0, 1, 2]);
  assert.deepEqual(leaves.map(l => hex(l.script)), ['51', '52', '53']);
});

test('buildBalancedTree promotes an odd trailing node', () => {
  const tree = TAP.buildBalancedTree([
    { script: h2b('51') }, { script: h2b('52') }, { script: h2b('53') }
  ]);
  /* root = branch( branch(l0,l1), l2 ): leaf 2 has a 1-step proof. */
  const path = TAP.merklePath(tree, 2);
  assert.equal(path.length, 1);
  const path0 = TAP.merklePath(tree, 0);
  assert.equal(path0.length, 2);
});

test('buildBalancedTree requires at least one leaf', () => {
  assert.throws(() => TAP.buildBalancedTree([]), /at least one/);
});

test('four-leaf balanced tree has uniform depth 2 paths', () => {
  const tree = TAP.buildBalancedTree([51, 52, 53, 54].map(o => ({ script: h2b(o.toString(16)) })));
  for (let i = 0; i < 4; i++) {
    assert.equal(TAP.merklePath(tree, i).length, 2, 'leaf ' + i);
  }
});

test('five-leaf balanced tree proofs all verify', () => {
  const tree = TAP.buildBalancedTree([1, 2, 3, 4, 5].map(n => ({ script: h2b('4c01' + n.toString(16).padStart(2, '0')) })));
  TAP.leavesOf(tree).forEach((leaf, i) => {
    const path = TAP.merklePath(tree, i);
    assert.ok(TAP.verifyProof(leaf.hash, path, tree.hash), 'leaf ' + i);
  });
});

/* -------- merkle proofs -------- */

test('merklePath is ordered bottom-up for the control block', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.nested3.scripts[0], leafVersion: 192 },
    [{ script: V.nested3.scripts[1], leafVersion: 192 },
     { script: V.nested3.scripts[2], leafVersion: 192 }]
  ]);
  const path1 = TAP.merklePath(tree, 1);
  /* leaf 1 sits at depth 2: first sibling is leaf 2's hash, then leaf 0's. */
  assert.equal(path1.length, 2);
  assert.equal(hex(path1[0].hash), V.nested3.leafHashes[2]);
  assert.equal(hex(path1[1].hash), V.nested3.leafHashes[0]);
  assert.equal(path1[0].side, 'right');
  assert.equal(path1[1].side, 'left');
});

test('merklePath sides describe which side the sibling sits on', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.two.scripts[0], leafVersion: V.two.versions[0] },
    { script: V.two.scripts[1], leafVersion: V.two.versions[1] }
  ]);
  assert.equal(TAP.merklePath(tree, 0)[0].side, 'right');
  assert.equal(TAP.merklePath(tree, 1)[0].side, 'left');
});

test('merklePath rejects an out-of-range index', () => {
  const tree = TAP.buildBalancedTree([{ script: h2b('51') }]);
  assert.throws(() => TAP.merklePath(tree, 1), /out of range/);
  assert.throws(() => TAP.merklePath(tree, -1), /out of range/);
});

test('foldPath reconstructs the committed root for every leaf', () => {
  const tree = TAP.buildBalancedTree(['aa', 'bb', 'cc', 'dd', 'ee', 'ff'].map(h => ({ script: h2b(h) })));
  TAP.leavesOf(tree).forEach((leaf, i) => {
    assert.equal(hex(TAP.foldPath(leaf.hash, TAP.merklePath(tree, i))), hex(tree.hash));
  });
});

test('a corrupted sibling hash fails verification', () => {
  const tree = TAP.buildBalancedTree([{ script: h2b('51') }, { script: h2b('52') }, { script: h2b('53') }]);
  const leaf = TAP.leavesOf(tree)[0];
  const path = TAP.merklePath(tree, 0);
  const bad = path.map((s, i) => {
    if (i !== 0) return s;
    const copy = Uint8Array.from(s.hash); copy[5] ^= 0xff;
    return { hash: copy, side: s.side, type: s.type };
  });
  assert.equal(TAP.verifyProof(leaf.hash, bad, tree.hash), false);
});

test('a forged leaf fails verification', () => {
  const tree = TAP.buildBalancedTree([{ script: h2b('51') }, { script: h2b('52') }]);
  const fake = TAP.tapLeafHash(h2b('dead'), 0xc0);
  const path = TAP.merklePath(tree, 0);
  assert.equal(TAP.verifyProof(fake, path, tree.hash), false);
});

test('a proof from another tree fails against this root', () => {
  const a = TAP.buildBalancedTree([{ script: h2b('51') }, { script: h2b('52') }]);
  const b = TAP.buildBalancedTree([{ script: h2b('51') }, { script: h2b('53') }]);
  const path = TAP.merklePath(a, 0);
  assert.equal(TAP.verifyProof(TAP.leavesOf(a)[0].hash, path, b.hash), false);
});

/* -------- control blocks -------- */

test('control block for the single-leaf vector matches byte for byte', () => {
  const tree = TAP.buildTreeFromSpec({ script: V.single1.script, leafVersion: V.single1.leafVersion });
  const v = TAP.tweakPubkey(h2b(V.single1.internal), tree.hash);
  const cb = TAP.controlBlock(h2b(V.single1.internal), v.yParity, V.single1.leafVersion, TAP.merklePath(tree, 0));
  assert.equal(hex(cb), V.single1.control);
});

test('control blocks for both leaves of vector 3 match', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.two.scripts[0], leafVersion: V.two.versions[0] },
    { script: V.two.scripts[1], leafVersion: V.two.versions[1] }
  ]);
  const v = TAP.tweakPubkey(h2b(V.two.internal), tree.hash);
  const cb0 = TAP.controlBlock(h2b(V.two.internal), v.yParity, V.two.versions[0], TAP.merklePath(tree, 0));
  const cb1 = TAP.controlBlock(h2b(V.two.internal), v.yParity, V.two.versions[1], TAP.merklePath(tree, 1));
  assert.equal(hex(cb0), V.two.controls[0]);
  assert.equal(hex(cb1), V.two.controls[1]);
});

test('control block encodes odd output parity in the first byte', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.twoOdd.scripts[0], leafVersion: 192 },
    { script: V.twoOdd.scripts[1], leafVersion: 192 }
  ]);
  const v = TAP.tweakPubkey(h2b(V.twoOdd.internal), tree.hash);
  const cb = TAP.controlBlock(h2b(V.twoOdd.internal), v.yParity, 192, TAP.merklePath(tree, 0));
  assert.equal(hex(cb), V.twoOdd.controls[0]);
  assert.equal(cb[0] & 1, 1, 'parity bit set');
});

test('all three control blocks of the nested vector match', () => {
  const tree = TAP.buildTreeFromSpec([
    { script: V.nested3.scripts[0], leafVersion: 192 },
    [{ script: V.nested3.scripts[1], leafVersion: 192 },
     { script: V.nested3.scripts[2], leafVersion: 192 }]
  ]);
  const v = TAP.tweakPubkey(h2b(V.nested3.internal), tree.hash);
  for (let i = 0; i < 3; i++) {
    const cb = TAP.controlBlock(h2b(V.nested3.internal), v.yParity, 192, TAP.merklePath(tree, i));
    assert.equal(hex(cb), V.nested3.controls[i], 'control ' + i);
  }
});

test('parseControlBlock round-trips structure', () => {
  const cb = h2b(V.two.controls[0]);
  const p = TAP.parseControlBlock(cb);
  assert.equal(p.leafVersion, 192);
  assert.equal(p.internalKey.length, 32);
  assert.equal(p.path.length, 1);
  assert.equal(hex(p.path[0].hash), V.two.leafHashes[1]);
  assert.equal(p.m, 1);
});

test('parseControlBlock rejects bad lengths', () => {
  assert.throws(() => TAP.parseControlBlock(h2b('00'.repeat(32))), /33 \+ 32m/);
  assert.throws(() => TAP.parseControlBlock(h2b('00'.repeat(66))), /33 \+ 32m/);
});

test('verifyControlBlock confirms the official vector', () => {
  const r = TAP.verifyControlBlock(h2b(V.single1.control), h2b(V.single1.script), h2b(V.single1.tweaked));
  assert.equal(r.ok, true);
  assert.equal(r.merkleRootHex, V.single1.leafHash);
  assert.equal(r.tweakedXHex, V.single1.tweaked);
});

test('verifyControlBlock rejects a script not in the tree', () => {
  const r = TAP.verifyControlBlock(h2b(V.single1.control), h2b('51'), h2b(V.single1.tweaked));
  assert.equal(r.ok, false);
});

test('verifyControlBlock rejects the wrong output key', () => {
  const other = TAP.tweakPubkey(h2b(V.single2.internal), h2b(V.single2.leafHash));
  const r = TAP.verifyControlBlock(h2b(V.single1.control), h2b(V.single1.script), h2b(other.xHex));
  assert.equal(r.ok, false);
});

test('verifyControlBlock rejects a flipped parity bit', () => {
  const cb = Uint8Array.from(h2b(V.single1.control));
  cb[0] = cb[0] ^ 1;
  const r = TAP.verifyControlBlock(cb, h2b(V.single1.script), h2b(V.single1.tweaked));
  assert.equal(r.ok, false);
});

test('verifyControlBlock reports parse errors instead of throwing', () => {
  const r = TAP.verifyControlBlock(h2b('abcd'), h2b('51'), h2b(V.single1.tweaked));
  assert.equal(r.ok, false);
  assert.match(r.error, /33 \+ 32m/);
});

/* -------- layout -------- */

test('treeLayout places every node inside the unit square', () => {
  const tree = TAP.buildBalancedTree([1, 2, 3, 4, 5].map(n => ({ script: h2b('4c01' + n.toString(16).padStart(2, '0')) })));
  const layout = TAP.treeLayout(tree);
  layout.nodes.forEach((n, i) => {
    assert.ok(n.x >= 0 && n.x <= 1, 'x of node ' + i);
    assert.ok(n.y >= 0 && n.y <= 1, 'y of node ' + i);
  });
  assert.equal(layout.leaves, 5);
  assert.equal(layout.edges.length, layout.nodes.length - 1);
});

test('treeLayout edges connect parents to children', () => {
  const tree = TAP.buildBalancedTree([{ script: h2b('51') }, { script: h2b('52') }]);
  const layout = TAP.treeLayout(tree);
  assert.equal(layout.edges.length, 2);
  const kids = layout.edges.map(e => layout.nodes[e.to].node.type);
  assert.deepEqual(kids, ['leaf', 'leaf']);
});

test('a single-leaf tree layout is degenerate but valid', () => {
  const layout = TAP.treeLayout(TAP.buildBalancedTree([{ script: h2b('51') }]));
  assert.equal(layout.nodes.length, 1);
  assert.equal(layout.edges.length, 0);
});

/* -------- cmpBytes -------- */

test('cmpBytes orders byte arrays lexicographically', () => {
  assert.ok(TAP.cmpBytes(h2b('01'), h2b('02')) < 0);
  assert.ok(TAP.cmpBytes(h2b('02'), h2b('01')) > 0);
  assert.equal(TAP.cmpBytes(h2b('0102'), h2b('0102')), 0);
  assert.ok(TAP.cmpBytes(h2b('01'), h2b('0100')) < 0);
});

/* -------- integration with the assembler -------- */

test('real covenant scripts produce distinct tapleaf hashes', () => {
  const s1 = OPC.compileAsm('OP_DUP OP_HASH160 OP_1 OP_EQUALVERIFY OP_CHECKSIG');
  const s2 = OPC.compileAsm('OP_2 OP_CHECKSEQUENCEVERIFY OP_DROP OP_1');
  const h1 = hex(TAP.tapLeafHash(s1));
  const h2 = hex(TAP.tapLeafHash(s2));
  assert.notEqual(h1, h2);
  assert.equal(h1.length, 64);
});

test('scriptPubKey is OP_1 followed by a 32-byte push', () => {
  const spk = TAP.scriptPubKey(h2b(V.keyOnly.tweaked));
  assert.equal(spk[0], 0x51);
  assert.equal(spk[1], 0x20);
  assert.equal(spk.length, 34);
});

test('regression: tapTweak rejects malformed Merkle root lengths', () => {
  const key = h2b(V.keyOnly.internal);
  assert.throws(() => TAP.tapTweak(key, new Uint8Array(31)), /32-byte/);
  assert.throws(() => TAP.tapTweak(key, new Uint8Array(33)), /32-byte/);
});

test('regression: scriptPubKey rejects malformed witness program lengths', () => {
  assert.throws(() => TAP.scriptPubKey(new Uint8Array(31)), /32-byte/);
  assert.throws(() => TAP.scriptPubKey(new Uint8Array(33)), /32-byte/);
});
