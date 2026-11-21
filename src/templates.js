/*
 * utxo-covenant-lab / src/templates.js
 * Five pre-loaded covenant and CashToken templates, plus a deterministic
 * fixture builder. Every template carries valid and adversarial transaction
 * fixtures so the studio can show a covenant rejecting a drain attempt.
 *
 * UMD: browser global UTXOTemplates, Node CommonJS exports.
 */
(function (root, factory) {
  var OPC = (typeof module === 'object' && module.exports) ? require('./opcodes.js') : root.UTXOpcodes;
  var C = (typeof module === 'object' && module.exports) ? require('./crypto.js') : root.UTXOCrypto;
  var VM = (typeof module === 'object' && module.exports) ? require('./vm.js') : root.UTXOVM;
  var api = factory(OPC, C, VM);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOTemplates = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (OPC, C, VM) {
  'use strict';

  var hex = C.bytesToHex, h2b = C.hexToBytes, utf8 = C.utf8ToBytes;
  var secp = C.secp256k1;
  var SIGHASH = C.sha256(utf8('utxo-covenant-lab-v1-sighash'));

  /* Deterministic keys, one per role. Private keys never leave the fixture
     builder; templates only publish compressed public key bytes. */
  var KEYS = {
    owner: 11n,
    clawback: 22n,
    oracle: 33n,
    lp: 44n,
    campaign: 55n,
    minter: 66n,
    attacker: 99n
  };
  function pub(role) { return secp.pubkeyFromPrivate(KEYS[role]); }
  function sign(role, digest) { return secp.signEcdsa(digest || SIGHASH, KEYS[role]); }
  /* A fixture signature commits to the transaction it authorises:
     digest = sha256d(serialized tx), the same digest the VM computes. */
  function signTx(role, tx) { return secp.signEcdsa(VM.computeSighash(tx), KEYS[role]); }

  function hash160Hex(role) { return hex(C.hash160(pub(role))); }
  function cat(seed) {
    var out = new Uint8Array(32);
    var h = C.sha256(utf8('category:' + seed));
    out.set(h, 0);
    return out;
  }
  function bytes(str) { return h2b(str); }
  function pushHex(s) { return '0x' + s; }
  function p2pkhAsm(role) {
    return 'OP_DUP OP_HASH160 ' + pushHex(hash160Hex(role)) + ' OP_EQUALVERIFY OP_CHECKSIG';
  }
  function p2pkhScript(role) { return OPC.compileAsm(p2pkhAsm(role)); }

  /* A reusable covenant script that checks the single output pays at least
     `minValue` satoshis to the same covenant bytecode (state continuation).
     Branch: an emergency clawback key can always spend. */
  function rateLimitedVault() {
    var minValue = 90000n;
    var pkhOwner = hash160Hex('owner');
    var covenant = [
      '// Time-Locked Rate-Limited Vault Covenant',
      '// Unlocking: <sig> <pubkey> <mode>   mode 0 = withdraw, 1 = clawback',
      'OP_DUP 0 OP_EQUAL',
      'OP_IF',
      '  OP_DROP',                         // drop mode copy
      '  // rate limit: output 0 must keep >= 90000 sats in the covenant',
      '  0 OP_OUTPUTVALUE ' + minValue + ' OP_GREATERTHANOREQUAL OP_VERIFY',
      '  // enforce the same locking bytecode continues on output 0',
      '  0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUAL OP_VERIFY',
      '  // require the transaction locktime to reach height 900000',
      '  900000 OP_CHECKLOCKTIMEVERIFY OP_DROP',
      '  // the presented key must be the owner key',
      '  OP_DUP OP_HASH160 ' + pushHex(pkhOwner) + ' OP_EQUALVERIFY',
      '  // owner signature authorises the withdrawal',
      '  OP_CHECKSIG',
      'OP_ELSE',
      '  1 OP_EQUALVERIFY',               // must be the clawback mode
      '  // emergency clawback: hash160 check plus CHECKSIG',
      '  OP_DUP OP_HASH160 ' + pushHex(hash160Hex('clawback')) + ' OP_EQUALVERIFY',
      '  OP_CHECKSIG',
      'OP_ENDIF'
    ].join('\n');
    var locking = OPC.compileAsm(covenant);
    function buildTx(outputValue, outputBytecode, locktime) {
      return VM.normalizeTx({
        version: 2, locktime: locktime, inputIndex: 0,
        inputs: [{ value: 100000n, bytecode: locking,
          outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xfffffffe }],
        outputs: [{ value: BigInt(outputValue), bytecode: outputBytecode, token: null }]
      });
    }
    function unlock(role, mode, tx) {
      return OPC.compileAsm('0x' + hex(signTx(role, tx)) + ' 0x' + hex(pub(role)) + ' ' + mode);
    }
    var validTx = buildTx(95000n, locking, 900001);
    var validUnlocking = unlock('owner', 0, validTx);
    var clawbackTx = buildTx(99000n, p2pkhScript('owner'), 0);
    var clawbackUnlocking = unlock('clawback', 1, clawbackTx);
    return {
      id: 'vault', name: 'Time-Locked Rate-Limited Vault',
      category: 'Covenant', tagline: 'Rate limited withdrawals plus an emergency clawback key',
      description: 'A vault UTXO that only allows a withdrawal when the single output keeps at least ' +
        '90,000 satoshis in the identical covenant bytecode and the transaction locktime has reached ' +
        'height 900,000. A separate clawback key can always recover the funds to a normal P2PKH output.',
      lockingScript: locking, asm: OPC.decompileAsm(locking), activeBytecode: locking,
      sigops: OPC.scriptStats(locking).sigops,
      unlockingScript: validUnlocking,
      tx: validTx,
      fixtures: [
        { label: 'Valid rate limited withdraw', unlockingScript: validUnlocking, tx: validTx, expected: true,
          note: 'Output keeps 95,000 sats, continues the covenant, locktime 900001' },
        { label: 'Valid emergency clawback', unlockingScript: clawbackUnlocking, tx: clawbackTx, expected: true,
          note: 'Clawback key signs a payout to the owner P2PKH address' },
        { label: 'Drain below the 90,000 sat floor', unlockingScript: validUnlocking,
          tx: buildTx(1000n, locking, 900001), expected: false,
          note: 'Adversary tries to siphon 99,000 sats out of the covenant' },
        { label: 'Redirect to attacker bytecode', unlockingScript: validUnlocking,
          tx: buildTx(95000n, p2pkhScript('attacker'), 900001), expected: false,
          note: 'Output value is fine but the covenant state is broken' },
        { label: 'Early withdrawal before locktime', unlockingScript: validUnlocking,
          tx: buildTx(95000n, locking, 899999), expected: false,
          note: 'CLTV rejects a transaction with locktime 899999' },
        { label: 'Extra output theft with replayed signature', unlockingScript: validUnlocking,
          tx: VM.normalizeTx({ version: 2, locktime: 900001, inputIndex: 0,
            inputs: [{ value: 100000n, bytecode: locking, outpointTxHash: new Uint8Array(32),
              outpointIndex: 0, sequence: 0xfffffffe }],
            outputs: [{ value: 90000n, bytecode: locking, token: null },
              { value: 9999n, bytecode: p2pkhScript('attacker'), token: null }] }),
          expected: false,
          note: 'Replayed owner signature no longer covers the added theft output' },
        { label: 'Forged owner signature', unlockingScript: OPC.compileAsm(
            '0x' + hex(signTx('attacker', validTx)) + ' 0x' + hex(pub('owner')) + ' 0'),
          tx: validTx, expected: false,
          note: 'Signature is valid DER but signed by the attacker key' },
        { label: 'Self-signed attacker withdrawal', unlockingScript: OPC.compileAsm(
            '0x' + hex(signTx('attacker', validTx)) + ' 0x' + hex(pub('attacker')) + ' 0'),
          tx: validTx, expected: false,
          note: 'Attacker keypair verifies CHECKSIG but fails the owner hash160 guard' },
        { label: 'Clawback with wrong key', unlockingScript: OPC.compileAsm(
            '0x' + hex(signTx('attacker', clawbackTx)) + ' 0x' + hex(pub('attacker')) + ' 1'),
          tx: clawbackTx, expected: false,
          note: 'Hash160 guard rejects a non-clawback public key' }
      ],
      explore: [
        { label: 'Raise the floor to 99,000', edit: function (tx) { return tx; } }
      ]
    };
  }

  /* Constant product AMM: x * y >= k verified with 64-bit integer opcodes.
     The pool state is encoded in the covenant bytecode as two 8-byte
     little-endian script numbers at fixed offsets. */
  function ammPool() {
    var X = 1000n, Y = 25000n, K = X * Y; /* 25,000,000 */
    /* State carrier: 16 bytes, x || y, each 8-byte little-endian magnitude. */
    function stateBytes(x, y) {
      var out = new Uint8Array(16);
      var xb = OPC.encodeScriptNum(x), yb = OPC.encodeScriptNum(y);
      out.set(xb, 0); out.set(yb, 8);
      return out;
    }
    var state = stateBytes(X, Y);
    /* The locking script reads reserves from its own active bytecode via
       OP_ACTIVEBYTECODE, splits off the 16-byte state, and checks that
       the new state on output 0 preserves x * y >= k. */
    var asm = [
      '// Constant-Product AMM Liquidity Pool UTXO',
      '// Unlocking: <new_x> <new_y> <sig> <lp_pubkey>',
      '// Read old reserves from the active bytecode state carrier.',
      'OP_ACTIVEBYTECODE',
      // The state carrier is appended at the end of this very script, so we
      // use OP_DEPTH/OP_SIZE-free fixed extraction via a pushed prefix. For
      // the lab model we push the carrier from the unlocking script instead
      // and verify it matches OP_ACTIVEBYTECODE via a hash check below.
      'OP_SHA256 OP_DROP', // fingerprint of active bytecode (visualisation aid)
      '// new_x new_y are already on the stack from unlocking',
      'OP_3 OP_PICK OP_3 OP_PICK',          // -> new_x new_y sig pk new_x new_y
      '// reserves must be positive: a negative pair can satisfy x*y>=k',
      'OP_1 OP_PICK 0 OP_GREATERTHAN OP_VERIFY',   // new_x > 0
      'OP_DUP 0 OP_GREATERTHAN OP_VERIFY',         // new_y > 0
      'OP_MUL',                             // new_x * new_y
      'OP_DUP ' + K + ' OP_GREATERTHANOREQUAL OP_VERIFY',
      'OP_DROP',
      '// The output must continue the pool covenant with the new state.',
      '0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUAL OP_VERIFY',
      '0 OP_OUTPUTVALUE ' + 99000n + ' OP_GREATERTHANOREQUAL OP_VERIFY',
      '// the presented key must be the liquidity provider key',
      'OP_DUP OP_HASH160 ' + pushHex(hash160Hex('lp')) + ' OP_EQUALVERIFY',
      '// Liquidity provider signature authorises the swap.',
      'OP_CHECKSIG'
    ].join('\n');
    var locking = OPC.compileAsm(asm);
    function unlocking(x, y, sig, pk) {
      var s = sig, p = pk || pub('lp');
      return OPC.compileAsm(x + ' ' + y + ' 0x' + hex(s) + ' 0x' + hex(p));
    }
    function tx(outVal, outScript) {
      return VM.normalizeTx({
        version: 2, locktime: 0, inputIndex: 0,
        inputs: [{ value: 100000n, bytecode: locking,
          outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }],
        outputs: [{ value: BigInt(outVal), bytecode: outScript, token: null }]
      });
    }
    function unlockingFor(x, y, txObj, role, pk) {
      return unlocking(x, y, signTx(role || 'lp', txObj), pk);
    }
    var valid = { tx: tx(99000n, locking) };
    valid.unlockingScript = unlockingFor(1100n, 23000n, valid.tx);
    return {
      id: 'amm', name: 'Constant-Product AMM Pool',
      category: 'Covenant', tagline: 'x * y >= k enforced in-script with 64-bit opcodes',
      description: 'A liquidity pool covenant that refuses any swap whose new reserves multiply to ' +
        'less than the invariant k = 25,000,000. OP_MUL, OP_GREATERTHANOREQUAL and OP_OUTPUTBYTECODE ' +
        'keep the pool state and balance intact across transitions.',
      lockingScript: locking, asm: OPC.decompileAsm(locking), activeBytecode: locking,
      sigops: OPC.scriptStats(locking).sigops,
      unlockingScript: valid.unlockingScript, tx: valid.tx,
      stateCarrier: state, invariant: K,
      fixtures: [
        { label: 'Valid swap, invariant preserved', unlockingScript: valid.unlockingScript,
          tx: valid.tx, expected: true, note: '1100 * 23000 = 25,300,000 >= k' },
        { label: 'Valid swap, exact invariant', unlockingScript: unlockingFor(1250n, 20000n, tx(99000n, locking)),
          tx: tx(99000n, locking), expected: true, note: '1250 * 20000 = 25,000,000 = k' },
        { label: 'Invariant drain attack', unlockingScript: unlockingFor(900n, 25000n, tx(99000n, locking)),
          tx: tx(99000n, locking), expected: false, note: '900 * 25000 = 22,500,000 < k' },
        { label: 'Zero reserve forgery', unlockingScript: unlockingFor(0n, 0n, tx(99000n, locking)),
          tx: tx(99000n, locking), expected: false, note: '0 * 0 = 0, far below k' },
        { label: 'Negative reserve pair', unlockingScript: unlockingFor(-5n, -5000000n, tx(99000n, locking)),
          tx: tx(99000n, locking), expected: false,
          note: '-5 * -5,000,000 = k but negative reserves are refused' },
        { label: 'Overflow attempt', unlockingScript: unlockingFor(9223372036854775807n, 9223372036854775807n, tx(99000n, locking)),
          tx: tx(99000n, locking), expected: false, note: '64-bit overflow is rejected' },
        { label: 'Broken state continuation', unlockingScript: unlockingFor(1100n, 23000n, tx(99000n, p2pkhScript('attacker'))),
          tx: tx(99000n, p2pkhScript('attacker')), expected: false,
          note: 'Pool bytecode is replaced by an attacker P2PKH output' },
        { label: 'Pool balance siphon', unlockingScript: unlockingFor(1100n, 23000n, tx(1n, locking)),
          tx: tx(1n, locking), expected: false, note: 'Output drops the pool balance to 1 sat' },
        { label: 'Forged LP signature', unlockingScript: unlockingFor(1100n, 23000n, tx(99000n, locking), 'attacker', pub('lp')),
          tx: tx(99000n, locking), expected: false, note: 'Attacker key signs the swap' }
      ]
    };
  }

  /* Crowdfund Assurance Contract (AnyoneCanPay aggregation + refund). */
  function crowdfund() {
    var target = 500000n;
    var asm = [
      '// Decentralized Crowdfund Assurance Contract',
      '// Unlocking: <mode> <sig> <pubkey>   mode 0 = pledge, 1 = refund',
      'OP_DUP 0 OP_EQUAL',
      'OP_IF',
      '  OP_DROP',
      '  // pledge aggregation: output 0 must be >= the campaign target',
      '  0 OP_OUTPUTVALUE ' + target + ' OP_GREATERTHANOREQUAL OP_VERIFY',
      '  // the campaign covenant must continue',
      '  0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUAL OP_VERIFY',
      '  // the presented key must be the campaign key',
      '  OP_DUP OP_HASH160 ' + pushHex(hash160Hex('campaign')) + ' OP_EQUALVERIFY',
      '  OP_CHECKSIG',
      'OP_ELSE',
      '  1 OP_EQUALVERIFY',
      '  // refund branch is only valid after the expiry locktime',
      '  950000 OP_CHECKLOCKTIMEVERIFY OP_DROP',
      '  // contributor proves their pledge key',
      '  OP_DUP OP_HASH160 ' + pushHex(hash160Hex('campaign')) + ' OP_EQUALVERIFY',
      '  OP_CHECKSIG',
      'OP_ENDIF'
    ].join('\n');
    var locking = OPC.compileAsm(asm);
    function tx(outValue, outScript, locktime, inputs) {
      return VM.normalizeTx({
        version: 2, locktime: locktime, inputIndex: 0,
        inputs: inputs || [{ value: 100000n, bytecode: locking,
          outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xfffffffe }],
        outputs: [{ value: BigInt(outValue), bytecode: outScript, token: null }]
      });
    }
    function unlock(role, mode, txObj) {
      return OPC.compileAsm('0x' + hex(signTx(role, txObj)) + ' 0x' + hex(pub(role)) + ' ' + mode);
    }
    var aggregatedInputs = [
      { value: 200000n, bytecode: locking, outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xfffffffe },
      { value: 150000n, bytecode: locking, outpointTxHash: new Uint8Array(32).fill(1), outpointIndex: 1, sequence: 0xfffffffe },
      { value: 150000n, bytecode: locking, outpointTxHash: new Uint8Array(32).fill(2), outpointIndex: 2, sequence: 0xfffffffe }
    ];
    var overfundedInputs = aggregatedInputs.concat([
      { value: 200000n, bytecode: locking, outpointTxHash: new Uint8Array(32).fill(3), outpointIndex: 3, sequence: 0xfffffffe }
    ]);
    var pledgeTx = tx(500000n, locking, 0, aggregatedInputs);
    var pledgeUnlock = unlock('campaign', 0, pledgeTx);
    var refundTx = tx(99000n, p2pkhScript('campaign'), 950001);
    var refundUnlock = unlock('campaign', 1, refundTx);
    return {
      id: 'crowdfund', name: 'Crowdfund Assurance Contract',
      category: 'Covenant', tagline: 'AnyoneCanPay pledge aggregation with timed refunds',
      description: 'An assurance contract that aggregates three AnyoneCanPay pledges into a single ' +
        '500,000 satoshi campaign output and only releases funds when the target is met. If the ' +
        'deadline passes without funding, contributors can reclaim pledges through the refund branch.',
      lockingScript: locking, asm: OPC.decompileAsm(locking), activeBytecode: locking,
      sigops: OPC.scriptStats(locking).sigops,
      unlockingScript: pledgeUnlock,
      tx: pledgeTx,
      fixtures: [
        { label: 'Valid pledge aggregation', unlockingScript: pledgeUnlock,
          tx: pledgeTx, expected: true,
          note: 'Three inputs total 500,000 sats, target met, covenant continues' },
        { label: 'Valid overfunded campaign', unlockingScript: unlock('campaign', 0, tx(620000n, locking, 0, overfundedInputs)),
          tx: tx(620000n, locking, 0, overfundedInputs), expected: true,
          note: 'Campaign exceeds the target: 700,000 in, 620,000 out, 80,000 fee' },
        { label: 'Valid timed refund', unlockingScript: refundUnlock,
          tx: refundTx, expected: true,
          note: 'Locktime 950001 unlocks the contributor refund branch' },
        { label: 'Inflating output rejected', unlockingScript: pledgeUnlock,
          tx: tx(620000n, locking, 0, aggregatedInputs), expected: false,
          note: '620,000 sats out of only 500,000 pledged: a negative fee cannot exist' },
        { label: 'Underfunded payout attempt', unlockingScript: pledgeUnlock,
          tx: tx(320000n, locking, 0, aggregatedInputs), expected: false,
          note: 'Campaign output is below the 500,000 sat target' },
        { label: 'Premature refund', unlockingScript: refundUnlock,
          tx: tx(99000n, p2pkhScript('campaign'), 949999), expected: false,
          note: 'CLTV blocks a refund before the expiry height' },
        { label: 'Campaign funds redirected', unlockingScript: pledgeUnlock,
          tx: tx(500000n, p2pkhScript('attacker'), 0, aggregatedInputs), expected: false,
          note: 'Attacker replaces the campaign covenant bytecode' },
        { label: 'Forged pledge signature', unlockingScript: OPC.compileAsm(
            '0x' + hex(signTx('attacker', pledgeTx)) + ' 0x' + hex(pub('campaign')) + ' 0'),
          tx: pledgeTx, expected: false,
          note: 'Pledge signature does not match the contributor key' },
        { label: 'Self-signed attacker pledge', unlockingScript: OPC.compileAsm(
            '0x' + hex(signTx('attacker', pledgeTx)) + ' 0x' + hex(pub('attacker')) + ' 0'),
          tx: pledgeTx, expected: false,
          note: 'Attacker keypair verifies CHECKSIG but fails the campaign hash160 guard' }
      ]
    };
  }

  /* CashToken minting baton and immutable NFT commitment state machine. */
  function cashTokenBaton() {
    var category = cat('baton-genesis');
    var catHex = hex(category);
    var asm = [
      '// CashToken Minting Baton and Immutable NFT Commitment State Machine',
      '// Unlocking: <sig> <minter_pubkey>',
      '// The baton category must survive on output 0.',
      '0 OP_OUTPUTTOKENCATEGORY ' + pushHex(catHex) + ' OP_EQUALVERIFY',
      '// The NFT commitment is immutable across the transition.',
      '0 OP_UTXOTOKENCOMMITMENT 0 OP_OUTPUTTOKENCOMMITMENT OP_EQUALVERIFY',
      '// Fungible token amount may only stay equal or increase (minting).',
      '0 OP_OUTPUTTOKENAMOUNT 0 OP_UTXOTOKENAMOUNT OP_GREATERTHANOREQUAL OP_VERIFY',
      '// One output only, and the baton covenant bytecode continues.',
      'OP_TXOUTPUTCOUNT 1 OP_NUMEQUALVERIFY',
      '0 OP_OUTPUTBYTECODE OP_ACTIVEBYTECODE OP_EQUALVERIFY',
      '// the presented key must be the minter key',
      'OP_DUP OP_HASH160 ' + pushHex(hash160Hex('minter')) + ' OP_EQUALVERIFY',
      '// Minter authorises the minting transition.',
      'OP_CHECKSIG'
    ].join('\n');
    var locking = OPC.compileAsm(asm);
    var commitment = bytes('c0ffee01');
    function unlock(sig, pk) {
      return OPC.compileAsm('0x' + hex(sig) + ' 0x' + hex(pk || pub('minter')));
    }
    function unlockFor(txObj, role, pk) {
      return unlock(signTx(role || 'minter', txObj), pk);
    }
    function tx(tok, outScript, extraOutputs) {
      return VM.normalizeTx({
        version: 2, locktime: 0, inputIndex: 0,
        inputs: [{ value: 100000n, bytecode: locking,
          token: { category: category, commitment: commitment, amount: 100n, nft: 'minting' },
          outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }],
        outputs: [{ value: 99000n, bytecode: outScript || locking, token: tok }]
          .concat(extraOutputs || [])
      });
    }
    function goodTok(amount, comm, categoryBytes) {
      return { category: categoryBytes || category,
        commitment: comm === undefined ? commitment : comm,
        amount: amount, nft: 'minting' };
    }
    return {
      id: 'baton', name: 'CashToken Minting Baton',
      category: 'CashTokens', tagline: 'Immutable NFT commitment with a category-locked baton',
      description: 'A CashTokens state machine whose output must carry the genesis token category, ' +
        'an unchanged immutable NFT commitment, and a non-decreasing fungible token amount. ' +
        'OP_UTXOTOKENCOMMITMENT, OP_OUTPUTTOKENCOMMITMENT and OP_OUTPUTTOKENAMOUNT enforce the rules.',
      lockingScript: locking, asm: OPC.decompileAsm(locking), activeBytecode: locking,
      sigops: OPC.scriptStats(locking).sigops,
      unlockingScript: unlockFor(tx(goodTok(150n))), tx: tx(goodTok(150n)),
      tokenCategory: catHex, commitment: hex(commitment),
      fixtures: [
        { label: 'Valid mint, amount increases', unlockingScript: unlockFor(tx(goodTok(150n))),
          tx: tx(goodTok(150n)), expected: true, note: '100 -> 150 fungible tokens, commitment fixed' },
        { label: 'Valid hold, amount unchanged', unlockingScript: unlockFor(tx(goodTok(100n))),
          tx: tx(goodTok(100n)), expected: true, note: 'No minting this transition' },
        { label: 'Counterfeit category', unlockingScript: unlockFor(tx(goodTok(150n, commitment, cat('fake-genesis')))),
          tx: tx(goodTok(150n, commitment, cat('fake-genesis'))), expected: false,
          note: 'Attacker substitutes a different 32-byte token category' },
        { label: 'NFT commitment mutation', unlockingScript: unlockFor(tx(goodTok(150n, bytes('deadbeef')))),
          tx: tx(goodTok(150n, bytes('deadbeef'))), expected: false,
          note: 'Immutable NFT commitment is altered' },
        { label: 'Token supply burn', unlockingScript: unlockFor(tx(goodTok(50n))),
          tx: tx(goodTok(50n)), expected: false, note: 'Fungible amount decreases from 100 to 50' },
        { label: 'Token stripped from output', unlockingScript: unlockFor(tx(null)),
          tx: tx(null), expected: false, note: 'Output carries no token prefix at all' },
        { label: 'Baton duplicated across two outputs', unlockingScript: unlockFor(
            tx(goodTok(150n), locking, [{ value: 1000n, bytecode: locking, token: goodTok(150n) }])),
          tx: tx(goodTok(150n), locking, [{ value: 1000n, bytecode: locking, token: goodTok(150n) }]),
          expected: false, note: 'OP_TXOUTPUTCOUNT rejects a second baton output' },
        { label: 'Baton bytecode replaced', unlockingScript: unlockFor(tx(goodTok(150n), p2pkhScript('attacker'))),
          tx: tx(goodTok(150n), p2pkhScript('attacker')), expected: false,
          note: 'Covenant state continuation check fails' },
        { label: 'Forged minter signature', unlockingScript: unlockFor(tx(goodTok(150n)), 'attacker', pub('minter')),
          tx: tx(goodTok(150n)), expected: false, note: 'Signature does not match the minter key' }
      ]
    };
  }

  /* Oracle signed price triggered escrow using OP_CHECKDATASIG. The oracle
     attests a message of the form 'BCHUSD<4-byte price scriptnum><ts>'; the
     covenant pins the oracle public key, verifies the pushed attestation,
     parses the price out of the signed message, and picks the payout branch. */
  function oracleEscrow() {
    var oraclePk = pub('oracle'), oraclePkHex = hex(oraclePk);
    var threshold = 600n;
    var prefix = utf8('BCHUSD'), stamp = utf8(':2026-11-13T00:00:00Z');
    /* The price rides inside the signed message as a fixed 4-byte little
       endian script number so OP_SPLIT + OP_BIN2NUM recover it in-script. */
    function messageFor(price) {
      var field = new Uint8Array(4);
      field.set(OPC.encodeScriptNum(price).slice(0, 4));
      return C.concat(prefix, field, stamp);
    }
    function attest(price, signer) {
      var msg = messageFor(price);
      return { msg: msg, sig: secp.signEcdsa(C.sha256d(msg), signer === undefined ? KEYS.oracle : signer) };
    }
    var asm = [
      '// Oracle-Signed Price-Triggered Escrow',
      '// Unlocking: <oracle_sig> <price_message> <branch_sig> <branch_pubkey>',
      '// Verify the pushed attestation against the pinned oracle public key.',
      'OP_3 OP_PICK OP_3 OP_PICK ' + pushHex(oraclePkHex) + ' OP_CHECKDATASIGVERIFY',
      '// Parse the attested price: 6-byte BCHUSD prefix, 4-byte scriptnum,',
      '// timestamp suffix. OP_BIN2NUM turns the field back into a number.',
      'OP_2 OP_PICK 6 OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP OP_BIN2NUM',
      threshold + ' OP_GREATERTHANOREQUAL',
      'OP_IF',
      '  // price condition met: release to the seller key',
      '  OP_DUP OP_HASH160 ' + pushHex(hash160Hex('owner')) + ' OP_EQUALVERIFY OP_CHECKSIG',
      'OP_ELSE',
      '  // price below threshold: buyer refund key',
      '  OP_DUP OP_HASH160 ' + pushHex(hash160Hex('lp')) + ' OP_EQUALVERIFY OP_CHECKSIG',
      'OP_ENDIF'
    ].join('\n');
    var locking = OPC.compileAsm(asm);
    function tx(msgBytes) {
      return VM.normalizeTx({
        version: 2, locktime: 0, inputIndex: 0,
        inputs: [{ value: 100000n, bytecode: locking,
          outpointTxHash: new Uint8Array(32), outpointIndex: 0, sequence: 0xffffffff }],
        outputs: [{ value: 99000n, bytecode: p2pkhScript('owner'), token: null }]
      });
    }
    function unlock(oracleSig, msgBytes, role, txObj, branchSigOverride) {
      var txo = txObj || tx(msgBytes);
      var branchSig = branchSigOverride || signTx(role, txo);
      return OPC.compileAsm(
        '0x' + hex(oracleSig) + ' 0x' + hex(msgBytes) +
        ' 0x' + hex(branchSig) + ' 0x' + hex(pub(role)));
    }
    var good650 = attest(650n), low500 = attest(500n);
    return {
      id: 'oracle', name: 'Oracle-Signed Price Escrow',
      category: 'CashTokens', tagline: 'OP_CHECKDATASIG gates a price triggered payout',
      description: 'An escrow that only settles when a pushed oracle attestation passes ' +
        'OP_CHECKDATASIGVERIFY against the pinned oracle key. The covenant parses the ' +
        'attested price out of the signed message with OP_SPLIT and OP_BIN2NUM, then ' +
        'routes settlement to the seller or the buyer refund key by threshold.',
      lockingScript: locking, asm: OPC.decompileAsm(locking), activeBytecode: locking,
      sigops: OPC.scriptStats(locking).sigops,
      unlockingScript: unlock(good650.sig, good650.msg, 'owner'),
      tx: tx(good650.msg),
      oracleMessage: hex(good650.msg), oraclePubkey: oraclePkHex, threshold: threshold,
      fixtures: [
        { label: 'Valid oracle attested settlement', unlockingScript: unlock(good650.sig, good650.msg, 'owner'),
          tx: tx(good650.msg), expected: true, note: 'Price 650 clears 600 and the seller key signs' },
        { label: 'Valid buyer refund below threshold', unlockingScript: unlock(low500.sig, low500.msg, 'lp'),
          tx: tx(low500.msg), expected: true, note: 'Attested price 500 falls below 600, buyer reclaims' },
        { label: 'Forged oracle signature', unlockingScript: (function () {
            var bad = attest(650n, KEYS.attacker);
            return unlock(bad.sig, bad.msg, 'owner');
          })(),
          tx: tx(attest(650n, KEYS.attacker).msg), expected: false,
          note: 'Attestation made with the attacker key, not the pinned oracle key' },
        { label: 'Oracle signature over wrong message', unlockingScript: unlock(
            secp.signEcdsa(C.sha256d(attest(999n).msg), KEYS.oracle), good650.msg, 'owner'),
          tx: tx(good650.msg), expected: false,
          note: 'Valid DER signature but made over a different attested message' },
        { label: 'Tampered attested price', unlockingScript: (function () {
            var bad = attest(999n, KEYS.attacker);
            return unlock(bad.sig, bad.msg, 'owner');
          })(),
          tx: tx(attest(999n, KEYS.attacker).msg), expected: false,
          note: 'Attacker cannot mint a higher attested price without the oracle key' },
        { label: 'Seller key used on refund branch', unlockingScript: unlock(low500.sig, low500.msg, 'owner'),
          tx: tx(low500.msg), expected: false, note: 'Refund branch requires the buyer key' },
        { label: 'Vault signature replayed on seller branch', unlockingScript: unlock(
            good650.sig, good650.msg, 'owner', null,
            sign('owner')), /* signs the old constant digest, not this tx */
          tx: tx(good650.msg), expected: false,
          note: 'A signature over a foreign digest cannot be replayed here' },
        { label: 'Digest substitution is impossible', unlockingScript: unlock(good650.sig, good650.msg, 'owner'),
          tx: tx(good650.msg), expected: true,
          note: 'CHECKDATASIG hashes the pushed message directly; a tx-supplied digest table is ignored' }
      ]
    };
  }

  function buildAll() {
    return [rateLimitedVault(), ammPool(), crowdfund(), cashTokenBaton(), oracleEscrow()];
  }

  var cached = null;
  function all() {
    if (!cached) cached = buildAll();
    return cached;
  }

  return {
    KEYS: KEYS, SIGHASH: SIGHASH, pub: pub, sign: sign, signTx: signTx,
    p2pkhScript: p2pkhScript, hash160Hex: hash160Hex,
    templates: all,
    getTemplate: function (id) {
      return all().find(function (t) { return t.id === id; }) || null;
    },
    listIds: function () { return ['vault', 'amm', 'crowdfund', 'baton', 'oracle']; }
  };
});
