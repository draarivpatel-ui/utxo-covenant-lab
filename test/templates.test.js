'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const VM = require('../src/vm.js');
const OPC = require('../src/opcodes.js');
const C = require('../src/crypto.js');
const T = require('../src/templates.js');

const hex = C.bytesToHex;

function executeFixture(tpl, fx) {
  return VM.execute({ lockingScript: tpl.lockingScript, unlockingScript: fx.unlockingScript, tx: fx.tx });
}

test('all five templates are registered with full metadata', () => {
  assert.deepEqual(T.listIds(), ['vault', 'amm', 'crowdfund', 'baton', 'oracle']);
  for (const id of T.listIds()) {
    const t = T.getTemplate(id);
    assert.ok(t, id + ' resolves');
    assert.ok(t.name && t.description && t.category && t.tagline, id + ' has copy');
    assert.ok(t.lockingScript instanceof Uint8Array && t.lockingScript.length > 0, id + ' has locking bytecode');
    assert.ok(t.asm.includes('OP_'), id + ' decompiles to asm');
    assert.ok(Array.isArray(t.fixtures) && t.fixtures.length >= 5, id + ' has a fixture battery');
    for (const fx of t.fixtures) {
      assert.equal(typeof fx.expected, 'boolean');
      assert.ok(fx.label && fx.note, id + ' fixture has label and note');
      assert.ok(fx.tx, id + ' fixture carries a transaction');
    }
  }
});

test('template locking scripts compile and decompile cleanly', () => {
  for (const id of T.listIds()) {
    const t = T.getTemplate(id);
    const again = OPC.compileAsm(OPC.decompileAsm(t.lockingScript));
    assert.equal(hex(again), hex(t.lockingScript), id + ' asm round trips');
    const stats = OPC.scriptStats(t.lockingScript);
    assert.ok(stats.bytes <= OPC.MAX_SCRIPT_SIZE, id + ' is under the script size limit');
    assert.ok(stats.sigops >= 0);
  }
});

test('template default spends are all accepted', () => {
  for (const id of T.listIds()) {
    const t = T.getTemplate(id);
    const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: t.unlockingScript, tx: t.tx });
    assert.equal(r.success, true, id + ' default spend should pass, got ' + r.error);
  }
});

/* One test per fixture: the battery is the executable specification of what
   each covenant must accept and reject. */
for (const id of T.listIds()) {
  const tpl = T.getTemplate(id);
  tpl.fixtures.forEach(function (fx, i) {
    test('fixture: ' + id + ' / ' + fx.label, () => {
      const r = executeFixture(tpl, fx);
      assert.equal(r.success, fx.expected,
        fx.label + ' expected ' + fx.expected + ' but got ' + r.success + ' (' + (r.error || 'no error') + ')');
    });
  });
}

/* Adversarial probes beyond the batteries: a self-signed attacker must never
   satisfy a covenant branch even though CHECKSIG alone would pass. */

test('vault: attacker keypair cannot pass the owner hash guard', () => {
  const t = T.getTemplate('vault');
  const un = OPC.compileAsm('0x' + hex(T.sign('attacker')) + ' 0x' + hex(T.pub('attacker')) + ' 0');
  const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: un, tx: t.tx });
  assert.equal(r.success, false);
  assert.match(r.error, /EQUALVERIFY_FAILED/);
});

test('crowdfund: attacker keypair cannot pass the campaign hash guard', () => {
  const t = T.getTemplate('crowdfund');
  const un = OPC.compileAsm('0x' + hex(T.sign('attacker')) + ' 0x' + hex(T.pub('attacker')) + ' 0');
  const fx = t.fixtures[0];
  const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: un, tx: fx.tx });
  assert.equal(r.success, false);
  assert.match(r.error, /EQUALVERIFY_FAILED/);
});

test('amm: attacker keypair cannot pass the LP hash guard', () => {
  const t = T.getTemplate('amm');
  const un = OPC.compileAsm('1100 23000 0x' + hex(T.sign('attacker')) + ' 0x' + hex(T.pub('attacker')));
  const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: un, tx: t.tx });
  assert.equal(r.success, false);
});

test('baton: attacker keypair cannot pass the minter hash guard', () => {
  const t = T.getTemplate('baton');
  const un = OPC.compileAsm('0x' + hex(T.sign('attacker')) + ' 0x' + hex(T.pub('attacker')));
  const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: un, tx: t.tx });
  assert.equal(r.success, false);
});

test('amm: burning pool depth is impossible through the covenant', () => {
  const t = T.getTemplate('amm');
  const un = OPC.compileAsm('700 17000 0x' + hex(T.sign('lp')) + ' 0x' + hex(T.pub('lp')));
  const r = VM.execute({ lockingScript: t.lockingScript, unlockingScript: un, tx: t.tx });
  assert.equal(r.success, false);
});

test('oracle: covenant exposes the pinned oracle key in bytecode', () => {
  const t = T.getTemplate('oracle');
  assert.ok(hex(t.lockingScript).includes(t.oraclePubkey), 'oracle pubkey is pinned in the locking script');
  assert.ok(t.threshold > 0n);
});
