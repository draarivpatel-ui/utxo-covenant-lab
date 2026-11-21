'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const Studio = require('../src/studio.js');
const T = require('../src/templates.js');

const html = readFileSync(join(__dirname, '..', 'index.html'), 'utf8');

const registry = new Map();
class Element {
  constructor(id, tag) {
    this._id = ''; this.tag = tag || 'div'; this.value = '';
    this.children = []; this.listeners = {}; this.disabled = false;
    this.hidden = false; this.max = ''; this.style = {}; this.className = '';
    this._text = '';
    const self = this;
    this.classList = { toggle: function (cls, on) { self._cls = self._cls || {}; self._cls[cls] = !!on; } };
    if (id) this.id = id;
  }
  get id() { return this._id; }
  set id(v) { if (this._id) registry.delete(this._id); this._id = v; if (v) registry.set(v, this); }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); this.children = []; if (this.tag === 'select') this.value = ''; }
  appendChild(c) { this.children.push(c); if (this.tag === 'select' && this.children.length === 1) this.value = c.value; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  emit(type, ev) { return this.listeners[type] && this.listeners[type](Object.assign({ target: this }, ev)); }
}
function mounted() {
  registry.clear();
  const nodes = {};
  for (const m of html.matchAll(/<([a-z]+)[^>]*\bid="([^"]+)"/g)) nodes[m[2]] = new Element(m[2], m[1]);
  const doc = {
    getElementById: (id) => registry.get(id),
    createElement: (tag) => new Element('', tag),
    createTextNode: (t) => { const e = new Element('', '#text'); e._text = String(t); return e; }
  };
  const win = { navigator: {} };
  return { app: Studio.mount(doc, win), nodes, doc };
}

test('markup has unique ids, labels, live region, CSP and skip link', () => {
  const ids = Array.from(html.matchAll(/\bid="([^"]+)"/g), (m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, 'ids are unique');
  assert.equal((html.match(/<h1\b/g) || []).length, 1);
  for (const m of html.matchAll(/<label for="([^"]+)"/g)) {
    assert.ok(ids.includes(m[1]), 'label target exists: ' + m[1]);
  }
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /class="skip-link"/);
});

test('the page carries no inline script that the self CSP would block', () => {
  assert.doesNotMatch(html, /<script>\s*\S/, 'inline script bodies are CSP-blocked');
  assert.doesNotMatch(html, /<script[^>]*src=(?![\'\"]src\/)/i, 'only local src scripts');
});

test('markup loads the five classic scripts and never a remote URL', () => {
  for (const src of ['src/crypto.js', 'src/opcodes.js', 'src/vm.js', 'src/templates.js', 'src/studio.js']) {
    assert.ok(html.includes('src="' + src + '"'), 'loads ' + src);
  }
  assert.equal(/src="https?:/.test(html), false, 'no remote scripts');
  assert.equal(/href="https?:/.test(html), false, 'no remote links');
});

test('mount fills the template picker, covenant asm, stats and fixtures', () => {
  const { app, nodes } = mounted();
  assert.equal(nodes['template-select'].children.length, 5);
  assert.ok(nodes['locking-asm'].value.includes('OP_'), 'locking asm loaded');
  assert.ok(Number(nodes['stat-bytes'].textContent) > 0, 'stats computed');
  assert.ok(nodes['fixtures-body'].children.length >= 5, 'fixture rows rendered');
  assert.ok(nodes['fixture-select'].children.length >= 5);
  assert.equal(nodes['verdict'].textContent, '');
});

test('running the default vault spend is accepted with a trace', () => {
  const { nodes } = mounted();
  nodes['run-spend'].emit('click');
  assert.match(nodes['verdict'].children[0]._text || '', /accepted/);
  assert.ok(nodes['trace-body'].children.length > 0, 'trace rows rendered');
  assert.equal(nodes['trace-step'].disabled, false);
});

test('editing the locktime below the covenant floor rejects the spend', () => {
  const { nodes } = mounted();
  nodes['tx-locktime'].value = '100';
  nodes['run-spend'].emit('click');
  const badge = nodes['verdict'].children[0]._text;
  assert.match(badge, /rejected/);
  assert.match(nodes['verdict'].children[1]._text, /UNSATISFIED_LOCKTIME/);
});

test('running the fixture battery marks every row', () => {
  const { nodes } = mounted();
  nodes['fixtures-run'].emit('click');
  const rows = nodes['fixtures-body'].children.length;
  let good = 0, bad = 0;
  for (let i = 0; i < rows; i++) {
    const badge = registry.get('fx-badge-' + i);
    if (badge._text === 'as expected') good++;
    else if (badge._text === 'unexpected') bad++;
  }
  assert.equal(bad, 0, 'no unexpected fixture results');
  assert.equal(good, rows);
  assert.match(nodes['summary'].textContent, new RegExp(rows + ' of ' + rows));
});

test('switching templates reloads everything', () => {
  const { app, nodes } = mounted();
  nodes['template-select'].value = 'oracle';
  nodes['template-select'].emit('change');
  assert.match(nodes['covenant-note'].textContent, /oracle/i);
  assert.ok(nodes['fixtures-body'].children.length >= 5);
  assert.match(nodes['locking-asm'].value, /CHECKDATASIGVERIFY/);
});

test('fee line stays live across repeated updates', () => {
  const { nodes } = mounted();
  registry.delete('fee-value');
  nodes['tx-input-value'].emit('input');
  assert.doesNotMatch(nodes['fee-line'].textContent, /unavailable/);
  assert.match(nodes['fee-line'].textContent, /Fee: \d+ sats/);
  nodes['tx-output-value'].value = '90000';
  nodes['tx-output-value'].emit('input');
  assert.doesNotMatch(nodes['fee-line'].textContent, /unavailable/);
});

test('a single fixture run fills the form, verdict and trace', () => {
  const { nodes } = mounted();
  nodes['template-select'].value = 'vault';
  nodes['template-select'].emit('change');
  const btn = nodes['fixtures-body'].children[1].children[4].children[0];
  btn.emit('click');
  assert.ok(nodes['trace-body'].children.length > 0);
  assert.notEqual(registry.get('fx-badge-1')._text, 'pending');
});

test('custom output bytecode mode reveals the hex field', () => {
  const { nodes } = mounted();
  nodes['tx-output-mode'].value = 'custom';
  nodes['tx-output-mode'].emit('change');
  assert.equal(nodes['output-bytecode-row'].hidden, false);
});

test('a garbage locking script reports a compile error, not a crash', () => {
  const { nodes } = mounted();
  nodes['locking-asm'].value = 'OP_DUP OP_NOTREAL <script>alert(1)</script>';
  nodes['locking-asm'].emit('input');
  nodes['run-spend'].emit('click');
  assert.match(nodes['locking-hex-note'].textContent, /Compile error/);
  assert.match(nodes['status'].textContent, /does not compile/);
});

test('script text entered in the editors never becomes markup', () => {
  const { nodes } = mounted();
  nodes['locking-asm'].value = "0x3c7363726970743e";
  nodes['locking-asm'].emit('input');
  nodes['run-spend'].emit('click');
  // All content goes through textContent; the hex view shows bytes only.
  assert.equal(nodes['locking-hex'].textContent.includes('<'), false);
  assert.equal(nodes['verdict'].children.some((c) => String(c._text).includes('<script')), false);
});

test('fee line tracks the value fields', () => {
  const { nodes } = mounted();
  nodes['tx-input-value'].value = '200000';
  nodes['tx-input-value'].emit('input');
  assert.match(nodes['fee-line'].textContent, /105000/);
  nodes['tx-input-value'].value = 'abc';
  nodes['tx-input-value'].emit('input');
  assert.match(nodes['fee-line'].textContent, /unavailable/);
});

test('trace slider selects steps and shows stack contents', () => {
  const { nodes } = mounted();
  nodes['run-spend'].emit('click');
  const posts = nodes['trace-body'].children.length;
  assert.ok(posts > 0);
  nodes['trace-step'].value = String(posts - 1);
  nodes['trace-step'].emit('input');
  assert.match(nodes['step-state'].textContent, /step \d+/);
});

/* -------- pure helpers -------- */

test('parseAmount accepts integers and rejects everything else', () => {
  assert.equal(Studio.parseAmount('12345'), 12345n);
  assert.equal(Studio.parseAmount(' -7 '), -7n);
  assert.throws(() => Studio.parseAmount('12.5'), /whole number/);
  assert.throws(() => Studio.parseAmount(''), /whole number/);
  assert.throws(() => Studio.parseAmount('1e5'), /whole number/);
});

test('cleanHex normalises and rejects bad input', () => {
  assert.equal(Studio.cleanHex(' ab cd '), 'abcd');
  assert.equal(Studio.cleanHex('0xABCD'), 'abcd');
  assert.throws(() => Studio.cleanHex('abc'), /even/);
  assert.throws(() => Studio.cleanHex('zz'), /hexadecimal/);
});

test('specFromTx and txFromSpec round-trip a template transaction', () => {
  const t = T.getTemplate('baton');
  const spec = Studio.specFromTx(t.tx);
  const tx2 = Studio.txFromSpec(spec);
  assert.equal(tx2.inputs[0].value, t.tx.inputs[0].value);
  assert.equal(tx2.outputs[0].token.amount, t.tx.outputs[0].token.amount);
  assert.equal(C_hex(tx2.outputs[0].token.category), C_hex(t.tx.outputs[0].token.category));
  assert.equal(tx2.locktime, t.tx.locktime);
});
function C_hex(b) { return require('../src/crypto.js').bytesToHex(b); }

test('describeResult and formatStep summarise executions', () => {
  const r = require('../src/vm.js').execute({
    lockingScript: require('../src/opcodes.js').compileAsm('OP_RETURN'), unlockingScript: new Uint8Array() });
  assert.match(Studio.describeResult(r), /OP_RETURN/);
  const step = r.trace[0];
  assert.match(Studio.formatStep(step), /step \d+/);
});

test('escapeHtml neutralises markup characters', () => {
  assert.equal(Studio.escapeHtml('<img src=x onerror="y">'),
    '&lt;img src=x onerror=&quot;y&quot;&gt;');
});
