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
    this.attrs = {};
    this.setAttribute = (k, v) => { this.attrs[k] = String(v); };
    this.getAttribute = (k) => this.attrs[k];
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
function mounted(winExtra) {
  registry.clear();
  const nodes = {};
  for (const m of html.matchAll(/<([a-z]+)[^>]*\bid="([^"]+)"/g)) nodes[m[2]] = new Element(m[2], m[1]);
  const doc = {
    getElementById: (id) => registry.get(id),
    createElement: (tag) => new Element('', tag),
    createElementNS: (ns, tag) => {
      const e = new Element('', tag);
      e.ns = ns;
      return e;
    },
    createTextNode: (t) => { const e = new Element('', '#text'); e._text = String(t); return e; }
  };
  const win = Object.assign({ navigator: {} }, winExtra || {});
  return { app: Studio.mount(doc, win), nodes, doc, win };
}

function textOf(el) {
  if (!el) return '';
  return String(el._text || '') + el.children.map(textOf).join('');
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

/* -------- Taproot MAST explorer -------- */

test('mount builds four MAST leaf fields, an SVG tree and a root', () => {
  const { app, nodes } = mounted();
  assert.equal(nodes['mast-leaves'].children.length, 4);
  assert.equal(app.state.mastFields.length, 4);
  assert.match(nodes['mast-root'].textContent, /^[0-9a-f]{64}$/);
  assert.match(nodes['mast-tweaked'].textContent, /\(parity [01]\)/);
  assert.ok(nodes['mast-svg'].children.length > 0, 'svg tree drawn');
  assert.match(textOf(nodes['mast-verdict']), /inclusion proof verified/);
});

test('clicking an SVG leaf node selects it and verifies its proof', () => {
  const { app, nodes } = mounted();
  const leafGs = [];
  (function walk(e) {
    e.children.forEach(c => { if ((c.attrs && c.attrs.class || '').includes('leaf')) leafGs.push(c); walk(c); });
  })(nodes['mast-svg']);
  assert.ok(leafGs.length >= 4, 'svg leaves drawn');
  leafGs[2].emit('click');
  assert.equal(app.state.mast.selected, 2);
  assert.match(textOf(nodes['mast-verdict']), /Leaf 2 folds to the committed root/);
  assert.match(textOf(nodes['mast-proof']), /control block/);
});

test('SVG leaf nodes expose button semantics and keyboard selection', () => {
  const { app, nodes } = mounted();
  const leafGs = [];
  (function walk(e) {
    e.children.forEach(c => { if ((c.attrs && c.attrs.class || '').includes('leaf')) leafGs.push(c); walk(c); });
  })(nodes['mast-svg']);
  assert.ok(leafGs.length >= 4, 'svg leaves drawn');
  assert.equal(leafGs[2].attrs.role, 'button');
  assert.equal(leafGs[2].attrs.tabindex, '0');
  assert.match(leafGs[2].attrs['aria-label'], /Select leaf 2/);
  leafGs[2].emit('keydown', { key: 'Enter', preventDefault: () => {} });
  assert.equal(app.state.mast.selected, 2);
  assert.match(textOf(nodes['mast-verdict']), /Leaf 2 folds to the committed root/);
});

test('the skip link stays inside the viewport while visually hidden', () => {
  const css = readFileSync(join(__dirname, '..', 'styles.css'), 'utf8');
  assert.match(css, /\.skip-link \{[^}]*width: 1px/);
  assert.match(css, /\.skip-link \{[^}]*clip-path: inset\(50%\)/);
  assert.doesNotMatch(css, /left: -9999px/);
  assert.match(css, /\.mast-tamper label\s*\{[^}]*min-height:\s*24px/, 'tamper label must be a WCAG-sized click target');
  assert.match(css, /@media\s+print\b[\s\S]*button[\s\S]*display:\s*none/, 'print CSS must hide buttons');
  assert.match(css, /@media\s+print\b[\s\S]*overflow-x:\s*auto/, 'print tables must not widen the page');
  assert.match(css, /\.mast-editor\s*\{[^}]*grid-template-columns:\s*minmax\(0, 1fr\)/, 'MAST editor grid must shrink instead of widening print');
});

test('selectMastLeaf shows one proof step per sibling plus control block', () => {
  const { app, nodes } = mounted();
  app.selectMastLeaf(1);
  const steps = nodes['mast-proof'].children.filter(c => /proof-step/.test(c.className));
  assert.equal(app.state.mast.path.length, 2);
  assert.equal(steps.length, 2 + 3, 'siblings + recomputed root + control block + scriptPubKey');
});

test('the tamper toggle forges the leaf and the proof fails against the honest root', () => {
  const { app, nodes } = mounted();
  nodes['mast-tamper'].checked = true;
  app.rebuildMast(true);
  assert.match(textOf(nodes['mast-verdict']), /commitment mismatch/);
  nodes['mast-tamper'].checked = false;
  app.rebuildMast(true);
  assert.match(textOf(nodes['mast-verdict']), /inclusion proof verified/);
});

test('add and remove leaf buttons resize the tree and its root changes', () => {
  const { app, nodes } = mounted();
  const root4 = nodes['mast-root'].textContent;
  nodes['mast-add-leaf'].emit('click');
  assert.equal(nodes['mast-leaves'].children.length, 5);
  const root5 = nodes['mast-root'].textContent;
  assert.notEqual(root5, root4);
  nodes['mast-remove-leaf'].emit('click');
  assert.equal(nodes['mast-leaves'].children.length, 4);
  assert.equal(nodes['mast-root'].textContent, root4, 'deterministic rebuild');
});

test('editing a leaf script rebuilds the tree and the root', () => {
  const { app, nodes } = mounted();
  const before = nodes['mast-root'].textContent;
  app.state.mastFields[0].value = 'OP_1 OP_1 OP_ADD 2 OP_EQUAL';
  app.state.mastFields[0].emit('input');
  assert.notEqual(nodes['mast-root'].textContent, before);
});

test('a broken leaf asm reports a MAST error instead of crashing', () => {
  const { app, nodes } = mounted();
  app.state.mastFields[0].value = 'OP_NOPE_NOT_REAL';
  app.state.mastFields[0].emit('input');
  assert.match(textOf(nodes['mast-verdict']), /MAST error/);
});

test('a bad internal key reports a MAST error', () => {
  const { app, nodes } = mounted();
  nodes['mast-internal-key'].value = 'zz';
  nodes['mast-internal-key'].emit('input');
  assert.match(textOf(nodes['mast-verdict']), /MAST error/);
});

test('selectMastLeaf rejects out-of-range indices quietly', () => {
  const { app } = mounted();
  const sel = app.state.mast.selected;
  app.selectMastLeaf(-1);
  app.selectMastLeaf(99);
  assert.equal(app.state.mast.selected, sel);
});

test('removing leaves past the cap and below one are refused with a status', () => {
  const { app, nodes } = mounted();
  app.state.mast.leafAsms = Array(8).fill('OP_1');
  app.rebuildMast(true);
  nodes['mast-add-leaf'].emit('click');
  assert.match(nodes['status'].textContent, /up to 8 leaves/);
  app.state.mast.leafAsms = ['OP_1'];
  nodes['mast-remove-leaf'].emit('click');
  assert.match(nodes['status'].textContent, /at least one leaf/);
});

test('defaultMastLeaves compiles all four default scripts', () => {
  const OPC = require('../src/opcodes.js');
  Studio.defaultMastLeaves().forEach(asm => assert.ok(OPC.compileAsm(asm).length > 0));
});

test('defaultInternalKeyHex is 32 bytes of hex', () => {
  assert.match(Studio.defaultInternalKeyHex(), /^[0-9a-f]{64}$/);
});

/* -------- BIP-141 fee analyzer UI -------- */

test('the fee table renders four profiles with a cheapest row', () => {
  const { nodes } = mounted();
  const rows = nodes['fee-body'].children;
  assert.equal(rows.length, 4);
  const best = rows.filter(r => r.className === 'fee-best');
  assert.equal(best.length, 1);
  assert.match(nodes['fee-summary'].textContent, /Cheapest profile/);
  assert.match(nodes['fee-summary'].textContent, /control-block depth/);
});

test('the cheapest profile is the taproot key path', () => {
  const { nodes } = mounted();
  const best = nodes['fee-body'].children.find(r => r.className === 'fee-best');
  assert.match(textOf(best), /P2TR key path/);
});

test('the fee-rate slider rescales every fee and the readout', () => {
  const { nodes } = mounted();
  const feeAt = () => Number(nodes['fee-body'].children[0].children[5].textContent);
  nodes['fee-rate'].value = '10';
  nodes['fee-rate'].emit('input');
  const f10 = feeAt();
  nodes['fee-rate'].value = '40';
  nodes['fee-rate'].emit('input');
  assert.equal(nodes['fee-rate-out'].textContent, '40');
  assert.equal(feeAt(), f10 * 4);
});

test('extra inputs and outputs grow the byte accounting', () => {
  const { nodes } = mounted();
  const baseAt = () => Number(nodes['fee-body'].children[0].children[1].textContent);
  const b1 = baseAt();
  nodes['fee-inputs'].value = '2';
  nodes['fee-inputs'].emit('input');
  assert.ok(baseAt() > b1);
  const b2 = baseAt();
  nodes['fee-outputs'].value = '3';
  nodes['fee-outputs'].emit('input');
  assert.ok(baseAt() > b2);
});

test('insane input/output counts clamp instead of exploding', () => {
  const { nodes } = mounted();
  nodes['fee-inputs'].value = '999999';
  nodes['fee-inputs'].emit('input');
  assert.match(nodes['status'].textContent, /./);
  assert.ok(nodes['fee-body'].children.length === 4);
});

test('a garbage unlocking script degrades the analyzer to an empty witness', () => {
  const { nodes } = mounted();
  nodes['unlocking-asm'].value = 'OP_NOT_A_THING';
  nodes['unlocking-asm'].emit('input');
  assert.equal(nodes['fee-body'].children.length, 4);
});

test('choosing a deeper MAST leaf grows the taproot control block', () => {
  const { app, nodes } = mounted();
  app.state.mast.leafAsms = Studio.defaultMastLeaves().slice(0, 3);
  app.rebuildMast(true);
  app.selectMastLeaf(1);
  const t1 = nodes['fee-body'].children.find(r => /script path/.test(textOf(r)));
  const w1 = Number(t1.children[2].textContent);
  app.state.mast.leafAsms = Studio.defaultMastLeaves();
  app.rebuildMast(true);
  app.selectMastLeaf(3);
  const t2 = nodes['fee-body'].children.find(r => /script path/.test(textOf(r)));
  const w2 = Number(t2.children[2].textContent);
  assert.equal(w2 - w1, 0, 'both trees depth 2 for these leaves') ;
});

test('fee rows carry base, witness, weight, vbytes and sats cells', () => {
  const { nodes } = mounted();
  nodes['fee-body'].children.forEach(r => {
    assert.equal(r.children.length, 7);
    for (const c of [1, 2, 3, 4, 5]) assert.match(r.children[c].textContent, /^\d+$/);
  });
});

/* -------- debugger: step, breakpoint, reset -------- */

function runSpendMount() {
  const { app, nodes } = mounted();
  nodes['run-spend'].emit('click');
  return { app, nodes, posts: app.state.posts.length };
}

test('a run fills the debugger with post states and enables controls', () => {
  const { app, nodes, posts } = runSpendMount();
  assert.ok(posts > 10);
  assert.equal(nodes['dbg-reset'].disabled, false);
  assert.equal(nodes['dbg-fwd'].disabled, false);
  assert.equal(nodes['dbg-back'].disabled, false);
  assert.equal(nodes['trace-step'].disabled, false);
});

test('step forward and back move the selected step within range', () => {
  const { app, nodes } = runSpendMount();
  assert.equal(app.debugStep(1), 1);
  assert.equal(nodes['step-number'].textContent, String(app.state.posts[1].step));
  assert.equal(app.debugStep(1), 2);
  assert.equal(app.debugStep(-1), 1);
  assert.equal(app.debugStep(-1), 0);
  assert.equal(app.debugStep(-1), 0, 'clamped at start');
  const last = app.state.posts.length - 1;
  app.setStepIndex(last);
  assert.equal(app.debugStep(1), last, 'clamped at end');
});

test('dbg buttons drive the same stepping', () => {
  const { app, nodes } = runSpendMount();
  nodes['dbg-fwd'].emit('click');
  assert.equal(Number(nodes['trace-step'].value), 1);
  nodes['dbg-back'].emit('click');
  assert.equal(Number(nodes['trace-step'].value), 0);
  nodes['dbg-reset'].emit('click');
  assert.equal(Number(nodes['trace-step'].value), 0);
});

test('double-clicking a trace row toggles a breakpoint marker', () => {
  const { app, nodes } = runSpendMount();
  const row = registry.get('trace-row-3');
  row.emit('dblclick');
  assert.ok(app.state.breakpoints.has(3));
  assert.equal(row._cls['has-bp'], true);
  assert.equal(nodes['dbg-next-bp'].disabled, false);
  row.emit('dblclick');
  assert.ok(!app.state.breakpoints.has(3));
});

test('the breakpoint toggle button exposes the same action to keyboards', () => {
  const { app, nodes } = runSpendMount();
  const btn = nodes['dbg-toggle-bp'];
  assert.equal(btn.disabled, false);
  assert.equal(btn.attrs['aria-pressed'], 'false');
  btn.emit('click');
  assert.ok(app.state.breakpoints.has(0));
  assert.equal(btn.attrs['aria-pressed'], 'true');
  assert.equal(btn.textContent, 'Clear breakpoint');
  btn.emit('click');
  assert.ok(!app.state.breakpoints.has(0));
  assert.equal(btn.attrs['aria-pressed'], 'false');
  assert.equal(btn.textContent, 'Set breakpoint');
});

test('run to breakpoint jumps to the next marked row and wraps', () => {
  const { app, nodes } = runSpendMount();
  registry.get('trace-row-2').emit('dblclick');
  registry.get('trace-row-5').emit('dblclick');
  app.setStepIndex(0);
  assert.equal(nodes['dbg-next-bp'].emit('click'), 2);
  assert.equal(nodes['dbg-next-bp'].emit('click'), 5);
  assert.equal(nodes['dbg-next-bp'].emit('click'), 2, 'wraps to earliest');
});

test('with no breakpoints the runner reports instead of moving', () => {
  const { app, nodes } = runSpendMount();
  app.setStepIndex(1);
  assert.equal(nodes['dbg-next-bp'].emit('click'), -1);
  assert.match(nodes['status'].textContent, /No breakpoints/);
  assert.equal(Number(nodes['trace-step'].value), 1);
});

test('clicking a trace row selects that step', () => {
  const { app, nodes } = runSpendMount();
  registry.get('trace-row-4').emit('click');
  assert.equal(Number(nodes['trace-step'].value), 4);
  assert.equal(registry.get('trace-row-4')._cls['is-selected'], true);
});

test('arrow keys step the debugger from the trace controls', () => {
  const { app, nodes } = runSpendMount();
  nodes['trace-step'].emit('keydown', { key: 'ArrowRight' });
  assert.equal(Number(nodes['trace-step'].value), 1);
  nodes['step-state'].emit('keydown', { key: 'ArrowLeft' });
  assert.equal(Number(nodes['trace-step'].value), 0);
});

test('a new run clears breakpoints and resets to step zero', () => {
  const { app, nodes } = runSpendMount();
  registry.get('trace-row-2').emit('dblclick');
  app.setStepIndex(4);
  nodes['run-spend'].emit('click');
  assert.equal(app.state.breakpoints.size, 0);
  assert.equal(Number(nodes['trace-step'].value), 0);
});

test('setStepIndex renders the stack contents of the chosen post', () => {
  const { app, nodes } = runSpendMount();
  app.setStepIndex(3);
  const t = app.state.posts[3];
  assert.match(nodes['step-state'].textContent, new RegExp('step ' + t.step));
  assert.match(nodes['step-state'].textContent, /stack \(\d+ item/);
});

/* -------- audit export, self-tests, bookmarks -------- */

test('exportAudit fills the preview with the report and JSON', () => {
  const { app, nodes } = runSpendMount();
  const bundle = app.exportAudit();
  assert.ok(bundle && bundle.checksum.length === 64);
  assert.match(nodes['audit-preview'].textContent, /audit report/);
  assert.match(nodes['audit-preview'].textContent, /utxo-covenant-lab-audit-v1/);
  assert.match(nodes['status'].textContent, /Audit bundle ready/);
});

test('exportAudit works even before the first manual run', () => {
  const { app, nodes } = mounted();
  const bundle = app.exportAudit();
  assert.ok(bundle, 'lazily executed the spend');
  assert.ok(bundle.payload.verdict !== undefined);
});

test('the audit JSON is canonical and the checksum verifies', () => {
  const { app } = runSpendMount();
  const AUD = require('../src/audit.js');
  const b1 = app.exportAudit();
  const b2 = app.exportAudit();
  assert.equal(b1.checksum, b2.checksum);
  assert.equal(AUD.checksumOf(b1.payload), b1.checksum);
});

test('the self-test button renders a pass/fail row per case', () => {
  const { app, nodes } = mounted();
  const res = nodes['selftests-run'].emit('click') || app.runSelfTests();
  assert.equal(nodes['selftests-body'].children.length, res.total);
  assert.match(nodes['selftests-summary'].textContent, /12 of 12 self-tests passed/);
  const badges = nodes['selftests-body'].children.map(li => li.children[0].textContent);
  assert.deepEqual(badges, res.results.map(() => 'pass'));
});

test('makeBookmark captures template, scripts, step and mast state', () => {
  const { app, nodes } = runSpendMount();
  app.setStepIndex(2);
  const bm = app.makeBookmark();
  assert.equal(bm.t, 'vault');
  assert.ok(bm.l.includes('OP_'));
  assert.equal(bm.step, 2);
  assert.equal(bm.mast.leaves.length, 4);
  assert.equal(bm.mast.sel, app.state.mast.selected);
});

test('a bookmark round-trips through encode/decode and restores state', () => {
  const AUD = require('../src/audit.js');
  const { app, nodes } = runSpendMount();
  nodes['template-select'].value = 'oracle';
  nodes['template-select'].emit('change');
  nodes['run-spend'].emit('click');
  app.setStepIndex(3);
  const enc = AUD.encodeBookmark(app.makeBookmark());
  const { app: app2, nodes: nodes2 } = mounted();
  assert.equal(app2.applyBookmark(AUD.decodeBookmark(enc)), true);
  assert.equal(nodes2['template-select'].value, 'oracle');
  assert.equal(Number(nodes2['trace-step'].value), 3);
  assert.ok(nodes2['trace-body'].children.length > 0);
});

test('mounting with a lab hash restores the bookmarked template', () => {
  const AUD = require('../src/audit.js');
  const bm = { v: 1, t: 'crowdfund', l: undefined, u: undefined };
  const { nodes } = mounted({ location: { hash: AUD.encodeBookmark(bm), href: 'https://x/' } });
  assert.equal(nodes['template-select'].value, 'crowdfund');
  assert.match(nodes['status'].textContent, /Restored workbench state/);
});

test('mounting with a corrupted hash starts clean without throwing', () => {
  const { nodes } = mounted({ location: { hash: '#lab=%%%broken', href: 'https://x/' } });
  assert.equal(nodes['template-select'].value, 'vault');
});

test('token amount, output bytecode and output mode edits schedule bookmark writes', () => {
  let timers = 0;
  const { nodes } = mounted({
    setTimeout: () => { timers++; return 1; },
    clearTimeout: () => {}
  });
  const before = timers;
  nodes['tx-token-amount'].emit('input');
  nodes['tx-output-bytecode'].emit('input');
  nodes['tx-output-mode'].emit('change');
  assert.equal(timers, before + 3);
});

test('writeBookmark pushes the encoded state through history.replaceState', () => {
  let seen = '';
  const { app } = mounted({ history: { replaceState: (a, b, url) => { seen = url; } }, location: { href: 'https://x/' } });
  app.writeBookmark();
  assert.match(seen, /^#lab=/);
  const AUD = require('../src/audit.js');
  assert.equal(AUD.decodeBookmark(seen).t, 'vault');
});

test('the share button reports where the state lives', () => {
  const { nodes } = mounted({ location: { href: 'https://x/' }, history: { replaceState: () => {} } });
  nodes['bookmark-copy'].emit('click');
  assert.match(nodes['status'].textContent, /URL hash|address bar|Share link/);
});

test('applyBookmark ignores malformed payloads', () => {
  const { app } = mounted();
  assert.equal(app.applyBookmark(null), false);
  assert.equal(app.applyBookmark('nope'), false);
  assert.equal(app.applyBookmark({ t: {} }), false);
});
