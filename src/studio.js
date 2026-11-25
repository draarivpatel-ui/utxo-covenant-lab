/*
 * UTXO Covenant Lab browser workbench.
 *
 * Binds the covenant templates, script assembler, CashVM interpreter,
 * BIP-341 Taproot/MAST module, BIP-141 weight engine, audit exporter and
 * self-test battery to the static page. Classic script loading
 * (globalThis.UTXOStudio) plus CommonJS exports for the test suite. All
 * markup is built with textContent and node creation so user-edited
 * scripts can never inject HTML.
 */
(function (root, factory) {
  var api = factory(
    typeof module === 'object' && module.exports ? require('./vm.js') : root.UTXOVM,
    typeof module === 'object' && module.exports ? require('./opcodes.js') : root.UTXOpcodes,
    typeof module === 'object' && module.exports ? require('./crypto.js') : root.UTXOCrypto,
    typeof module === 'object' && module.exports ? require('./templates.js') : root.UTXOTemplates,
    typeof module === 'object' && module.exports ? require('./taproot.js') : root.UTXOTaproot,
    typeof module === 'object' && module.exports ? require('./fees.js') : root.UTXOFees,
    typeof module === 'object' && module.exports ? require('./audit.js') : root.UTXOAudit,
    typeof module === 'object' && module.exports ? require('./selftests.js') : root.UTXOSelfTests);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOStudio = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (VM, OPC, C, T, TAP, FEES, AUD, ST) {
  'use strict';

  var hex = C.bytesToHex, h2b = C.hexToBytes;
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var MAX_MAST_LEAVES = 8;

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  /* Parse a plain integer field into BigInt; rejects decimals, exponent
    notation, hex and empty fields with a readable message. */
  function parseAmount(text) {
    var s = String(text === undefined ? '' : text).trim();
    if (!/^-?[0-9]+$/.test(s)) throw new Error('Enter a whole number, got ' + JSON.stringify(s));
    return BigInt(s);
  }

  /* Accept hex with spaces or a 0x prefix; reject odd lengths and non hex. */
  function cleanHex(text) {
    var s = String(text === undefined ? '' : text).replace(/^0x/i, '').replace(/[\s_]/g, '');
    if (/[^0-9a-fA-F]/.test(s)) throw new Error('Bytecode must be hexadecimal');
    if (s.length % 2) throw new Error('Hex bytecode needs an even number of digits');
    return s.toLowerCase();
  }

  /* A normalized VM transaction into a serialisable spec the form can edit. */
  function specFromTx(tx) {
    function tok(t) {
      return t ? { category: hex(t.category), commitment: t.commitment === null ? null : hex(t.commitment),
        amount: t.amount.toString(), nft: !!t.nft } : null;
    }
    return {
      version: tx.version, locktime: tx.locktime, inputIndex: tx.inputIndex,
      inputs: tx.inputs.map(function (i) {
        return { value: i.value.toString(), bytecode: hex(i.bytecode), token: tok(i.token),
          outpointTxHash: hex(i.outpointTxHash), outpointIndex: i.outpointIndex, sequence: i.sequence };
      }),
      outputs: tx.outputs.map(function (o) {
        return { value: o.value.toString(), bytecode: hex(o.bytecode), token: tok(o.token) };
      })
    };
  }

  function txFromSpec(spec) {
    function tok(t) {
      return t ? { category: h2b(t.category), commitment: t.commitment === null ? null : h2b(t.commitment),
        amount: BigInt(t.amount), nft: t.nft || null } : null;
    }
    return VM.normalizeTx({
      version: spec.version, locktime: spec.locktime, inputIndex: spec.inputIndex,
      inputs: spec.inputs.map(function (i) {
        return { value: i.value, bytecode: h2b(i.bytecode), token: tok(i.token),
          outpointTxHash: h2b(i.outpointTxHash), outpointIndex: i.outpointIndex, sequence: i.sequence };
      }),
      outputs: spec.outputs.map(function (o) {
        return { value: o.value, bytecode: h2b(o.bytecode), token: tok(o.token) };
      })
    });
  }

  /* A one line summary of an execute() result for the fixture table. */
  function describeResult(result) {
    return result.success ? 'spend accepted' : (result.error || 'script failed').split(':')[0];
  }

  /* Render one trace step into lines for the step viewer. */
  function formatStep(entry) {
    var lines = [
      'step ' + entry.step + '  pc ' + entry.pc + '  ' + entry.source + '  ' + entry.opcode + (entry.executing ? '' : '  (skipped branch)'),
      'stack (' + entry.stack.length + ' item' + (entry.stack.length === 1 ? '' : 's') + ')'
    ];
    entry.stack.forEach(function (b, i) { lines.push('  ' + i + ': 0x' + hex(b)); });
    if (entry.altstack.length) {
      lines.push('altstack (' + entry.altstack.length + ')');
      entry.altstack.forEach(function (b, i) { lines.push('  ' + i + ': 0x' + hex(b)); });
    }
    return lines.join('\n');
  }

  /* Four illustrative MAST leaves: key spend, timelocked backup, a hash
     preimage gate and an oracle-attested path. */
  function defaultMastLeaves() {
    var ownerHash = T.hash160Hex('owner');
    var clawbackHash = T.hash160Hex('clawback');
    var preimageHash = hex(C.sha256(C.utf8ToBytes('utxo covenant lab')));
    var oraclePk = hex(T.pub('oracle'));
    return [
      'OP_DUP OP_HASH160 0x' + ownerHash + ' OP_EQUALVERIFY OP_CHECKSIG',
      '900000 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 0x' + clawbackHash + ' OP_EQUALVERIFY OP_CHECKSIG',
      'OP_SHA256 0x' + preimageHash + ' OP_EQUAL',
      '0x' + oraclePk + ' OP_CHECKDATASIG'
    ];
  }

  function defaultInternalKeyHex() {
    /* x-only internal key: drop the compressed-key parity byte. */
    return hex(T.pub('owner')).slice(2);
  }

  function mount(doc, win) {
    var $ = function (id) { return doc.getElementById(id); };
    var state = {
      template: null, locking: null, result: null, posts: [], spec: null,
      breakpoints: new Set(),
      mast: { leafAsms: defaultMastLeaves(), selected: 0, tree: null, path: [], tampered: false },
      fees: null, bookmarkTimer: null
    };

    function status(text, isError) {
      var el = $('status');
      el.textContent = text;
      if (el.style) el.style.color = isError ? 'var(--error)' : '';
    }

    function node(tag, text, cls) {
      var el = doc.createElement(tag);
      if (cls) el.className = cls;
      if (text !== undefined) el.textContent = text;
      return el;
    }

    function svgNode(tag, attrs) {
      var el = doc.createElementNS(SVG_NS, tag);
      Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, attrs[k]); });
      return el;
    }

    function fillSelect(sel, items, pick) {
      sel.textContent = '';
      items.forEach(function (it, i) {
        var opt = node('option', it.label);
        opt.value = String(it.value === undefined ? i : it.value);
        sel.appendChild(opt);
      });
      if (pick !== undefined) sel.value = String(pick);
    }

    function updateLockingView() {
      try {
        var compiled = OPC.compileAsm($('locking-asm').value);
        state.locking = compiled;
        $('locking-hex').textContent = hex(compiled) || '(empty script)';
        var st = OPC.scriptStats(compiled);
        $('stat-bytes').textContent = String(st.bytes);
        $('stat-ops').textContent = String(st.ops);
        $('stat-pushes').textContent = String(st.pushes);
        $('stat-sigops').textContent = String(st.sigops);
        $('locking-hex-note').textContent = 'Compiled bytecode';
        return compiled;
      } catch (e) {
        state.locking = null;
        $('locking-hex').textContent = '';
        ['stat-bytes', 'stat-ops', 'stat-pushes', 'stat-sigops'].forEach(function (id) { $(id).textContent = '-'; });
        $('locking-hex-note').textContent = 'Compile error: ' + e.message;
        return null;
      }
    }

    function updateFee() {
      try {
        var inV = parseAmount($('tx-input-value').value);
        var outV = parseAmount($('tx-output-value').value);
        var spec = state.specTx;
        var totalIn = inV, totalOut = outV;
        if (spec) {
          totalIn = spec.inputs.reduce(function (a, i, idx) { return a + (idx === 0 ? inV : BigInt(i.value)); }, 0n);
          totalOut = spec.outputs.reduce(function (a, o, idx) { return a + (idx === 0 ? outV : BigInt(o.value)); }, 0n);
        }
        var fee = totalIn - totalOut;
        var n = spec ? spec.inputs.length : 1, m = spec ? spec.outputs.length : 1;
        $('fee-line').textContent = 'Fee: ' + fee.toString() + ' sats across ' + n + ' input' + (n === 1 ? '' : 's') + ' and ' + m + ' output' + (m === 1 ? '' : 's') + '.';
      } catch (e) {
        $('fee-line').textContent = 'Fee: unavailable until the amount fields hold whole numbers.';
      }
    }

    function currentFields() {
      return {
        locktime: Number(parseAmount($('tx-locktime').value)),
        sequence: Number(parseAmount($('tx-sequence').value)),
        inputValue: parseAmount($('tx-input-value').value),
        outputValue: parseAmount($('tx-output-value').value),
        tokenAmount: $('tx-token-amount').disabled ? null : parseAmount($('tx-token-amount').value || '0'),
        outputMode: $('tx-output-mode').value,
        outputBytecode: cleanHex($('tx-output-bytecode').value)
      };
    }

    /* Clone the loaded fixture's transaction and apply the edited fields. */
    function buildTx(lockingBytes) {
      var spec = specFromTx(state.fixture.tx);
      var f = currentFields();
      spec.locktime = f.locktime;
      spec.inputs[0].value = f.inputValue.toString();
      spec.inputs[0].sequence = f.sequence;
      spec.inputs[0].bytecode = hex(lockingBytes);
      spec.outputs[0].value = f.outputValue.toString();
      spec.outputs[0].bytecode = f.outputMode === 'custom' ? f.outputBytecode : hex(lockingBytes);
      if (f.tokenAmount !== null && spec.outputs[0].token) spec.outputs[0].token.amount = f.tokenAmount.toString();
      return txFromSpec(spec);
    }

    function fillFormFromFixture(fx) {
      $('unlocking-asm').value = OPC.decompileAsm(fx.unlockingScript);
      var tx = fx.tx;
      $('tx-locktime').value = String(tx.locktime);
      $('tx-sequence').value = String(tx.inputs[0].sequence);
      $('tx-input-value').value = tx.inputs[0].value.toString();
      $('tx-output-value').value = tx.outputs[0].value.toString();
      var tok = tx.outputs[0].token;
      $('tx-token-amount').value = tok ? tok.amount.toString() : '0';
      $('tx-token-amount').disabled = !tok;
      var same = hex(tx.outputs[0].bytecode) === hex(state.template.lockingScript);
      $('tx-output-mode').value = same ? 'covenant' : 'custom';
      $('tx-output-bytecode').value = hex(tx.outputs[0].bytecode);
      $('output-bytecode-row').hidden = !same ? false : true;
      state.fixture = fx;
      state.specTx = fx.tx;
      updateFee();
    }

    function renderFixtureTable() {
      var body = $('fixtures-body');
      body.textContent = '';
      state.template.fixtures.forEach(function (fx, i) {
        var tr = node('tr');
        var name = node('td', '', 'fixture-name');
        name.appendChild(node('strong', fx.label));
        name.appendChild(node('br'));
        name.appendChild(node('span', fx.note, 'note'));
        tr.appendChild(name);
        tr.appendChild(node('td', fx.expected ? 'unlock' : 'fail'));
        var observed = node('td', 'not run'); observed.id = 'fx-observed-' + i;
        var verdict = node('td');
        var badge = node('span', 'pending', 'badge badge-pending'); badge.id = 'fx-badge-' + i;
        verdict.appendChild(badge);
        tr.appendChild(observed);
        tr.appendChild(verdict);
        var action = node('td');
        var btn = node('button', 'Run');
        btn.addEventListener('click', function () { runFixture(i, true); });
        action.appendChild(btn);
        tr.appendChild(action);
        body.appendChild(tr);
      });
      $('fixtures-note').textContent = state.template.fixtures.length +
        ' fixtures, always run against the template covenant, never the edited script.';
    }

    function runFixture(i, focus) {
      var fx = state.template.fixtures[i];
      var r = VM.execute({ lockingScript: state.template.lockingScript,
        unlockingScript: fx.unlockingScript, tx: fx.tx });
      var ok = r.success === fx.expected;
      var obs = $('fx-observed-' + i); if (obs) obs.textContent = describeResult(r);
      var badge = $('fx-badge-' + i);
      if (badge) { badge.textContent = ok ? 'as expected' : 'unexpected'; badge.className = 'badge ' + (ok ? 'badge-pass' : 'badge-fail'); }
      if (focus) {
        state.result = r;
        fillFormFromFixture(fx);
        renderVerdict(r);
        renderTrace(r);
        status(ok ? fx.label + ' behaved as expected.' : fx.label + ' gave an unexpected result.', !ok);
        scheduleBookmark();
      }
      return ok;
    }

    function runAllFixtures() {
      var pass = 0;
      state.template.fixtures.forEach(function (fx, i) { if (runFixture(i, false)) pass++; });
      $('summary').textContent = pass + ' of ' + state.template.fixtures.length +
        ' fixtures behaved as expected on "' + state.template.name + '".';
      status('Fixture battery finished.');
    }

    function renderVerdict(r) {
      var v = $('verdict');
      v.textContent = '';
      var badge = node('span', r.success ? 'spend accepted' : 'spend rejected',
        'badge ' + (r.success ? 'badge-pass' : 'badge-fail'));
      v.appendChild(badge);
      v.appendChild(doc.createTextNode(' ' + (r.success ? 'Final stack top is truthy after ' + r.steps + ' instructions.' : (r.error || 'Script failed.') + (r.errorOpcode ? ' at ' + r.errorOpcode : ''))));
    }

    /* ---------- trace debugger ---------- */

    function currentStepIndex() {
      return Number($('trace-step').value) || 0;
    }

    function setStepIndex(i) {
      var idx = AUD.clampIndex(i, state.posts);
      if (idx < 0) return;
      var slider = $('trace-step');
      slider.value = String(idx);
      renderStep();
      scheduleBookmark();
    }

    function debugStep(delta) {
      var next = AUD.stepBy(currentStepIndex(), delta, state.posts);
      setStepIndex(next);
      return next;
    }

    function debugToBreakpoint() {
      var next = AUD.nextBreakpoint(state.breakpoints, currentStepIndex(), 1, state.posts);
      if (next < 0) { status('No breakpoints set. Double-click a trace row to add one.'); return -1; }
      setStepIndex(next);
      return next;
    }

    function toggleBreakpointAt(i) {
      state.breakpoints = AUD.toggleBreakpoint(state.breakpoints, i);
      var row = $('trace-row-' + i);
      if (row && row.classList) row.classList.toggle('has-bp', state.breakpoints.has(i));
      return state.breakpoints.has(i);
    }

    function updateDebugButtons() {
      var empty = !state.posts.length;
      ['dbg-reset', 'dbg-back', 'dbg-fwd'].forEach(function (id) { $(id).disabled = empty; });
      $('dbg-next-bp').disabled = empty || state.breakpoints.size === 0;
      $('dbg-toggle-bp').disabled = empty;
      var on = !empty && state.breakpoints.has(currentStepIndex());
      $('dbg-toggle-bp').setAttribute('aria-pressed', on ? 'true' : 'false');
      $('dbg-toggle-bp').textContent = on ? 'Clear breakpoint' : 'Set breakpoint';
    }

    function renderTrace(r) {
      var body = $('trace-body');
      body.textContent = '';
      state.posts = AUD.debugPosts(r.trace);
      state.breakpoints = new Set();
      state.posts.forEach(function (t, i) {
        var tr = node('tr');
        tr.id = 'trace-row-' + i;
        [t.step, t.pc, t.source, t.opcode + (t.phase === 'error' ? ' ' + (t.note || '') : ''),
          t.stack.length, t.executing ? 'yes' : 'no'].forEach(function (c) {
          tr.appendChild(node('td', String(c)));
        });
        var bp = node('td', '', 'bp-cell');
        tr.appendChild(bp);
        tr.addEventListener('click', function () { setStepIndex(i); });
        tr.addEventListener('dblclick', function () { toggleBreakpointAt(i); updateDebugButtons(); });
        body.appendChild(tr);
      });
      var slider = $('trace-step');
      slider.max = String(Math.max(0, state.posts.length - 1));
      slider.value = '0';
      slider.disabled = !state.posts.length;
      updateDebugButtons();
      renderStep();
    }

    function renderStep() {
      var idx = currentStepIndex();
      var t = state.posts[idx];
      $('step-number').textContent = t ? String(t.step) : '0';
      $('step-state').textContent = t ? formatStep(t) : '';
      state.posts.forEach(function (_, i) {
        var row = $('trace-row-' + i);
        if (row && row.classList) {
          row.classList.toggle('is-selected', i === idx);
          row.classList.toggle('has-bp', state.breakpoints.has(i));
        }
      });
      updateDebugButtons();
    }

    function runSpend() {
      var locking = updateLockingView();
      if (!locking) { status('The locking script does not compile.', true); return; }
      var unlocking;
      try { unlocking = OPC.compileAsm($('unlocking-asm').value); }
      catch (e) { status('Unlocking script: ' + e.message, true); return; }
      var tx;
      try { tx = buildTx(locking); }
      catch (e) { status(e.message, true); return; }
      var r = VM.execute({ lockingScript: locking, unlockingScript: unlocking, tx: tx });
      state.result = r;
      state.runTx = tx;
      state.runUnlocking = unlocking;
      renderVerdict(r);
      renderTrace(r);
      renderFees();
      status(r.success ? 'The spend was accepted by the covenant.' : 'The covenant rejected the spend.', !r.success);
      scheduleBookmark();
    }

    function loadTemplate(id) {
      state.template = T.getTemplate(id) || T.getTemplate(T.listIds()[0]);
      var t = state.template;
      $('locking-asm').value = t.asm;
      $('covenant-note').textContent = t.description;
      updateLockingView();
      fillSelect($('fixture-select'), t.fixtures.map(function (f, i) {
        return { value: i, label: f.label };
      }), 0);
      renderFixtureTable();
      var fx = t.fixtures[0];
      fillFormFromFixture(fx);
      state.result = null;
      state.posts = [];
      $('verdict').textContent = '';
      $('trace-body').textContent = '';
      $('step-state').textContent = '';
      $('trace-step').disabled = true;
      $('step-number').textContent = '0';
      $('summary').textContent = t.tagline + ' (' + t.category + '). ' + t.fixtures.length + ' fixtures loaded.';
      status('Loaded ' + t.name + '.');
      updateDebugButtons();
      renderFees();
    }

    /* ---------- Taproot MAST explorer ---------- */

    function readMastLeafFields() {
      var asms = (state.mastFields || []).map(function (ta) { return ta.value; });
      return asms.length ? asms : state.mast.leafAsms;
    }

    function renderMastLeafFields() {
      var host = $('mast-leaves');
      host.textContent = '';
      state.mastFields = [];
      state.mast.leafAsms.forEach(function (asm, i) {
        var wrap = node('div', '', 'mast-leaf-field');
        var label = node('label', 'Leaf ' + i + ' script (tapscript ASM)');
        if (label.htmlFor !== undefined) label.htmlFor = 'mast-leaf-asm-' + i;
        var ta = node('textarea');
        ta.id = 'mast-leaf-asm-' + i;
        ta.rows = 3;
        ta.spellcheck = false;
        ta.value = asm;
        ta.addEventListener('input', function () {
          state.mast.leafAsms = readMastLeafFields();
          rebuildMast(true);
        });
        wrap.appendChild(label);
        wrap.appendChild(ta);
        host.appendChild(wrap);
        state.mastFields.push(ta);
      });
    }

    function compileMastLeaves() {
      return state.mast.leafAsms.map(function (asm) {
        return { script: OPC.compileAsm(asm), leafVersion: 0xc0 };
      });
    }

    function rebuildMast(quiet) {
      try {
        var tree = TAP.buildBalancedTree(compileMastLeaves());
        var key = cleanHex($('mast-internal-key').value);
        if (key.length !== 64) throw new Error('internal key must be 32 bytes of hex');
        state.mast.tree = tree;
        state.mast.tampered = !!$('mast-tamper').checked;
        state.mast.key = key;
        if (state.mast.selected >= TAP.leavesOf(tree).length) state.mast.selected = 0;
        drawMastTree();
        selectMastLeaf(state.mast.selected, true);
        if (!quiet) status('MAST rebuilt: ' + TAP.leavesOf(tree).length + ' leaves committed.');
        scheduleBookmark();
      } catch (e) {
        $('mast-verdict').textContent = 'MAST error: ' + e.message;
        if ($('mast-verdict').style) $('mast-verdict').style.color = 'var(--error)';
      }
    }

    function drawMastTree() {
      var svg = $('mast-svg');
      if (!svg) return;
      var tree = state.mast.tree;
      var layout = TAP.treeLayout(tree);
      var leaves = TAP.leavesOf(tree);
      var W = Math.max(560, leaves.length * 150);
      var H = 110 + layout.depth * 92;
      var pad = 26;

      if (!doc.createElementNS) {
        /* Node test environment has no real SVG: keep the textual proof
           panel authoritative and leave the svg element empty. */
        if (svg.textContent !== undefined) svg.textContent = '';
        return;
      }
      svg.textContent = '';
      svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);

      var pathLeaf = TAP.leavesOf(tree)[state.mast.selected];
      var onPathNodes = {};
      if (pathLeaf) {
        onPathNodes[pathLeaf.index] = true;
        /* mark the chain: the path's sibling nodes plus the spine. The
           spine (leaf to root) is derived by walking the layout. */
        var spine = spineNodeSet(tree, pathLeaf);
        layout.nodes.forEach(function (rec, i) { if (spine.has(rec.node)) onPathNodes[i] = true; });
      }

      var pos = layout.nodes.map(function (rec) {
        return { x: pad + rec.x * (W - pad * 2), y: pad + rec.y * (H - pad * 2) };
      });
      layout.edges.forEach(function (e) {
        var line = svgNode('line', {
          x1: pos[e.from].x, y1: pos[e.from].y, x2: pos[e.to].x, y2: pos[e.to].y,
          'class': 'mast-edge' + ((onPathNodes[e.from] && onPathNodes[e.to]) ? ' on-path' : '')
        });
        svg.appendChild(line);
      });
      layout.nodes.forEach(function (rec, i) {
        var n = rec.node;
        var g = svgNode('g', { 'class': 'mast-node' + (n.type === 'leaf' ? ' leaf' : ' branch') +
          (onPathNodes[i] ? ' on-path' : '') +
          (n === pathLeaf ? ' selected' : '') +
          (n === pathLeaf && state.mast.tampered ? ' tampered' : '') });
        if (n.type === 'leaf') {
          g.setAttribute('tabindex', '0');
          g.setAttribute('focusable', 'true');
          g.setAttribute('role', 'button');
          g.setAttribute('aria-label', 'Select leaf ' + n.index + ' in the Taproot MAST tree');
          g.setAttribute('data-mast-leaf-index', String(n.index));
        }
        var p = pos[i];
        var hashText = hex(n.hash).slice(0, 8);
        if (n.type === 'leaf') {
          g.appendChild(svgNode('rect', { x: p.x - 46, y: p.y - 21, width: 92, height: 42, rx: 8 }));
          var t1 = svgNode('text', { x: p.x, y: p.y - 4 });
          t1.textContent = 'leaf ' + n.index;
          var t2 = svgNode('text', { x: p.x, y: p.y + 11 });
          t2.textContent = hashText + '...';
          g.appendChild(t1); g.appendChild(t2);
          g.addEventListener('click', (function (idx) { return function () { selectMastLeaf(idx); }; })(n.index));
          g.addEventListener('keydown', (function (idx) {
            return function (ev) {
              if (!ev || (ev.key !== 'Enter' && ev.key !== ' ' && ev.key !== 'Spacebar')) return;
              if (ev.preventDefault) ev.preventDefault();
              selectMastLeaf(idx, false, true);
            };
          })(n.index));
        } else {
          g.appendChild(svgNode('circle', { cx: p.x, cy: p.y, r: i === 0 ? 22 : 17 }));
          var t = svgNode('text', { x: p.x, y: p.y + 4 });
          t.textContent = i === 0 ? 'root' : hashText;
          g.appendChild(t);
        }
        svg.appendChild(g);
      });
      state.mast.nodePositions = pos;
    }

    /* The set of tree nodes on the leaf-to-root spine for highlighting. */
    function spineNodeSet(tree, leaf) {
      var set = new Set();
      (function walk(n) {
        if (n === leaf) { set.add(n); return true; }
        if (n.type === 'branch' && (walk(n.left) || walk(n.right))) { set.add(n); return true; }
        return false;
      })(tree);
      return set;
    }

    function selectMastLeaf(index, quietDraw, focusAfter) {
      var tree = state.mast.tree;
      if (!tree) return;
      var leaves = TAP.leavesOf(tree);
      if (index < 0 || index >= leaves.length) return;
      state.mast.selected = index;
      var leaf = leaves[index];
      var path = TAP.merklePath(tree, index);
      state.mast.path = path;
      /* The committed root always comes from the honest tree. With the
         tamper toggle on, the inclusion proof is evaluated against a
         leaf whose first byte was flipped: the fold lands on a different
         root and the verifier reports a mismatch, exactly like a forged
         script-path spend would. */
      var proofLeafHash = leaf.hash;
      var tampered = !!$('mast-tamper').checked;
      if (tampered) {
        var forged = Uint8Array.from(leaf.script);
        if (forged.length) forged[0] = forged[0] ^ 0x01;
        proofLeafHash = TAP.tapLeafHash(forged, leaf.leafVersion);
      }
      var recomputed = TAP.foldPath(proofLeafHash, path);
      var root = state.mast.tree.hash;
      var ok = hex(recomputed) === hex(root);
      var tweaked = TAP.tweakPubkey(h2b(state.mast.key || defaultInternalKeyHex()), root);
      var cb = TAP.controlBlock(h2b(state.mast.key), tweaked.yParity, leaf.leafVersion, path);

      $('mast-root').textContent = hex(root);
      $('mast-tweaked').textContent = tweaked.xHex + ' (parity ' + tweaked.yParity + ')';

      var panel = $('mast-proof');
      panel.textContent = '';
      panel.appendChild(node('div', 'leaf ' + index + '  TapLeaf ' + hex(leaf.hash), 'proof-head'));
      path.forEach(function (s, i) {
        var row = node('div', '', 'proof-step');
        row.appendChild(node('span', 'level ' + (path.length - i) + '  sibling ' + s.side, 'proof-side'));
        row.appendChild(node('span', hex(s.hash) + (s.type === 'leaf' ? '  (leaf)' : '  (branch)')));
        panel.appendChild(row);
      });
      panel.appendChild(node('div', 'recomputed root ' + hex(recomputed), 'proof-step'));
      panel.appendChild(node('div', 'control block (' + cb.length + ' B) ' + hex(cb), 'proof-step'));
      panel.appendChild(node('div', 'P2TR scriptPubKey ' + hex(TAP.scriptPubKey(tweaked.x)), 'proof-step'));

      var v = $('mast-verdict');
      v.textContent = '';
      var badge = node('span', ok ? 'inclusion proof verified' : 'commitment mismatch',
        'badge ' + (ok ? 'badge-pass' : 'badge-fail'));
      v.appendChild(badge);
      v.appendChild(doc.createTextNode(' Leaf ' + index + ' folds to ' +
        (ok ? 'the committed root through ' + path.length + ' sibling(s).' :
          'a different root: the leaf or path was tampered with.')));
      if (v.style) v.style.color = ok ? '' : 'var(--error)';
      if (!quietDraw) drawMastTree();
      if (focusAfter) {
        var svg = $('mast-svg');
        var leafEl = svg && svg.querySelector ? svg.querySelector('[data-mast-leaf-index="' + index + '"]') : null;
        if (leafEl && leafEl.focus) leafEl.focus();
      }
      renderFees();
      scheduleBookmark();
    }

    /* ---------- BIP-141 fee analyzer ---------- */

    function renderFees() {
      var host = $('fee-body');
      if (!host) return;
      var rate = Number($('fee-rate').value) || 10;
      $('fee-rate-out').textContent = String(rate);
      var unlocking, locking = state.locking;
      try { unlocking = OPC.compileAsm($('unlocking-asm').value); } catch (e) { unlocking = new Uint8Array(); }
      if (!locking) locking = new Uint8Array();
      var inputs = 1, outputs = 1;
      try { inputs = Number(parseAmount($('fee-inputs').value)); } catch (e) {}
      try { outputs = Number(parseAmount($('fee-outputs').value)); } catch (e) {}
      inputs = Math.max(1, Math.min(100, inputs));
      outputs = Math.max(0, Math.min(100, outputs));
      var depth = state.mast.path ? state.mast.path.length : 0;
      state.fees = FEES.analyzeSpend({
        inputs: inputs, outputs: outputs,
        unlockingScript: unlocking, lockingScript: locking,
        feeRateSatVb: rate, mastDepth: depth
      });
      host.textContent = '';
      var maxVb = state.fees.priciest.vbytes || 1;
      state.fees.profiles.forEach(function (p) {
        var tr = node('tr', '', p === state.fees.cheapest ? 'fee-best' : null);
        var name = node('td', '', 'fee-name');
        name.appendChild(node('strong', p.name));
        name.appendChild(node('br'));
        name.appendChild(node('span', p.detail.note, 'note'));
        tr.appendChild(name);
        tr.appendChild(node('td', String(p.baseBytes)));
        tr.appendChild(node('td', String(p.witnessBytes)));
        tr.appendChild(node('td', String(p.weight)));
        tr.appendChild(node('td', String(p.vbytes)));
        tr.appendChild(node('td', String(p.feeSats)));
        var share = node('td');
        var bar = node('div', '', 'fee-bar');
        var fill = node('i');
        if (fill.style) fill.style.width = Math.max(4, Math.round((p.vbytes / maxVb) * 100)) + '%';
        bar.appendChild(fill);
        share.appendChild(bar);
        tr.appendChild(share);
        host.appendChild(tr);
      });
      var save = FEES.savingsVs(state.fees.priciest, state.fees.cheapest);
      $('fee-summary').textContent = 'Cheapest profile: ' + state.fees.cheapest.name +
        ' at ' + state.fees.cheapest.vbytes + ' vB (' + state.fees.cheapest.feeSats +
        ' sats at ' + rate + ' sat/vB)' + (save ? ', ' + save.pct + '% lighter than ' +
        state.fees.priciest.name : '') + '. MAST control-block depth: ' + depth + '.';
    }

    /* ---------- audit export, self-tests, bookmarking ---------- */

    function ensureResult() {
      if (state.result) return state.result;
      if (!state.locking) return null;
      try {
        var unlocking = OPC.compileAsm($('unlocking-asm').value);
        var tx = buildTx(state.locking);
        state.result = VM.execute({ lockingScript: state.locking, unlockingScript: unlocking, tx: tx });
        state.runTx = tx;
        state.runUnlocking = unlocking;
      } catch (e) { /* leave result null */ }
      return state.result;
    }

    function exportAudit() {
      var r = ensureResult();
      if (!r) { status('Nothing to audit yet: run a spend first.', true); return null; }
      var bundle = AUD.buildAuditBundle({
        templateId: state.template ? state.template.id : null,
        result: r,
        txSpec: state.runTx ? specFromTx(state.runTx) : null,
        analysis: state.fees ? {
          feeRateSatVb: state.fees.feeRateSatVb,
          mastDepth: state.fees.mastDepth,
          profiles: state.fees.profiles.map(function (p) {
            return { id: p.id, baseBytes: p.baseBytes, witnessBytes: p.witnessBytes,
              weight: p.weight, vbytes: p.vbytes, feeSats: p.feeSats };
          })
        } : null
      });
      var name = AUD.exportFileName(state.template ? state.template.id : null, bundle.checksum);
      var report = AUD.hexReport(bundle);
      $('audit-preview').textContent = report + '\n\n' + bundle.json;
      status('Audit bundle ready: sha256 ' + bundle.checksum.slice(0, 16) + '...');

      try {
        if (win.URL && win.URL.createObjectURL && typeof Blob !== 'undefined' && doc.body) {
          var blob = new Blob([bundle.json + '\n'], { type: 'application/json' });
          var a = node('a');
          a.href = win.URL.createObjectURL(blob);
          a.download = name;
          doc.body.appendChild(a);
          a.click();
          doc.body.removeChild(a);
          win.URL.revokeObjectURL(a.href);
        }
      } catch (e) { /* download is best effort; the preview always shows */ }
      return bundle;
    }

    function runSelfTests() {
      var body = $('selftests-body');
      body.textContent = '';
      var res = ST.runAll();
      res.results.forEach(function (r) {
        var li = node('li');
        li.appendChild(node('span', r.pass ? 'pass' : 'fail', 'badge ' + (r.pass ? 'badge-pass' : 'badge-fail')));
        li.appendChild(node('span', r.name));
        li.appendChild(node('span', String(r.detail), 'st-detail'));
        body.appendChild(li);
      });
      $('selftests-summary').textContent = res.passed + ' of ' + res.total + ' self-tests passed' +
        (res.failed ? ' (' + res.failed + ' FAILED)' : '') + '.';
      status(res.failed ? 'Self-test failures detected.' : 'All self-tests passed.', res.failed > 0);
      return res;
    }

    function makeBookmark() {
      var b = {
        v: 1,
        t: state.template ? state.template.id : null,
        l: $('locking-asm').value,
        u: $('unlocking-asm').value,
        lt: $('tx-locktime').value, seq: $('tx-sequence').value,
        iv: $('tx-input-value').value, ov: $('tx-output-value').value,
        tk: $('tx-token-amount').value, om: $('tx-output-mode').value,
        ob: $('tx-output-bytecode').value,
        step: currentStepIndex(),
        mast: { key: $('mast-internal-key').value, leaves: state.mast.leafAsms.slice(), sel: state.mast.selected },
        rate: $('fee-rate').value
      };
      return b;
    }

    function writeBookmark() {
      try {
        if (win.history && win.history.replaceState) {
          win.history.replaceState(null, '', AUD.encodeBookmark(makeBookmark()));
        }
      } catch (e) { /* file:// or sandboxed frames can refuse */ }
    }

    function scheduleBookmark() {
      if (typeof win.setTimeout === 'function') {
        if (state.bookmarkTimer) win.clearTimeout(state.bookmarkTimer);
        state.bookmarkTimer = win.setTimeout(writeBookmark, 250);
      }
    }

    function applyBookmark(bm) {
      if (!bm || typeof bm !== 'object') return false;
      var touched = false;
      try {
        if (bm.t && T.getTemplate(bm.t)) {
          $('template-select').value = bm.t;
          loadTemplate(bm.t);
          touched = true;
        }
        if (typeof bm.l === 'string' && bm.l) { $('locking-asm').value = bm.l; updateLockingView(); touched = true; }
        if (typeof bm.u === 'string') { $('unlocking-asm').value = bm.u; touched = true; }
        [['tx-locktime', 'lt'], ['tx-sequence', 'seq'], ['tx-input-value', 'iv'],
         ['tx-output-value', 'ov'], ['tx-token-amount', 'tk'], ['tx-output-bytecode', 'ob']].forEach(function (p) {
          if (typeof bm[p[1]] === 'string' && bm[p[1]] !== '') { $(p[0]).value = bm[p[1]]; touched = true; }
        });
        if (typeof bm.om === 'string' && bm.om) {
          $('tx-output-mode').value = bm.om;
          $('output-bytecode-row').hidden = bm.om !== 'custom';
          touched = true;
        }
        updateFee();
        if (bm.mast && Array.isArray(bm.mast.leaves) && bm.mast.leaves.length) {
          state.mast.leafAsms = bm.mast.leaves.slice(0, MAX_MAST_LEAVES).map(String);
          renderMastLeafFields();
          if (typeof bm.mast.key === 'string') $('mast-internal-key').value = bm.mast.key;
          rebuildMast(true);
          if (typeof bm.mast.sel === 'number') selectMastLeaf(bm.mast.sel, true);
          touched = true;
        }
        if (typeof bm.rate === 'string' && bm.rate) { $('fee-rate').value = bm.rate; renderFees(); touched = true; }
        if (typeof bm.l === 'string' || typeof bm.u === 'string') {
          runSpend();
          if (typeof bm.step === 'number') setStepIndex(bm.step);
          touched = true;
        }
        return touched;
      } catch (e) {
        return false;
      }
    }

    function copyShareLink() {
      writeBookmark();
      var hash = '';
      try { hash = win.location && win.location.href ? win.location.href.split('#')[0] + AUD.encodeBookmark(makeBookmark()) : AUD.encodeBookmark(makeBookmark()); } catch (e) { hash = AUD.encodeBookmark(makeBookmark()); }
      var done = function () { status('Share link encodes the whole workbench state in the URL hash.'); };
      try {
        if (win.navigator && win.navigator.clipboard && win.navigator.clipboard.writeText) {
          win.navigator.clipboard.writeText(hash).then(done, function () {
            status('Copy the URL from the address bar: the state is already in it.');
          });
        } else {
          status('Copy the URL from the address bar: the state is already in it.');
        }
      } catch (e) {
        status('Copy the URL from the address bar: the state is already in it.');
      }
    }

    /* ---- wire the page ---- */
    fillSelect($('template-select'), T.listIds().map(function (id) {
      var t = T.getTemplate(id);
      return { value: id, label: t.name };
    }), T.listIds()[0]);
    $('template-select').addEventListener('change', function () { loadTemplate($('template-select').value); scheduleBookmark(); });
    $('fixture-select').addEventListener('change', function () {
      var fx = state.template.fixtures[Number($('fixture-select').value) || 0];
      if (fx) { fillFormFromFixture(fx); status('Loaded fixture fields for editing.'); }
    });
    $('fixtures-run').addEventListener('click', runAllFixtures);
    $('run-spend').addEventListener('click', runSpend);
    $('locking-asm').addEventListener('input', function () { updateLockingView(); renderFees(); scheduleBookmark(); });
    $('unlocking-asm').addEventListener('input', function () { renderFees(); scheduleBookmark(); });
    $('tx-output-mode').addEventListener('change', function () {
      $('output-bytecode-row').hidden = $('tx-output-mode').value !== 'custom';
      scheduleBookmark();
    });
    ['tx-locktime', 'tx-sequence', 'tx-input-value', 'tx-output-value', 'tx-token-amount', 'tx-output-bytecode'].forEach(function (id) {
      $(id).addEventListener('input', function () { updateFee(); scheduleBookmark(); });
    });
    $('trace-step').addEventListener('input', renderStep);
    $('dbg-reset').addEventListener('click', function () { setStepIndex(0); });
    $('dbg-back').addEventListener('click', function () { debugStep(-1); });
    $('dbg-fwd').addEventListener('click', function () { debugStep(1); });
    $('dbg-next-bp').addEventListener('click', debugToBreakpoint);
    $('dbg-toggle-bp').addEventListener('click', function () {
      if (!state.posts.length) return;
      toggleBreakpointAt(currentStepIndex());
      renderStep();
    });
    $('step-state').addEventListener('keydown', function (ev) {
      if (ev && ev.key === 'ArrowLeft') { debugStep(-1); if (ev.preventDefault) ev.preventDefault(); }
      if (ev && ev.key === 'ArrowRight') { debugStep(1); if (ev.preventDefault) ev.preventDefault(); }
    });
    $('trace-step').addEventListener('keydown', function (ev) {
      if (ev && ev.key === 'ArrowLeft') { debugStep(-1); if (ev.preventDefault) ev.preventDefault(); }
      if (ev && ev.key === 'ArrowRight') { debugStep(1); if (ev.preventDefault) ev.preventDefault(); }
    });

    $('mast-add-leaf').addEventListener('click', function () {
      if (state.mast.leafAsms.length >= MAX_MAST_LEAVES) { status('MAST supports up to ' + MAX_MAST_LEAVES + ' leaves in this lab.', true); return; }
      state.mast.leafAsms.push('OP_1');
      renderMastLeafFields();
      rebuildMast();
    });
    $('mast-remove-leaf').addEventListener('click', function () {
      if (state.mast.leafAsms.length <= 1) { status('A MAST needs at least one leaf.', true); return; }
      state.mast.leafAsms.pop();
      if (state.mast.selected >= state.mast.leafAsms.length) state.mast.selected = state.mast.leafAsms.length - 1;
      renderMastLeafFields();
      rebuildMast();
    });
    $('mast-rebuild').addEventListener('click', function () { state.mast.leafAsms = readMastLeafFields(); rebuildMast(); });
    $('mast-tamper').addEventListener('change', rebuildMast);
    $('mast-internal-key').addEventListener('input', rebuildMast);

    ['fee-rate', 'fee-inputs', 'fee-outputs'].forEach(function (id) {
      $(id).addEventListener('input', renderFees);
    });

    $('export-audit').addEventListener('click', exportAudit);
    $('selftests-run').addEventListener('click', runSelfTests);
    $('bookmark-copy').addEventListener('click', copyShareLink);

    $('mast-internal-key').value = defaultInternalKeyHex();
    renderMastLeafFields();
    loadTemplate(T.listIds()[0]);
    rebuildMast(true);

    var restored = false;
    try {
      var bm = win.location && win.location.hash ? AUD.decodeBookmark(win.location.hash) : null;
      if (bm) restored = applyBookmark(bm);
    } catch (e) { restored = false; }
    if (restored) status('Restored workbench state from the URL hash.');

    return {
      state: state, loadTemplate: loadTemplate, runSpend: runSpend,
      runFixture: runFixture, runAllFixtures: runAllFixtures,
      rebuildMast: rebuildMast, selectMastLeaf: selectMastLeaf,
      renderFees: renderFees, debugStep: debugStep,
      toggleBreakpointAt: toggleBreakpointAt, debugToBreakpoint: debugToBreakpoint,
      setStepIndex: setStepIndex, exportAudit: exportAudit,
      runSelfTests: runSelfTests, makeBookmark: makeBookmark,
      applyBookmark: applyBookmark, writeBookmark: writeBookmark,
      defaultMastLeaves: defaultMastLeaves
    };
  }

  return {
    mount: mount, escapeHtml: escapeHtml, parseAmount: parseAmount, cleanHex: cleanHex,
    specFromTx: specFromTx, txFromSpec: txFromSpec, describeResult: describeResult,
    formatStep: formatStep, defaultMastLeaves: defaultMastLeaves,
    defaultInternalKeyHex: defaultInternalKeyHex
  };
});

if (typeof document !== 'undefined' && typeof window !== 'undefined' && typeof UTXOStudio !== 'undefined') {
  UTXOStudio.mount(document, window);
}
