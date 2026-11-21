/*
 * UTXO Covenant Lab browser workbench.
 *
 * Binds the covenant templates, script assembler and CashVM interpreter to the
 * static page. Classic script loading (globalThis.UTXOStudio) plus CommonJS
 * exports for the test suite. All markup is built with textContent and node
 * creation so user-edited scripts can never inject HTML.
 */
(function (root, factory) {
  var api = factory(
    typeof module === 'object' && module.exports ? require('./vm.js') : root.UTXOVM,
    typeof module === 'object' && module.exports ? require('./opcodes.js') : root.UTXOpcodes,
    typeof module === 'object' && module.exports ? require('./crypto.js') : root.UTXOCrypto,
    typeof module === 'object' && module.exports ? require('./templates.js') : root.UTXOTemplates);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.UTXOStudio = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (VM, OPC, C, T) {
  'use strict';

  var hex = C.bytesToHex, h2b = C.hexToBytes;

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

  function mount(doc, win) {
    var $ = function (id) { return doc.getElementById(id); };
    var state = { template: null, locking: null, result: null, posts: [], spec: null };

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

    function renderTrace(r) {
      var body = $('trace-body');
      body.textContent = '';
      state.posts = r.trace.filter(function (t) { return t.phase === 'post' || t.phase === 'error'; });
      state.posts.forEach(function (t, i) {
        var tr = node('tr');
        tr.id = 'trace-row-' + i;
        [t.step, t.pc, t.source, t.opcode + (t.phase === 'error' ? ' ' + (t.note || '') : ''),
          t.stack.length, t.executing ? 'yes' : 'no'].forEach(function (c) {
          tr.appendChild(node('td', String(c)));
        });
        body.appendChild(tr);
      });
      var slider = $('trace-step');
      slider.max = String(Math.max(0, state.posts.length - 1));
      slider.value = '0';
      slider.disabled = !state.posts.length;
      renderStep();
    }

    function renderStep() {
      var idx = Number($('trace-step').value) || 0;
      var t = state.posts[idx];
      $('step-number').textContent = t ? String(t.step) : '0';
      $('step-state').textContent = t ? formatStep(t) : '';
      state.posts.forEach(function (_, i) {
        var row = $('trace-row-' + i);
        if (row && row.classList) row.classList.toggle('is-selected', i === idx);
      });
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
      renderVerdict(r);
      renderTrace(r);
      status(r.success ? 'The spend was accepted by the covenant.' : 'The covenant rejected the spend.', !r.success);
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
    }

    /* ---- wire the page ---- */
    fillSelect($('template-select'), T.listIds().map(function (id) {
      var t = T.getTemplate(id);
      return { value: id, label: t.name };
    }), T.listIds()[0]);
    $('template-select').addEventListener('change', function () { loadTemplate($('template-select').value); });
    $('fixture-select').addEventListener('change', function () {
      var fx = state.template.fixtures[Number($('fixture-select').value) || 0];
      if (fx) { fillFormFromFixture(fx); status('Loaded fixture fields for editing.'); }
    });
    $('fixtures-run').addEventListener('click', runAllFixtures);
    $('run-spend').addEventListener('click', runSpend);
    $('locking-asm').addEventListener('input', updateLockingView);
    $('tx-output-mode').addEventListener('change', function () {
      $('output-bytecode-row').hidden = $('tx-output-mode').value !== 'custom';
    });
    ['tx-locktime', 'tx-sequence', 'tx-input-value', 'tx-output-value'].forEach(function (id) {
      $(id).addEventListener('input', updateFee);
    });
    $('trace-step').addEventListener('input', renderStep);

    loadTemplate(T.listIds()[0]);
    return { state: state, loadTemplate: loadTemplate, runSpend: runSpend, runFixture: runFixture, runAllFixtures: runAllFixtures };
  }

  return {
    mount: mount, escapeHtml: escapeHtml, parseAmount: parseAmount, cleanHex: cleanHex,
    specFromTx: specFromTx, txFromSpec: txFromSpec, describeResult: describeResult, formatStep: formatStep
  };
});

if (typeof document !== 'undefined' && typeof window !== 'undefined' && typeof UTXOStudio !== 'undefined') {
  UTXOStudio.mount(document, window);
}
