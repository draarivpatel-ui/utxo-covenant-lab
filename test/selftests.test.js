'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const SELF = require('../src/selftests.js');

/* The battery itself is the product under test: run it in Node and
   inspect every reported case. */

test('runAll returns a structured report', () => {
  const report = SELF.runAll();
  assert.ok(report.total >= 12, 'at least a dozen checks');
  assert.equal(report.passed + report.failed, report.total);
  assert.equal(report.results.length, report.total);
  report.results.forEach(r => {
    assert.ok(typeof r.name === 'string' && r.name.length > 0);
    assert.equal(typeof r.pass, 'boolean');
  });
});

test('every self-test passes in Node', () => {
  const report = SELF.runAll();
  const fails = report.results.filter(r => !r.pass);
  assert.deepEqual(fails.map(f => f.name + ': ' + f.detail), []);
  assert.equal(report.failed, 0);
  assert.equal(report.passed, report.total);
});

test('self-test names are unique', () => {
  const report = SELF.runAll();
  const names = report.results.map(r => r.name);
  assert.equal(new Set(names).size, names.length);
});

test('self-tests cover the advertised surfaces', () => {
  const names = SELF.runAll().results.map(r => r.name.toLowerCase()).join(' ');
  assert.match(names, /sha-256|sha256/);
  assert.match(names, /tapleaf|tagged/);
  assert.match(names, /tapbranch|branch/);
  assert.match(names, /tweak|key|control/);
  assert.match(names, /mast|merkle|proof/);
  assert.match(names, /tamper|forg/);
  assert.match(names, /weight|vbyte|segwit|bip.?141/);
  assert.match(names, /covenant|vault|instruction/);
  assert.match(names, /replay|sig/);
  assert.match(names, /audit|checksum/);
});

test('the battery is deterministic', () => {
  const a = SELF.runAll();
  const b = SELF.runAll();
  assert.deepEqual(a.results.map(r => r.pass), b.results.map(r => r.pass));
  assert.deepEqual(a.results.map(r => r.name), b.results.map(r => r.name));
});

test('SELF.all executes the cases and returns result objects', () => {
  const results = SELF.all();
  assert.ok(Array.isArray(results) && results.length >= 12);
  results.forEach(r => {
    assert.ok(typeof r.name === 'string' && r.name.length > 0);
    assert.equal(typeof r.pass, 'boolean');
    assert.ok(r.detail !== undefined);
  });
  assert.equal(results.filter(r => r.pass).length, results.length);
});
