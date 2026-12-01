'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { configured } = require('./supervise.cjs');

function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fedi-companions-'));
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  function add(name, port, device = name) {
    const dir = path.join(root, 'fedi-companions', name.repeat(64));
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    fs.writeFileSync(path.join(dir, 'sender-session.json'), JSON.stringify({user_id: '@till:example', device_id: device}));
    if (port) fs.writeFileSync(path.join(dir, 'port'), port + '\n');
    return dir;
  }
  return {root, add};
}

test('only enrolled wallets get a companion and a distinct port', t => {
  const {root, add} = setup(t);
  assert.deepEqual(configured(root), []);
  const first = add('a', '35981');
  const second = add('b', '35982');
  add('c');
  assert.deepEqual(configured(root).sort((a, b) => a.port.localeCompare(b.port)),
    [{dir: first, port: '35981'}, {dir: second, port: '35982'}]);
});

test('a restored wallet stays offline even if the backup contains valid enrollment', t => {
  const {root, add} = setup(t);
  add('a', '35981');
  fs.writeFileSync(path.join(root, 'fedi-restore-hold'), '');
  assert.deepEqual(configured(root), []);
});

test('reject ambiguous enrollment before starting any sender', t => {
  const {root, add} = setup(t);
  add('a', '35981');
  const dir = add('b', '35981', 'a');
  assert.throws(() => configured(root), /duplicate port/);
  fs.writeFileSync(path.join(dir, 'port'), '35982');
  assert.throws(() => configured(root), /duplicate sender/);
  fs.chmodSync(dir, 0o755);
  assert.throws(() => configured(root), /private wallet directory/);
});
