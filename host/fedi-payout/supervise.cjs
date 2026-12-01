#!/usr/local/bin/node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

function exists(file) {
  return fs.lstatSync(file, {throwIfNoEntry: false}) !== undefined;
}

function configured(root) {
  if (exists(path.join(root, 'fedi-restore-hold'))) return [];
  const parent = path.join(root, 'fedi-companions');
  if (!exists(parent)) return [];
  const ports = new Set();
  const devices = new Set();
  const entries = [];
  for (const item of fs.readdirSync(parent, {withFileTypes: true})) {
    if (!/^[0-9a-f]{64}$/.test(item.name)) continue;
    const dir = path.join(parent, item.name);
    if (!item.isDirectory() || (fs.statSync(dir).mode & 0o077)) {
      throw new Error('expected a private wallet directory');
    }
    // A directory being enrolled becomes runnable when its port file is installed.
    const portPath = path.join(dir, 'port');
    if (!exists(portPath)) continue;
    const port = fs.readFileSync(portPath, 'utf8').trim();
    if (!/^\d{4,5}$/.test(port) || Number(port) < 1024 || Number(port) > 65535 ||
        String(Number(port)) !== port || ports.has(port)) throw new Error('invalid or duplicate port');
    const {user_id, device_id} = JSON.parse(fs.readFileSync(path.join(dir, 'sender-session.json'), 'utf8'));
    if (!user_id || !device_id) throw new Error('missing sender identity');
    const device = JSON.stringify([user_id, device_id]);
    if (devices.has(device)) throw new Error('duplicate sender device');
    ports.add(port);
    devices.add(device);
    entries.push({dir, port});
  }
  return entries;
}

function supervise(root) {
  let stopping = false;
  const children = new Set();
  const retries = new Set();
  function stop() {
    stopping = true;
    clearInterval(holdCheck);
    for (const retry of retries) clearTimeout(retry);
    for (const child of children) child.kill('SIGTERM');
  }
  function held() {
    try { return exists(path.join(root, 'fedi-restore-hold')); }
    catch { return true; }
  }
  function start(entry) {
    if (stopping || held()) return;
    const child = spawn(process.execPath, [path.join(__dirname, 'server.cjs')], {
      env: {...process.env, FEDI_PAYOUT_DIR: entry.dir, FEDI_PAYOUT_PORT: entry.port},
      stdio: ['ignore', 'inherit', 'inherit'],
    });
    children.add(child);
    child.on('error', () => console.error('Could not launch the Fedi companion.'));
    child.once('close', () => {
      children.delete(child);
      if (stopping || held()) return;
      const timer = setTimeout(() => { retries.delete(timer); start(entry); }, 15000);
      retries.add(timer);
    });
  }
  // Restore is performed with the service stopped. A hold at startup stays in
  // effect for this process even if the file is later removed.
  const entries = configured(root);
  const holdCheck = setInterval(() => {
    if (held()) for (const child of children) child.kill('SIGTERM');
  }, 1000);
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  for (const entry of entries) start(entry);
}

if (require.main === module) {
  try { supervise(process.env.CARD_DATA_DIR || '/data'); }
  catch { console.error('Check the Fedi companion configuration and private directories.'); process.exitCode = 1; }
}
module.exports = {configured};
