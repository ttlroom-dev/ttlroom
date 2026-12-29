// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import {
  chmodSync, existsSync, linkSync, lstatSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { execSelector } from '../src/publicResponder.js';
import { publicHost } from '../src/publicHost.js';
import { acquireLedgerLock, checkFile, initializeLedger, PublicLedger, readHostFile } from '../src/publicLedger.js';

const cli = resolve(import.meta.dirname, '../dist/cli.mjs');
const example = resolve(import.meta.dirname, '../examples/endpoint.example.json');
const caps = { maxCallMicros: 10, dailyMicros: 20, monthlyMicros: 30 };
const children = new Set<ChildProcess>();
let root: string;
let dir: string;
const file = (name: string) => join(dir, name);
const lock = () => file('ledger.lock');
const meta = () => file('ledger.lock.meta');
const guard = () => file('ledger.guard');
const acquire = () => acquireLedgerLock(dir);
const read = (path: string) => readFileSync(path, 'utf8');
const write = (path: string, text: string) => writeFileSync(path, text, { mode: 0o600 });

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'host-lock-'));
  dir = join(root, 'host');
  for (const key of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(key, undefined);
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  await Promise.all([...children].map(child => terminate(child, 'SIGKILL')));
  rmSync(root, { recursive: true, force: true });
});

function start(args: string[]) {
  const child = spawn(process.execPath, args, { env: {}, stdio: ['ignore', 'pipe', 'pipe'] });
  children.add(child);
  child.once('exit', () => children.delete(child));
  return child;
}

async function terminate(child: ChildProcess, signal: NodeJS.Signals) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exit = once(child, 'exit');
  child.kill(signal);
  return exit;
}

function guardIdentity() {
  const { dev, ino } = lstatSync(guard(), { bigint: true });
  return dev + ':' + ino;
}

function marker(pid: number) {
  if (!existsSync(guard())) write(guard(), '');
  write(lock(), String(pid));
  const { ino, mtimeNs } = lstatSync(lock(), { bigint: true });
  return { v: 1, guard: guardIdentity(), pid, ino: String(ino), mtimeNs: String(mtimeNs) };
}

function initLedger() {
  dir = mkdtempSync(join(root, 'ledger-'));
  initializeLedger(dir);
}

// K1 runs the unchanged legacy and budget cases in publicLedger.test.ts.
it('K2 reclaims a marked lock even when another live process has the recorded PID', () => {
  initLedger();
  const other = start(['-e', 'setInterval(() => {}, 1000)']);
  write(meta(), JSON.stringify(marker(other.pid!)));
  const release = acquire();
  try {
    expect(read(lock())).toBe(String(process.pid));
    expect(other.exitCode).toBeNull();
  } finally { release(); }
});

it('K3 respects an independent SQLite transaction until SIGKILL', async () => {
  initLedger();
  write(guard(), '');
  write(meta(), JSON.stringify(marker(process.pid)));
  const holder = start(['-e', `
    const db = new (require('node:sqlite').DatabaseSync)(process.argv[1]);
    db.exec('BEGIN EXCLUSIVE');
    console.log('ready');
    setInterval(() => db.isOpen, 1000);
  `, guard()]);
  await once(holder.stdout, 'data');
  expect(acquire).toThrow('LEDGER_LOCKED');
  expect(await terminate(holder, 'SIGKILL')).toEqual([null, 'SIGKILL']);
  acquire()();
});

it.each(['ino', 'mtimeNs', 'pid', 'v', 'json'])('K4 rejects a live legacy PID with mismatched %s', key => {
  initLedger();
  const original = marker(process.pid);
  write(meta(), key === 'json' ? '{' : JSON.stringify({ ...original, [key]: 0 }));
  expect(acquire).toThrow('LEDGER_LOCKED');
  expect(read(lock())).toBe(String(process.pid));
});

it('K5 fails closed when SQLite is unavailable, without probing a legacy PID', () => {
  initLedger();
  write(lock(), '12345');
  const kill = vi.spyOn(process, 'kill');
  const load = vi.spyOn(process, 'getBuiltinModule').mockReturnValue(undefined);
  expect(acquire).toThrow('LEDGER_GUARD_FAILED');
  expect(load).toHaveBeenCalledWith('node:sqlite');
  expect(kill).not.toHaveBeenCalled();
  expect(read(lock())).toBe('12345');
  expect(existsSync(meta())).toBe(false);
});

it.each(['corrupt', 'symlink', 'hardlink', 'permissions', 'journal', 'meta'])(
  'fails closed on %s and allows a retry after repair', fault => {
    initLedger();
    write(guard(), fault === 'corrupt' ? 'invalid sqlite' : '');
    if (fault === 'symlink') {
      rmSync(guard());
      symlinkSync(file('ledger.json'), guard());
    }
    if (fault === 'hardlink') linkSync(guard(), file('alias'));
    if (fault === 'permissions') chmodSync(guard(), 0o644);
    if (fault === 'journal') symlinkSync(file('ledger.json'), guard() + '-journal');
    if (fault === 'meta') symlinkSync(file('ledger.json'), meta());
    expect(acquire).toThrow('LEDGER_GUARD_FAILED');
    expect(existsSync(lock())).toBe(false);
    for (const path of [guard(), guard() + '-journal', meta()]) rmSync(path, { force: true });
    acquire()();
  });

function command(action: string, ...args: string[]) {
  return spawnSync(process.execPath, [cli, 'public-host', action, '--dir', dir, ...args],
    { env: {}, encoding: 'utf8', timeout: 10_000 });
}

it('K6/K13/K14 keeps the kernel lock through checks, rollover, aliases and rejected rotation', async () => {
  await publicHost(['init', '--dir', dir, '--config', example], vi.fn());
  let now = Date.now();
  const ledger = new PublicLedger(dir, caps, () => now);
  try {
    const settle = ledger.reserve();
    now += 32 * 86_400_000;
    settle(5);
    expect(ledger.canReserve()).toBe(true);
    const alias = join(root, 'alias');
    symlinkSync(root, alias);
    expect(() => acquireLedgerLock(join(alias, 'host'))).toThrow('LEDGER_LOCKED');
    expect(() => readHostFile(join(alias, 'host', 'ledger.guard'))).toThrow('UNSAFE_FILE');
    expect(checkFile(guard() + '-journal')).toBe(true);
    await publicHost(['check', '--dir', dir], vi.fn());
    const offline = ['--origin', 'http://127.0.0.1:1'];
    expect(command('rotate-key', ...offline).stderr).toContain('STOP_HOST_BEFORE_ROTATION');
    expect(command('run', ...offline).stderr).toContain('LEDGER_LOCKED');
  } finally { ledger.close(); }
}, 20_000);

it('K7 releases both files, keeps the private guard inode and permits reopening', () => {
  initLedger();
  const ledger = new PublicLedger(dir, caps);
  const stat = lstatSync(lock(), { bigint: true });
  const ino = lstatSync(guard()).ino;
  for (const path of [guard(), lock(), meta()]) expect(lstatSync(path).mode & 0o777).toBe(0o600);
  expect(JSON.parse(read(meta()))).toEqual({
    v: 1, guard: guardIdentity(), pid: process.pid, ino: String(stat.ino), mtimeNs: String(stat.mtimeNs),
  });
  ledger.close();
  ledger.close();
  expect(existsSync(lock())).toBe(false);
  expect(existsSync(meta())).toBe(false);
  new PublicLedger(dir, caps).close();
  expect(lstatSync(guard()).ino).toBe(ino);
});

it('locks before reading run config or keys and releases after parse failure', async () => {
  initLedger();
  const release = acquire();
  try {
    await expect(publicHost(['run', '--dir', dir])).rejects.toThrow('LEDGER_LOCKED');
  } finally { release(); }
  await expect(publicHost(['run', '--dir', dir])).rejects.toThrow('FILE_MISSING');
  acquire()();
});

const ledgerScript = ['--experimental-transform-types', '--input-type=module', '-e'];
const ledgerImport = `import { PublicLedger } from ${JSON.stringify(new URL('../src/publicLedger.ts', import.meta.url).href)};`;
it('keeps a precharge across SIGKILL and rejects a suspended writer even past 45 seconds', async () => {
  initLedger();
  const child = start([...ledgerScript, `
    ${ledgerImport}
    const ledger = new PublicLedger(process.argv[1], ${JSON.stringify(caps)});
    ledger.reserve();
    console.log('ready');
    setInterval(() => ledger.canReserve(), 1000);
  `, dir]);
  await once(child.stdout, 'data');
  child.kill('SIGSTOP');
  await delay(46_000);
  expect(acquire).toThrow('LEDGER_LOCKED');
  await terminate(child, 'SIGKILL');
  const recovered = new PublicLedger(dir, caps);
  try {
    expect(JSON.parse(read(file('ledger.json')))).toMatchObject({ day: 10, month: 10 });
  } finally { recovered.close(); }
}, 65_000);

it.each(['acquire', 'release'])('recovers after SIGKILL during %s', phase => {
  initLedger();
  const result = spawnSync(process.execPath, [...ledgerScript, `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    ${ledgerImport}
    const method = process.argv[2] === 'acquire' ? 'renameSync' : 'unlinkSync';
    const original = fs[method];
    fs[method] = (...args) => {
      if (args.at(-1).endsWith('ledger.lock.meta')) process.kill(process.pid, 'SIGKILL');
      return original(...args);
    };
    syncBuiltinESMExports();
    new PublicLedger(process.argv[1], ${JSON.stringify(caps)}).close();
  `, dir, phase], { env: {}, timeout: 10_000 });
  expect(result.signal).toBe('SIGKILL');
  expect(existsSync(lock())).toBe(phase === 'acquire');
  expect(existsSync(meta())).toBe(phase === 'release');
  acquire()();
});

it('K16 starts the stdio MCP without an experimental warning', () => {
  const result = spawnSync(process.execPath, [cli], { env: {}, encoding: 'utf8', timeout: 10_000,
    input: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }) + '\n' });
  expect(result.status).toBe(0);
  expect(JSON.parse(result.stdout).result.serverInfo.name).toBe('ttlroom-mcp');
  expect(result.stderr).not.toContain('ExperimentalWarning');
});

it.each(['unlink', 'rename'])('refuses a second writer after guard replacement by %s', method => {
  initLedger();
  const ledger = new PublicLedger(dir, caps);
  try {
    if (method === 'unlink') rmSync(guard());
    else {
      write(file('replacement'), '');
      renameSync(file('replacement'), guard());
    }
    expect(acquire).toThrow('LEDGER_LOCKED');
    expect(read(lock())).toBe(String(process.pid));
  } finally { ledger.close(); }
});

it('keeps the lock when a claimed handle is disposed', () => {
  initLedger();
  const handle = acquire();
  const ledger = new PublicLedger(handle, caps);
  try {
    handle[Symbol.dispose]();
    expect(acquire).toThrow('LEDGER_LOCKED');
  } finally { ledger.close(); }
  acquire()();
});

it('retains the exclusive transaction when a selector aliases the guard', async () => {
  initLedger();
  const release = acquire();
  try {
    const alias = file('selector');
    linkSync(guard(), alias);
    await expect(execSelector(alias, '{}')).rejects.toThrow('UNSAFE_FILE');
    const probe = spawnSync(process.execPath, ['-e', `
      const db = new (require('node:sqlite').DatabaseSync)(process.argv[1]);
      try { db.exec('BEGIN EXCLUSIVE'); }
      catch (error) { if (error.errcode !== 5) throw error; console.log('busy'); }
      finally { db.close(); }
    `, guard()], { env: {}, encoding: 'utf8', timeout: 5000 });
    expect(probe.status, probe.stderr).toBe(0);
    expect(probe.stdout.trim()).toBe('busy');
  } finally { release(); }
});
