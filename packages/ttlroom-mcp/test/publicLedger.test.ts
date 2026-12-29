import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { initializeLedger, PublicLedger } from '../src/publicLedger.js';

let dir: string;
let now: number;
const caps = { maxCallMicros: 100, dailyMicros: 200, monthlyMicros: 250 };
const open = () => new PublicLedger(dir, caps, () => now);
const path = () => join(dir, 'ledger.json');
const read = () => JSON.parse(readFileSync(path(), 'utf8'));
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'ledger-'));
  now = Date.UTC(2026, 11, 29);
  initializeLedger(dir, now);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

it('reclaims a dead PID only on ESRCH and writes the current PID', () => {
  const lock = join(dir, 'ledger.lock');
  const write = (pid: string) => writeFileSync(lock, pid, { mode: 0o600 });
  for (const invalid of ['', '-1', '0', '1abc', String(process.pid)]) {
    write(invalid);
    expect(open).toThrow('LEDGER_LOCKED');
  }
  write('12345');
  const probe = vi.spyOn(process, 'kill');
  try {
    probe.mockImplementationOnce(() => { throw Object.assign(new Error(), { code: 'EPERM' }); });
    expect(open).toThrow('LEDGER_LOCKED');
    probe.mockImplementationOnce(() => { throw Object.assign(new Error(), { code: 'ESRCH' }); });
    const recovered = open();
    expect(probe).toHaveBeenCalledWith(12345, 0);
    expect(readFileSync(lock, 'utf8')).toBe(String(process.pid));
    recovered.close();
  } finally { probe.mockRestore(); }
});

it('charges before I/O, enforces single writer and never refunds unknown outcomes', () => {
  const ledger = open();
  expect(statSync(path()).mode & 0o777).toBe(0o600);
  expect(open).toThrow('LEDGER_LOCKED');
  const settle = ledger.reserve();
  ledger.reserve();
  expect(read()).toMatchObject({ day: 200, month: 200 });
  expect(() => ledger.reserve()).toThrow('BUDGET_EXHAUSTED');
  settle(50);
  expect(() => settle(0)).toThrow('INVALID_SETTLEMENT');
  ledger.close();
  const recovered = open();
  expect(read()).toMatchObject({ day: 150, month: 150 });
  expect(recovered.canReserve()).toBe(false);
  now += 86_400_000;
  recovered.reserve();
  expect(read()).toMatchObject({ day: 100, month: 250 });
  expect(recovered.canReserve()).toBe(false);
  now = Date.UTC(2027, 0, 1);
  expect(recovered.canReserve()).toBe(true);
  recovered.close();
});

it('retains charge through a stale lock and refuses corrupt, missing and rollback states', () => {
  const ledger = open();
  ledger.reserve();
  expect(open).toThrow('LEDGER_LOCKED');
  expect(read().month).toBe(100);
  now--;
  expect(() => ledger.reserve()).toThrow('CLOCK_ROLLBACK');
  now++;
  ledger.close();
  for (const data of ['{', '{}', '{"time":0,"day":-1,"month":10}']) {
    writeFileSync(path(), data);
    expect(open).toThrow('INVALID_LEDGER');
  }
  unlinkSync(path());
  expect(open).toThrow('INVALID_LEDGER');
});

it('persists the full overrun once, including concurrent settlements, and blocks the next period', () => {
  const ledger = open();
  const first = ledger.reserve();
  const second = ledger.reserve();
  expect(() => first(121)).toThrow('TARIFF_OVERRUN');
  expect(() => first(121)).toThrow('INVALID_SETTLEMENT');
  second(88);
  expect(read()).toMatchObject({ day: 209, month: 209, overrunMicros: 121 });
  ledger.close();
  now = Date.UTC(2027, 0, 1);
  const restarted = open();
  expect(restarted.canReserve()).toBe(false);
  restarted.close();
  const corrected = new PublicLedger(dir, { ...caps, maxCallMicros: 121 }, () => now);
  expect(corrected.canReserve()).toBe(true);
  corrected.close();
});

it('preserves a replacement PID file and releases the guard even when close fails', () => {
  const ledger = open();
  const lock = join(dir, 'ledger.lock');
  renameSync(lock, lock + '.old');
  writeFileSync(lock, String(process.pid), { mode: 0o600 });
  expect(() => ledger.close()).toThrow('LEDGER_GUARD_FAILED');
  expect(readFileSync(lock, 'utf8')).toBe(String(process.pid));
  expect(open).toThrow('LEDGER_LOCKED');
  unlinkSync(lock);
  open().close();
});

it('counts attempts before I/O, preserves the old uncapped format and resets at UTC midnight', () => {
  const legacy = open();
  legacy.reserve()(1);
  legacy.close();
  expect(read()).not.toHaveProperty('requests');
  const ledger = new PublicLedger(dir, { ...caps, dailyRequests: 1 }, () => now);
  try {
    const settle = ledger.reserve();
    expect(ledger.canReserve()).toBe(false);
    settle(1);
    expect(() => ledger.reserve()).toThrow('BUDGET_EXHAUSTED');
    now += 86_400_000;
    expect(ledger.canReserve()).toBe(true);
    ledger.reserve();
    expect(read().requests).toBe(1);
  } finally { ledger.close(); }
});
