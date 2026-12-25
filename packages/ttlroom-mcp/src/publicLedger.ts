import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync,
  unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { randomUUID } from 'node:crypto';

export class HostError extends Error {}

export function privateDir(dir: string) {
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o777) !== 0o700) {
    throw new HostError('UNSAFE_DIRECTORY');
  }
}

export function checkFile(path: string, secret = true) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (stat && (!stat.isFile() ||
      (secret && (stat.nlink !== 1 || stat.uid !== process.getuid?.() || (stat.mode & 0o177) !== 0)))) {
    throw new HostError('UNSAFE_FILE');
  }
  return !!stat;
}

export function checkExecutable(path: string) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat?.isFile() || (stat.uid !== process.getuid?.() && stat.uid !== 0) || (stat.mode & 0o022)) {
    throw new HostError('INVALID_SELECTOR');
  }
}

export function readHostFile(path: string, secret = true) {
  if (!checkFile(path, secret)) throw new HostError('FILE_MISSING');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 256 * 1024 ||
        (secret && (stat.nlink !== 1 || stat.uid !== process.getuid?.() || (stat.mode & 0o177) !== 0))) throw new HostError('UNSAFE_FILE');
    return new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(fd));
  } finally { closeSync(fd); }
}

export function atomicWrite(path: string, data: string) {
  checkFile(path);
  const tmp = path + '.' + randomUUID();
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  renameSync(tmp, path);
  const parent = openSync(dirname(path), 'r');
  try { fsyncSync(parent); } finally { closeSync(parent); }
}

export interface SpendCaps {
  maxCallMicros: number;
  dailyMicros: number;
  monthlyMicros: number;
}

interface Totals {
  time: number;
  day: number;
  month: number;
  overrunMicros?: number;
}

const count = (n: number) => Number.isSafeInteger(n) && n >= 0;
const day = (time: number) => new Date(time).toISOString().slice(0, 10);
const month = (time: number) => day(time).slice(0, 7);

export function initializeLedger(dir: string, now = Date.now()) {
  privateDir(dir);
  const path = join(dir, 'ledger.json');
  if (checkFile(path)) throw new HostError('LEDGER_EXISTS');
  atomicWrite(path, JSON.stringify({ time: now, day: 0, month: 0 }));
}

function isDeadPid(value: string) {
  if (!/^[1-9][0-9]*$/.test(value) || Number(value) > 0x7fffffff) return false;
  try { process.kill(Number(value), 0); }
  catch (error) { return (error as NodeJS.ErrnoException).code === 'ESRCH'; }
  return false;
}

function removeStaleLock(path: string) {
  const original = lstatSync(path);
  const pid = readHostFile(path).trim();
  if (!isDeadPid(pid)) throw new HostError('LEDGER_LOCKED');
  // Serialize recovery of this inode. Never unlink a replacement lock.
  const claim = path + '.' + original.ino;
  writeFileSync(claim, '', { flag: 'wx', mode: 0o600 });
  try {
    if (lstatSync(path).ino !== original.ino || readHostFile(path).trim() !== pid) throw new HostError('LEDGER_LOCKED');
    unlinkSync(path);
  } finally { unlinkSync(claim); }
}

export function acquireLedgerLock(dir: string) {
  const path = join(dir, 'ledger.lock');
  const create = () => writeFileSync(path, String(process.pid), { flag: 'wx', mode: 0o600 });
  try { create(); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw new HostError('LEDGER_LOCKED');
    try {
      removeStaleLock(path);
      create();
    } catch { throw new HostError('LEDGER_LOCKED'); }
  }
  return () => unlinkSync(path);
}

// One host owns the directory. All mutations are synchronous, including the
// durable pre-charge. An interrupted call therefore needs no recovery refund.
export class PublicLedger {
  private readonly path: string;
  private readonly release: () => void;
  private closed = false;

  constructor(dir: string, private readonly caps: SpendCaps, private readonly now = Date.now) {
    privateDir(dir);
    if (![caps.maxCallMicros, caps.dailyMicros, caps.monthlyMicros].every(n => count(n) && n > 0)) {
      throw new HostError('INVALID_CAPS');
    }
    this.path = join(dir, 'ledger.json');
    this.release = acquireLedgerLock(dir);
    try { this.save(this.read()); } catch (e) { this.close(); throw e; }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.release();
  }

  private read(): Totals {
    if (this.closed) throw new HostError('LEDGER_CLOSED');
    let last: Totals;
    try {
      last = JSON.parse(readHostFile(this.path));
      if (!last || Object.keys(last).some(k => !['time', 'day', 'month', 'overrunMicros'].includes(k)) ||
          (last.overrunMicros !== undefined && (!count(last.overrunMicros) || !last.overrunMicros)) ||
          ![last.time, last.day, last.month].every(count) || last.day > last.month) throw new Error();
    } catch { throw new HostError('INVALID_LEDGER'); }
    const time = this.now();
    if (!count(time) || time < last.time) throw new HostError('CLOCK_ROLLBACK');
    return {
      ...last, time, day: day(last.time) === day(time) ? last.day : 0,
      month: month(last.time) === month(time) ? last.month : 0,
    };
  }

  private save(totals: Totals) { atomicWrite(this.path, JSON.stringify(totals)); }

  private fits(totals: Totals) {
    return (totals.overrunMicros ?? 0) <= this.caps.maxCallMicros &&
      totals.day <= this.caps.dailyMicros - this.caps.maxCallMicros &&
      totals.month <= this.caps.monthlyMicros - this.caps.maxCallMicros;
  }

  canReserve() {
    const totals = this.read();
    this.save(totals);
    return this.fits(totals);
  }

  reserve() {
    const totals = this.read();
    if (!this.fits(totals)) throw new HostError('BUDGET_EXHAUSTED');
    const max = this.caps.maxCallMicros;
    this.save({ ...totals, day: totals.day + max, month: totals.month + max });
    let settled = false;
    return (estimate: number) => {
      if (settled || !count(estimate)) throw new HostError('INVALID_SETTLEMENT');
      settled = true;
      const current = this.read();
      // Reconcile in the reservation period. If it rolled over during I/O,
      // charge any excess to the new period and retain the high-water mark.
      const excess = Math.max(0, estimate - max);
      current.day += day(current.time) === day(totals.time) ? estimate - max : excess;
      current.month += month(current.time) === month(totals.time) ? estimate - max : excess;
      if (excess) current.overrunMicros = Math.max(current.overrunMicros ?? 0, estimate);
      if (!count(current.day) || !count(current.month)) throw new HostError('INVALID_LEDGER');
      this.save(current);
      if (excess) throw new HostError('TARIFF_OVERRUN');
    };
  }
}
