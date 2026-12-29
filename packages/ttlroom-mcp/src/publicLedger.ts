import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync,
  unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';

export class HostError extends Error {}

const heldGuards = new Set<string>();
function inode(path: string) {
  const { dev, ino } = lstatSync(path, { bigint: true });
  return dev + ':' + ino;
}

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

export function assertNotHeldGuard(path: string) {
  // Even closing a read-only alias would drop this process's POSIX locks.
  if (heldGuards.size && heldGuards.has(inode(path))) throw new HostError('UNSAFE_FILE');
}

export function readHostFile(path: string, secret = true) {
  if (!checkFile(path, secret)) throw new HostError('FILE_MISSING');
  assertNotHeldGuard(path);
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
  dailyRequests?: number;
  monthlyMicros: number;
}

interface Totals {
  time: number;
  day: number;
  month: number;
  requests?: number;
  overrunMicros?: number;
}

const count = (n: number) => Number.isSafeInteger(n) && n >= 0;
const day = (time: number) => new Date(time).toISOString().slice(0, 10);
const month = (time: number) => day(time).slice(0, 7);

export function readLedgerTotals(path: string) {
  let last: Totals;
  try {
    last = JSON.parse(readHostFile(path));
    if (!last || Object.keys(last).some(k => !['time', 'day', 'month', 'requests', 'overrunMicros'].includes(k)) ||
        (last.requests !== undefined && !count(last.requests)) ||
        (last.overrunMicros !== undefined && (!count(last.overrunMicros) || !last.overrunMicros)) ||
        ![last.time, last.day, last.month].every(count) || last.day > last.month) throw new Error();
  } catch { throw new HostError('INVALID_LEDGER'); }
  return last;
}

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

function lockIdentity(path: string) {
  const { ino, mtimeNs } = lstatSync(path, { bigint: true });
  return { ino: String(ino), mtimeNs: String(mtimeNs) };
}

function markerMatches(path: string, pid: string, original: ReturnType<typeof lockIdentity>, guard: string) {
  if (!checkFile(path)) return false;
  try {
    const meta = JSON.parse(readHostFile(path));
    return meta?.v === 1 && meta.guard === guard && Number.isSafeInteger(meta.pid) && meta.pid > 0 && meta.pid <= 0x7fffffff &&
      String(meta.pid) === pid && meta.ino === original.ino && meta.mtimeNs === original.mtimeNs;
  } catch (error) {
    if (error instanceof SyntaxError) return false;
    throw error;
  }
}

function removeStaleLock(path: string, guard: string) {
  const original = lockIdentity(path);
  const value = readHostFile(path);
  // A matching marker belongs to a guarded writer. We already hold its
  // exclusive transaction, so PID reuse cannot keep that writer alive.
  if (markerMatches(path + '.meta', value, original, guard)) {
    unlinkSync(path);
    return;
  }
  const pid = value.trim();
  if (!isDeadPid(pid)) throw new HostError('LEDGER_LOCKED');
  // Serialize recovery of this inode. Never unlink a replacement lock.
  const claim = path + '.' + original.ino;
  writeFileSync(claim, '', { flag: 'wx', mode: 0o600 });
  try {
    if (lockIdentity(path).ino !== original.ino || readHostFile(path).trim() !== pid) throw new HostError('LEDGER_LOCKED');
    unlinkSync(path);
  } finally { unlinkSync(claim); }
}

function guardError(error: unknown) {
  if (error instanceof HostError && error.message === 'LEDGER_LOCKED') return error;
  // Node exposes SQLite's extended result code in errcode. The low byte
  // is the primary code (SQLITE_BUSY = 5, SQLITE_LOCKED = 6).
  const code = ((error as { errcode?: number })?.errcode ?? 0) & 0xff;
  return new HostError(code === 5 || code === 6 ? 'LEDGER_LOCKED' : 'LEDGER_GUARD_FAILED');
}

function openGuard(path: string) {
  const sqlite = process.getBuiltinModule?.('node:sqlite');
  if (!sqlite) throw new HostError('LEDGER_GUARD_FAILED');
  if (!checkFile(path)) {
    try { closeSync(openSync(path, 'wx', 0o600)); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  // From here on use only lstat on the guard, including on re-entry.
  if (!checkFile(path) || (lstatSync(path).mode & 0o777) !== 0o600) throw new HostError('LEDGER_GUARD_FAILED');
  checkFile(path + '-journal');
  if (checkFile(path + '-wal') || checkFile(path + '-shm')) throw new HostError('LEDGER_GUARD_FAILED');
  const key = inode(path);
  if (heldGuards.has(key)) throw new HostError('LEDGER_LOCKED');
  const db = new sqlite.DatabaseSync(path);
  heldGuards.add(key);
  function close() {
    try { db.close(); } finally { heldGuards.delete(key); }
  }
  try {
    db.exec('PRAGMA busy_timeout = 0; BEGIN EXCLUSIVE');
    if (inode(path) !== key) throw new HostError('LEDGER_GUARD_FAILED');
  } catch (error) {
    close();
    throw error;
  }
  function release() {
    try {
      try { db.exec('ROLLBACK'); } finally { close(); }
    } catch (error) { throw guardError(error); }
  }
  return { key, release };
}

// Publishing a FAQ snapshot is independent of the live process's quota ledger.
export function acquirePublishLock(dir: string) {
  privateDir(dir);
  const guard = openGuard(join(dir, 'publish.guard'));
  return { [Symbol.dispose]: guard.release };
}

export function acquireLedgerLock(dir: string) {
  dir = resolve(dir);
  privateDir(dir);
  const path = join(dir, 'ledger.lock');
  const meta = path + '.meta';
  let guard;
  let owner;
  try {
    guard = openGuard(join(dir, 'ledger.guard'));
    checkFile(meta);
    if (checkFile(path)) removeStaleLock(path, guard.key);
    const fd = openSync(path, 'wx', 0o600);
    try {
      try {
        writeFileSync(fd, String(process.pid));
        fsyncSync(fd);
      } finally { closeSync(fd); }
      owner = lockIdentity(path);
      atomicWrite(meta, JSON.stringify({ v: 1, pid: process.pid, guard: guard.key, ...owner }));
    } catch (error) {
      unlinkSync(path);
      throw error;
    }
  } catch (error) {
    guard?.release();
    throw guardError(error);
  }
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    try {
      const current = lockIdentity(path);
      if (current.ino !== owner.ino || current.mtimeNs !== owner.mtimeNs) throw new HostError('LEDGER_GUARD_FAILED');
      // Remove the PID first so an interrupted release leaves no bare PID.
      unlinkSync(path);
      if (checkFile(meta)) unlinkSync(meta);
    } catch (error) { throw guardError(error); }
    finally { guard.release(); }
  };
  // run acquires before reading credentials and transfers ownership once.
  let claimed = false;
  return Object.assign(release, {
    dir,
    [Symbol.dispose]: () => { if (!claimed) release(); },
    claim() {
      if (released || claimed) throw new HostError('LEDGER_LOCKED');
      claimed = true;
      return release;
    },
  });
}

// One host owns the directory. All mutations are synchronous, including the
// durable pre-charge. An interrupted call therefore needs no recovery refund.
export class PublicLedger {
  private readonly path: string;
  private readonly release: () => void;
  private closed = false;
  private readonly local: boolean;

  constructor(source: string | ReturnType<typeof acquireLedgerLock>, private readonly caps: SpendCaps,
    private readonly now = Date.now) {
    this.local = 'provider' in caps && caps.provider === 'Ollama' && caps.dailyRequests !== undefined;
    if (![caps.maxCallMicros, caps.dailyMicros, caps.monthlyMicros].every(n => count(n) && (this.local ? n === 0 : n > 0)) ||
        caps.maxCallMicros > caps.dailyMicros || caps.dailyMicros > caps.monthlyMicros ||
        !count(caps.dailyRequests ?? 1) || (caps.dailyRequests ?? 1) <= 0) {
      throw new HostError('INVALID_CAPS');
    }
    const lock = typeof source === 'string' ? acquireLedgerLock(source) : source;
    this.path = join(lock.dir, 'ledger.json');
    this.release = lock.claim();
    try { this.save(this.read()); } catch (e) { this.close(); throw e; }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.release();
  }

  private read(): Totals {
    if (this.closed) throw new HostError('LEDGER_CLOSED');
    const last = readLedgerTotals(this.path);
    const time = this.now();
    if (!count(time) || time < last.time) throw new HostError('CLOCK_ROLLBACK');
    return {
      ...last, time, day: day(last.time) === day(time) ? last.day : 0,
      requests: day(last.time) === day(time) ? last.requests : undefined,
      month: month(last.time) === month(time) ? last.month : 0,
    };
  }

  private save(totals: Totals) { atomicWrite(this.path, JSON.stringify(totals)); }

  private fits(totals: Totals) {
    if (this.local) return (totals.requests ?? 0) < this.caps.dailyRequests!;
    return (totals.overrunMicros ?? 0) <= this.caps.maxCallMicros &&
      (this.caps.dailyRequests === undefined || (totals.requests ?? 0) < this.caps.dailyRequests) &&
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
    if (this.caps.dailyRequests !== undefined) totals.requests = (totals.requests ?? 0) + 1;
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
