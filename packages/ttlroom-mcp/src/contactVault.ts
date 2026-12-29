import * as fs from 'node:fs';
import { createCipheriv, createDecipheriv, createPrivateKey, randomBytes, scryptSync } from 'node:crypto';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  isContactTtl,
  type ContactTtl,
  isValidDoorBytes32,
  isValidDoorPublicKey,
  isValidContactRouteToken,
  isValidContactRingToken,
} from '@ttlroom/crypto';

export interface Policy {
  wakeMode: 'off' | 'fresh' | 'session';
  wakeTarget?: string;
  outboundApproval: 'auto' | 'terminal' | 'chat-if-clean';
  maxWakesPerCall: number;
  maxWakesPerHour: number;
  maxWakesPerDay: number;
  maxTtlSeconds: ContactTtl;
}
export interface Contact {
  alias: string;
  kind: 'external' | 'self';
  status: 'active' | 'paused' | 'staged';
  policy: Policy;
  privateKeyPem: string;
  peerPk: string;
  m: string;
  d: string;
  r: string;
  v: string;
}
export function trustedTerminal() {
  if (
    process.getuid?.() === 0 ||
    ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX'].some((k) => k in process.env)
  )
    throw Error('Trusted terminal required');
}
export function tty(prompt: string, displayOnly = false) {
  const fd = fs.openSync('/dev/tty', 'r+');
  const buf = Buffer.alloc(4096);
  const stty = (...args: string[]) =>
    execFileSync('/bin/stty', args, { stdio: [fd, 'pipe', 'ignore'] })
      .toString()
      .trim();
  try {
    if (displayOnly) {
      fs.writeSync(fd, prompt);
      return '';
    }
    const saved = stty('-g');
    try {
      stty('-echo');
      fs.writeSync(fd, prompt);
      const size = fs.readSync(fd, buf);
      if (!size || buf[size - 1] !== 10) throw Error('Incomplete input');
      return buf.toString('utf8', 0, size - 1);
    } finally {
      stty(saved);
      fs.writeSync(fd, '\n');
    }
  } finally {
    buf.fill(0);
    fs.closeSync(fd);
  }
}
export function readVaultKey(fd: number) {
  if (!Number.isInteger(fd) || fd < 3) throw Error('Invalid fd');
  const bytes = Buffer.alloc(33);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() && !stat.isSocket() && !stat.isFIFO()) throw Error('Invalid fd');
    let i = 0;
    while (i < bytes.length) {
      const count = fs.readSync(fd, bytes, i, bytes.length - i, null);
      if (!count) break;
      i += count;
    }
    if (i !== 32) throw Error('Invalid key size');
    return bytes.subarray(0, 32);
  } catch (e) {
    bytes.fill(0);
    throw e;
  } finally {
    fs.closeSync(fd);
  }
}
export function policy(_kind: Contact['kind'], p: Partial<Policy> = {}): Policy {
  const {
    wakeMode = 'off',
    wakeTarget,
    outboundApproval = 'chat-if-clean',
    maxTtlSeconds = 3600,
  } = p;
  if (
    !['off', 'session', 'fresh'].includes(wakeMode) ||
    !['auto', 'terminal', 'chat-if-clean'].includes(outboundApproval) ||
    !isContactTtl(maxTtlSeconds) ||
    (wakeMode === 'session' &&
      !/^orca_session_id:[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(wakeTarget ?? '')) ||
    (wakeMode === 'fresh' && !/^\/[\w./-]+$/.test(wakeTarget ?? ''))
  )
    throw Error('Invalid policy');
  function cap(value: number | undefined, max: number) {
    if (value === undefined) return max;
    if (!Number.isSafeInteger(value) || value < 0) throw Error('Invalid ceiling');
    return Math.min(value, max);
  }
  return {
    wakeMode,
    ...(wakeMode !== 'off' && { wakeTarget }),
    outboundApproval,
    maxTtlSeconds,
    maxWakesPerCall: cap(p.maxWakesPerCall, 3),
    maxWakesPerHour: cap(p.maxWakesPerHour, 6),
    maxWakesPerDay: cap(p.maxWakesPerDay, 24),
  };
}
export function validateBook(book: Contact[]) {
  const targets = new Map<string, string>();
  const aliases = new Set<string>();
  for (const c of book) {
    if (
      !/^[a-z][a-z0-9_-]{0,31}$/.test(c.alias) ||
      aliases.has(c.alias) ||
      book.length > 32 ||
      !['self', 'external'].includes(c.kind) ||
      !['active', 'paused', 'staged'].includes(c.status)
    )
      throw Error('Invalid contact');
    aliases.add(c.alias);
    // Legacy self records could omit the old automatic default.
    c.policy = policy(c.kind, c.kind === 'self' ? { ...c.policy, outboundApproval: c.policy?.outboundApproval ?? 'auto' } : c.policy);
    if (c.policy.wakeMode === 'session') {
      const target = c.policy.wakeTarget!;
      if (targets.has(target) && (targets.get(target) !== 'self' || c.kind !== 'self'))
        throw Error('Shared trust target');
      targets.set(target, c.kind);
    }
  }
}
function checkKeys(book: Contact[]) {
  for (const c of book) {
    if (
      !isValidDoorPublicKey(c.peerPk) ||
      !isValidContactRouteToken(c.m) ||
      !isValidContactRingToken(c.r) ||
      !isValidDoorBytes32(c.d) ||
      !isValidDoorBytes32(c.v) ||
      typeof c.privateKeyPem !== 'string' ||
      createPrivateKey({ key: c.privateKeyPem, format: 'pem', passphrase: '' }).asymmetricKeyType !== 'ed25519'
    )
      throw Error('Invalid key material');
  }
}
function check(stat: fs.Stats, dir = false) {
  if (
    stat.uid !== process.getuid!() ||
    (stat.mode & 0o7777) !== (dir ? 0o700 : 0o600) ||
    !(dir ? stat.isDirectory() : stat.isFile() && stat.nlink === 1)
  )
    throw Error('Unsafe vault');
}
function read(path: string) {
  const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    check(fs.fstatSync(fd));
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
function write(path: string, bytes: Buffer) {
  const fd = fs.openSync(path, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
export function unattended(dir: string, create = false) {
  console.error('Warning: same-account access to vault.key unlocks all contacts');
  check(fs.lstatSync(dir), true);
  const path = join(dir, 'vault.key');
  if (create && !fs.existsSync(path)) write(path, randomBytes(32));
  return read(path);
}
type Metadata = { listener?: { origin: string; token: string | null } };
export function validateInvite(token: string) {
  if (!/^[!-~]{1,1024}$/.test(token) || /^(ttli_|ttlroom-pair-|ttlroom-grant-)/i.test(token))
    throw Error('Expected reusable listener invite');
  return token;
}
export class Vault {
  private file: string;
  private aad: Buffer;
  private key: Buffer;
  private salt: string;
  private readonly writable: boolean;
  constructor(
    private dir: string,
    profile: string,
    readonly origin: string,
    secret: string | Buffer,
    writable = true,
  ) {
    this.writable = writable;
    check(fs.lstatSync(dir), true);
    this.file = join(dir, 'vault.json');
    this.aad = Buffer.from(JSON.stringify([1, profile, origin]));
    this.salt = fs.lstatSync(this.file, { throwIfNoEntry: false })
      ? JSON.parse(read(this.file).toString()).salt
      : randomBytes(16).toString('base64url');
    if (!secret.length || (Buffer.isBuffer(secret) && secret.length !== 32)) throw Error('Invalid secret');
    this.key =
      typeof secret === 'string'
        ? scryptSync(secret, this.salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })
        : Buffer.from(secret);
  }
  close() {
    this.key.fill(0);
  }
  exists() {
    return !!fs.lstatSync(this.file, { throwIfNoEntry: false });
  }
  assertAvailable(alias: string) {
    if (this.exists() && this.load().some(x => x.alias === alias)) throw Error('Alias already exists');
  }
  stage(entry: Contact) {
    this.update(book => {
      if (book.some(x => x.alias === entry.alias)) throw Error('Alias already exists');
      book.push(entry);
    });
  }
  setInvite(action: 'store' | 'replace' | 'revoke', token?: string) {
    this.update((_, metadata) => {
      if (action === 'store' && metadata.listener?.token) throw Error('Use replace');
      metadata.listener = { origin: this.origin, token: action === 'revoke' ? null : validateInvite(token ?? '') };
    });
  }
  load(): Contact[] {
    return this.snapshot().book;
  }
  snapshot(): { book: Contact[]; metadata: Metadata } {
    const { version, salt, nonce, data, tag } = JSON.parse(read(this.file).toString());
    if (version !== 1 || salt !== this.salt || Buffer.from(nonce, 'base64url').length !== 12)
      throw Error('Invalid vault');
    const cipher = createDecipheriv('aes-256-gcm', this.key, Buffer.from(nonce, 'base64url'), { authTagLength: 16 });
    cipher.setAAD(this.aad);
    cipher.setAuthTag(Buffer.from(tag, 'base64url'));
    const bytes = Buffer.concat([cipher.update(Buffer.from(data, 'base64url')), cipher.final()]);
    try {
      const decoded = JSON.parse(bytes.toString());
      const { book, metadata } = Array.isArray(decoded) ? { book: decoded, metadata: {} } : decoded;
      if (metadata.listener) {
        if (metadata.listener.origin !== this.origin) throw Error('Wrong listener origin');
        if (metadata.listener.token !== null) validateInvite(metadata.listener.token);
      }
      validateBook(book);
      checkKeys(book);
      return { book, metadata };
    } finally {
      bytes.fill(0);
    }
  }
  update(edit: (book: Contact[], metadata: Metadata) => void, exclusive = false) {
    if (!this.writable) throw Error('Read-only daemon vault');
    const lock = this.file + '.lock';
    const temp = this.file + '.' + randomBytes(12).toString('hex');
    write(lock, Buffer.alloc(0));
    try {
      const exists = this.exists();
      if (exclusive && exists) throw Error('Vault already exists');
      const { book, metadata } = exists ? this.snapshot() : { book: [], metadata: {} };
      edit(book, metadata);
      validateBook(book);
      checkKeys(book);
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', this.key, nonce);
      cipher.setAAD(this.aad);
      const entries = book.map(({ alias, kind, status, policy, privateKeyPem, peerPk, m, d, r, v }) => ({
        alias, kind, status, policy, privateKeyPem, peerPk, m, d, r, v,
      }));
      const data = Buffer.concat([
        cipher.update(JSON.stringify(metadata.listener ? { book: entries, metadata } : entries)),
        cipher.final(),
      ]);
      write(
        temp,
        Buffer.from(
          JSON.stringify({
            version: 1,
            salt: this.salt,
            nonce: nonce.toString('base64url'),
            data: data.toString('base64url'),
            tag: cipher.getAuthTag().toString('base64url'),
          }),
        ),
      );
      if (exclusive) fs.linkSync(temp, this.file);
      else fs.renameSync(temp, this.file);
      const fd = fs.openSync(this.dir, 'r');
      try {
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } finally {
      fs.rmSync(temp, { force: true });
      fs.unlinkSync(lock);
    }
  }
}
