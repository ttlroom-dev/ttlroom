import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, readSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import { Vault, tty, validateInvite } from './contactVault.js';

export interface KeyStore {
  read(account: string): string | undefined;
  save(account: string, passphrase: string): void;
}

function run(file: string, args: string[], input?: string) {
  const { HOME, USER, XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS } = process.env;
  const env = { HOME, USER, XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS };
  const result = spawnSync(file, args, { env, input, timeout: 15000, stdio: ['pipe', 'pipe', 'ignore'] });
  if (result.status !== 0) throw Error('System storage unavailable');
  try {
    return result.stdout.toString().trim();
  } finally {
    result.stdout.fill(0);
  }
}

const service = 'ttlroom.contacts';
export const systemStore: KeyStore = {
  read(account) {
    const value = process.platform === 'darwin'
      ? run('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w'])
      : run('/usr/bin/secret-tool', ['lookup', 'service', service, 'account', account]);
    if (value) return Buffer.from(value, 'base64url').toString();
  },
  save(account, passphrase) {
    // Interactive security parses commands. Only fixed words and base64url fields enter stdin.
    const encoded = Buffer.from(passphrase).toString('base64url');
    if (process.platform === 'darwin')
      run('/usr/bin/security', ['-i'], `add-generic-password -U -s ${service} -a ${account} -w ${encoded}\n`);
    else run('/usr/bin/secret-tool', ['store', '--label=TTLRoom Contacts', 'service', service, 'account', account], encoded);
  },
};

export function openSealed(dir: string, profile: string, origin: string, create: boolean, writable: boolean,
  store?: KeyStore, prompt = tty) {
  const account = createHash('sha256').update(JSON.stringify([profile, origin])).digest('hex');
  function verified(secret: string) {
    const vault = new Vault(dir, profile, origin, secret, writable);
    try {
      vault.load();
      return vault;
    } catch (error) {
      vault.close();
      throw error;
    }
  }
  const exists = lstatSync(join(dir, 'vault.json'), { throwIfNoEntry: false });
  if (!exists && !create) throw Error('Contacts locked');
  if (exists && store) {
    try {
      const saved = store.read(account);
      if (saved) return verified(saved);
    } catch { /* Manual recovery below. */ }
    console.error('Contacts locked. Use your recovery passphrase.');
  }
  const secret = prompt('Vault passphrase: ');
  if (!exists) {
    if (!secret || prompt('Repeat vault passphrase: ') !== secret) throw Error('Passphrases differ');
    console.error('Keep a backup. Losing the passphrase and all saved copies permanently locks Contacts.');
    const fresh = new Vault(dir, profile, origin, secret);
    try {
      fresh.update(() => {}, true);
    } finally {
      fresh.close();
    }
  }
  const vault = verified(secret);
  if (store && writable) {
    try {
      store.save(account, secret);
      if (store.read(account) !== secret) throw Error();
    } catch {
      console.error('System storage unavailable. Keep your passphrase for manual unlock.');
    }
  }
  return vault;
}

export function readInvite(fd?: number) {
  if (fd === undefined) return validateInvite(tty('Reusable listener invite (not pair or bot code): '));
  if (!Number.isSafeInteger(fd) || fd < 3) throw Error('Invalid fd');
  const bytes = Buffer.alloc(1027);
  try {
    let size = 0;
    while (size < bytes.length) {
      const n = readSync(fd, bytes, size, bytes.length - size, null);
      if (!n) break;
      size += n;
    }
    return validateInvite(bytes.toString('utf8', 0, size).replace(/\r?\n$/, ''));
  } finally {
    bytes.fill(0);
    closeSync(fd);
  }
}
