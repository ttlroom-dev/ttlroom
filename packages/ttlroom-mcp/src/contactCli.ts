import { rmSync, mkdtempSync, renameSync, lstatSync, writeFileSync, unlinkSync } from 'node:fs';
import { contactMigration, contactsDir, safeDirectory } from './localPaths.js';
import { dirname } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { endpoint, request, validateProfile } from './ipc.js';
import { resolveOriginPolicy } from './origin.js';
import { Vault, policy, readVaultKey, trustedTerminal, tty, unattended, type Policy } from './contactVault.js';
import { openSealed, readInvite, systemStore } from './contactUnlock.js';
import { grant, unsafe } from './contactGuard.js';
import { pair } from './contactPair.js';
import { ContactManager } from './contacts.js';
import type { TTLRoomToolExecutor } from './tools.js';

export const unlockFlags = {
  keychain: { type: 'boolean' },
  sealed: { type: 'boolean' },
  'vault-key-fd': { type: 'string' },
  'unattended-keyfile': { type: 'boolean' },
} as const;
export type Unlock = { keychain?: boolean | string; 'socket-dir'?: string; profile?: string; sealed?: boolean; 'vault-key-fd'?: string; 'unattended-keyfile'?: boolean };
function unlock(opts: Unlock, create = false, writable = true) {
  const profile = opts.profile ?? '';
  validateProfile(profile);
  const origin = resolveOriginPolicy().configuredOrigin;
  const dir = contactsDir(profile, create);
  const fd = opts['vault-key-fd'];
  if ([opts.sealed, opts.keychain, fd !== undefined, opts['unattended-keyfile']].filter(Boolean).length > 1)
    throw Error('Conflicting unlock options');
  const fresh = create && !lstatSync(join(dir, 'vault.json'), { throwIfNoEntry: false });
  if (fd === undefined && !opts['unattended-keyfile'])
    return openSealed(dir, profile, origin, create, writable, opts.keychain === true ? systemStore : undefined);
  const secret = fd !== undefined ? readVaultKey(Number(fd)) : unattended(dir, fresh);
  try {
    const vault = new Vault(dir, profile, origin, secret, writable);
    try {
      if (fresh) vault.update(() => {}, true);
      vault.load();
      return vault;
    } catch (error) {
      vault.close();
      throw error;
    }
  } finally {
    if (Buffer.isBuffer(secret)) secret.fill(0);
  }
}
export function managerFactory(opts: Unlock) {
  let vault: Vault;
  try {
    vault = unlock(opts, false, false);
  } catch {
    console.error('Contacts locked. Rooms remain available. Unlock Contacts from a trusted terminal.');
    return undefined;
  }
  return (executor: TTLRoomToolExecutor, generation: string) =>
    new ContactManager(
      vault,
      vault.origin,
      opts.profile!,
      generation,
      executor,
      process.env.TTLROOM_CONTACTS_INVITE_TOKEN,
      opts['socket-dir'],
    );
}
// Only an explicit terminal command may move the old directory out of discovery.
export function migrateContacts(opts: Unlock) {
  trustedTerminal();
  const profile = opts.profile!;
  const paths = contactMigration(profile);
  if (!paths.legacy || paths.unified) throw Error('Migration unavailable');
  const source = unlock(opts, false, false);
  let lock = join(paths.from, 'vault.json.lock');
  try { writeFileSync(lock, '', { flag: 'wx', mode: 0o600 }); }
  catch (error) { source.close(); throw error; }
  try {
    const snapshot = source.snapshot();
    safeDirectory(dirname(paths.to), true, paths.root);
    const stage = mkdtempSync(paths.to + '.stage-');
    let promoted = false;
    try {
      const target = openSealed(stage, profile, source.origin, true, true, opts.keychain === true ? systemStore : undefined);
      try {
        target.update((book, metadata) => {
          book.push(...snapshot.book);
          Object.assign(metadata, snapshot.metadata);
        });
        if (!isDeepStrictEqual(target.snapshot(), snapshot) || !isDeepStrictEqual(source.snapshot(), snapshot))
          throw Error('Verification failed');
      } finally { target.close(); }
      const backup = mkdtempSync(paths.from + '.backup-');
      renameSync(paths.from, join(backup, profile));
      try { renameSync(stage, paths.to); promoted = true; }
      catch (error) { renameSync(join(backup, profile), paths.from); throw error; }
      lock = join(backup, profile, 'vault.json.lock');
      return backup;
    } finally {
      if (!promoted) rmSync(stage, { recursive: true, force: true });
    }
  } finally { source.close(); unlinkSync(lock); }
}

export function authorizeAttachment() {
  trustedTerminal();
  return tty('Enable Contacts on this running owner? Type yes: ') === 'yes';
}

export function attachContacts(owner: {
  executor: TTLRoomToolExecutor; generation: string; profile: string; contacts?: ContactManager;
}, opts: Unlock, authorized: boolean) {
  trustedTerminal();
  if (!authorized || owner.contacts || owner.profile !== opts.profile) throw Error('Attachment denied');
  const manager = managerFactory(opts)?.(owner.executor, owner.generation);
  if (manager) {
    owner.contacts = manager;
    manager.start();
  }
  return manager;
}

export const contactsHelp = [
  'ttlroom-mcp contacts list | doctor | migrate',
  'ttlroom-mcp contacts pair | invite | policy | approve-call | pause | resume | revoke <alias>',
].join('\n');

export async function contactCli(args: string[]) {
  trustedTerminal();
  const {
    positionals: [cmd, alias, ...extra],
    values: o,
  } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      ...unlockFlags,
      'invite-fd': { type: 'string' },
      profile: { type: 'string' },
      'socket-dir': { type: 'string' },
      self: { type: 'boolean' },
      join: { type: 'boolean' },
      tool: { type: 'string' },
      'allow-wake': { type: 'boolean' },
      'wake-mode': { type: 'string' },
      'wake-target': { type: 'string' },
      'outbound-approval': { type: 'string' },
      'max-wakes-per-call': { type: 'string' },
      'max-wakes-per-hour': { type: 'string' },
      'max-wakes-per-day': { type: 'string' },
      'max-ttl-seconds': { type: 'string' },
    },
  });
  if (
    extra.length ||
    !cmd ||
    (!['list', 'doctor', 'migrate'].includes(cmd) && (!alias || !/^[a-z][a-z0-9_-]{0,31}$/.test(alias)))
  )
    throw Error('Invalid arguments');
  if (cmd === 'migrate') return console.log('Sealed profile verified. Backup:', migrateContacts(o));
  if (cmd === 'policy' && (o['wake-mode'] === 'fresh' || o['wake-mode'] === 'session') && !o['allow-wake'])
    throw Error('Explicit --allow-wake required');
  let vault: Vault;
  try {
    vault = unlock(o, cmd === 'pair');
  } catch (error) {
    if (cmd === 'doctor') return console.log(JSON.stringify({ unlocked: false, status: 'locked' }));
    console.error('Contacts locked. Check the profile and unlock method. New passphrases must match.');
    throw error;
  }
  try {
    if (cmd === 'pair') {
      try {
        await pair(vault, alias!, o.self ? 'self' : 'external', !!o.join);
      } catch (error) {
        if (error instanceof Error && error.message === 'Alias already exists')
          console.error('Alias already exists. Choose another alias or revoke the existing contact first.');
        throw error;
      }
      console.log('paired');
      return;
    }
    if (cmd === 'invite') {
      if (alias !== 'store' && alias !== 'replace' && alias !== 'revoke') throw Error('Invalid invite action');
      vault.setInvite(alias, alias === 'revoke' ? undefined :
        readInvite(o['invite-fd'] === undefined ? undefined : Number(o['invite-fd'])));
      console.log(alias === 'revoke' ? 'invite_required' : 'Listener invite saved. Both peers need listener access for mutual calls.');
      return;
    }
    const { book, metadata } = vault.snapshot();
    if (cmd === 'list' || cmd === 'doctor') {
      const status = metadata.listener?.token === null ? 'invite_required'
        : book.some(x => x.status === 'active') ? 'paired' : 'offline';
      console.log(
        JSON.stringify(
          cmd === 'doctor'
            ? { unlocked: true, count: book.length, status }
            : book.map(({ alias, kind, status, policy }) => ({ alias, kind, status, policy })),
        ),
      );
      return;
    }
    if (cmd === 'approve-call') {
      const peer = book.find((x) => x.alias === alias && x.status === 'active');
      if (!peer) throw Error('Unavailable');
      const status = await request(endpoint(o.profile!, o['socket-dir']), { method: 'status' });
      if (o.tool && !['ttlroom_create', 'ttlroom_join', 'ttlroom_call', 'ttlroom_send', 'ttlroom_wait', 'ttlroom_close', 'ttlroom_extend'].includes(o.tool))
        throw Error('Invalid approval target');
      const text = o.tool
        ? JSON.stringify(JSON.parse(tty('Approve exact ' + o.tool + ' arguments as JSON (without grant): ')))
        : tty('Approve exact first message for ' + peer.alias + ': ');
      if (!status.ok || typeof status.generation !== 'string' || !text.trim() || (!o.tool && unsafe(text)))
        throw Error('Rejected');
      tty(grant(peer.privateKeyPem, o.tool ? 'tool:' + o.tool : peer.alias, text, status.generation) + '\n', true);
      return;
    }
    vault.update((entries) => {
      const entry = entries.find((x) => x.alias === alias);
      if (!entry) throw Error('Unknown alias');
      if (cmd === 'revoke') {
        entries.splice(entries.indexOf(entry), 1);
        return;
      }
      if (entry.status === 'staged') throw Error('Pair incomplete');
      if (cmd === 'pause' || cmd === 'resume') {
        entry.status = cmd === 'pause' ? 'paused' : 'active';
        return;
      }
      if (cmd !== 'policy') throw Error('Unknown command');
      const p = { ...entry.policy };
      if (o['wake-mode']) p.wakeMode = o['wake-mode'] as Policy['wakeMode'];
      if (o['wake-target']) p.wakeTarget = o['wake-target'];
      if (o['outbound-approval']) p.outboundApproval = o['outbound-approval'] as Policy['outboundApproval'];
      for (const key of ['maxWakesPerCall', 'maxWakesPerHour', 'maxWakesPerDay', 'maxTtlSeconds'] as const) {
        const value = (o as Record<string, unknown>)[key.replace(/[A-Z]/g, (x) => '-' + x.toLowerCase())];
        if (value !== undefined) Object.assign(p, { [key]: Number(value) });
      }
      entry.policy = policy(entry.kind, p);
    });
  } finally {
    vault.close();
  }
}
