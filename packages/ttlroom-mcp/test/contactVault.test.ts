import { attachContacts, migrateContacts } from '../src/contactCli';
import * as vaultModule from '../src/contactVault';
import { contactsDir } from '../src/localPaths';
import { watch } from '../src/owner';
import { endpoint, request } from '../src/ipc';
import { openSealed, readInvite, systemStore, type KeyStore } from '../src/contactUnlock';
import { expect, it, onTestFinished, vi } from 'vitest';
import * as fs from 'node:fs';
import { randomBytes, randomUUID } from 'node:crypto';
import { Vault, policy, readVaultKey, validateBook, type Contact } from '../src/contactVault';
function dir() {
  const path = fs.mkdtempSync('/tmp/contact-');
  onTestFinished(() => fs.rmSync(path, { force: true, recursive: true }));
  return path;
}
it('seals, rotates nonce, binds AAD and rejects unsafe files and conflicting writers', () => {
  const path = dir(),
    file = path + '/vault.json';
  const vault = new Vault(path, 'p', 'https://relay.example', 'passphrase');
  vault.update(() => {});
  const first = fs.readFileSync(file, 'utf8');
  vault.update(() => {});
  expect(fs.readFileSync(file, 'utf8')).not.toBe(first);
  expect(fs.statSync(file).mode & 511).toBe(384);
  expect(vault.load()).toEqual([]);
  expect(() => new Vault(path, 'p', 'https://relay.example', 'wrong').load()).toThrow();
  expect(() => new Vault(path, 'q', 'https://relay.example', 'passphrase').load()).toThrow();
  fs.writeFileSync(file + '.lock', '');
  expect(() => vault.update(() => {})).toThrow();
  fs.renameSync(file, file + '.old');
  fs.symlinkSync(file + '.old', file);
  expect(() => vault.load()).toThrow();
});
it('unlocks with a supervisor key and closes its descriptor', () => {
  const path = dir(),
    key = randomBytes(32);
  fs.writeFileSync(path + '/key', key);
  const fd = fs.openSync(path + '/key', 'r');
  new Vault(path, 'p', 'https://relay.example', readVaultKey(fd)).update(() => {});
  expect(() => fs.fstatSync(fd)).toThrow();
  expect(new Vault(path, 'p', 'https://relay.example', key).load()).toEqual([]);
});
it('limits wake ceilings, defaults to pull and separates standing trust groups', () => {
  expect(policy('self').outboundApproval).toBe('chat-if-clean');
  expect(policy('external')).toMatchObject({ wakeMode: 'off', outboundApproval: 'chat-if-clean' });
  expect(policy('external', { maxWakesPerCall: 4, maxWakesPerHour: 8, maxWakesPerDay: 25 })).toMatchObject({
    maxWakesPerCall: 3,
    maxWakesPerHour: 6,
    maxWakesPerDay: 24,
  });
  expect(() => policy('self', { maxTtlSeconds: 7200 as 300 })).toThrow();
  const target = 'orca_session_id:' + randomUUID();
  const entry = (alias: string, kind: Contact['kind']) =>
    ({ alias, kind, status: 'active', policy: policy(kind, { wakeMode: 'session', wakeTarget: target }) }) as Contact;
  for (const kind of ['self', 'external'] as const)
    expect(() => validateBook([entry('a', 'external'), entry('b', kind)])).toThrow();
  expect(() => validateBook([entry('a', 'self'), entry('b', 'self')])).not.toThrow();
});


const relay = 'https://relay.example';
it('rejects a typo or interruption at either prompt before creating a vault', () => {
  const path = dir();
  for (const values of [[], ['first'], ['first', 'second']]) {
    expect(() => openSealed(path, 'p', relay, true, true, undefined, () => {
      const value = values.shift();
      if (!value) throw Error('cancel');
      return value;
    })).toThrow();
    expect(fs.readdirSync(path)).toEqual([]);
  }
});

it('reopens sealed data, rejects concurrent creation and preserves the previous file on a wrong passphrase', () => {
  const path = dir();
  let prompts = 0;
  const vault = openSealed(path, 'p', relay, true, true, undefined, () => { prompts++; return 'correct'; });
  expect(prompts).toBe(2);
  expect(vault.load()).toEqual([]);
  const before = fs.readFileSync(path + '/vault.json');
  expect(() => vault.update(() => {}, true)).toThrow('already exists');
  expect(() => openSealed(path, 'p', relay, true, true, undefined, () => 'typo')).toThrow();
  expect(fs.readFileSync(path + '/vault.json')).toEqual(before);
  vault.close();
});

it('verifies a saved passphrase and lets a locked backend fall back to manual recovery', () => {
  const path = dir();
  let saved = '';
  const store: KeyStore = { read: () => saved, save: (_, secret) => { saved = secret; } };
  openSealed(path, 'p', relay, true, true, store, () => 'correct').close();
  openSealed(path, 'p', relay, false, false, store, () => { throw Error('unexpected prompt'); }).close();
  store.read = () => { throw Error('locked'); };
  openSealed(path, 'p', relay, false, false, store, () => 'correct').close();
  expect(() => openSealed(path, 'p', relay, false, false, store, () => { throw Error('cancel'); })).toThrow('cancel');
});

it('stores only encrypted exact-origin listener credentials and persists revocation', () => {
  const path = dir(), key = randomBytes(32);
  const vault = new Vault(path, 'p', relay, key);
  vault.update(() => {});
  for (const code of ['ttli_bad', 'ttlroom-pair-v1.bad', '']) expect(() => vault.setInvite('store', code)).toThrow();
  fs.writeFileSync(path + '/input', 'listener-secret\n');
  const fd = fs.openSync(path + '/input', 'r');
  vault.setInvite('store', readInvite(fd));
  expect(() => fs.fstatSync(fd)).toThrow();
  expect(fs.readFileSync(path + '/vault.json', 'utf8')).not.toContain('listener-secret');
  expect(() => new Vault(path, 'p', relay + ':8443', key).load()).toThrow();
  expect(() => vault.setInvite('store', 'second')).toThrow();
  vault.setInvite('replace', 'replacement');
  vault.update(() => {});
  expect(vault.snapshot().metadata.listener).toEqual({ origin: relay, token: 'replacement' });
  vault.setInvite('revoke');
  expect(vault.snapshot().metadata.listener?.token).toBeNull();
});

it('keeps the live executor when locked and attaches only once with trusted authorization', async () => {
  const home = dir();
  if (process.getuid?.() === 0) {
    // Do not simulate trusted authorization as root.
    const { attachContacts } = await import('../src/contactCli');
    expect(() => attachContacts({} as never, {}, true)).toThrow('Trusted terminal');
    return;
  }
  vi.stubEnv('HOME', home);
  vi.stubEnv('XDG_CONFIG_HOME', home + '/config');
  onTestFinished(() => {
    vi.unstubAllEnvs();
  });
  const { attachContacts, managerFactory } = await import('../src/contactCli');
  const { TTLRoomToolExecutor } = await import('../src/tools');
  const { resolveOriginPolicy } = await import('../src/origin');
  const executor = new TTLRoomToolExecutor();
  const owner = { executor, generation: 'same', profile: 'p' };
  expect(managerFactory({ profile: 'p', keychain: true })).toBeUndefined();
  expect(owner.executor).toBe(executor);
  vi.stubEnv('ORCA_TERMINAL_HANDLE', 'untrusted');
  expect(() => attachContacts(owner, { profile: 'p' }, true)).toThrow('Trusted terminal');
  for (const name of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(name, undefined);
  expect(() => attachContacts(owner, { profile: 'p' }, false)).toThrow('Attachment denied');
  const path = home + '/.ttlroom-contacts/p';
  fs.mkdirSync(path, { recursive: true, mode: 0o700 });
  const key = randomBytes(32);
  const vault = new Vault(path, 'p', resolveOriginPolicy().configuredOrigin, key);
  vault.update(() => {});
  vault.close();
  fs.writeFileSync(home + '/input', key);
  const opts = { profile: 'p', 'vault-key-fd': String(fs.openSync(home + '/input', 'r')) };
  const manager = attachContacts(owner, opts, true);
  onTestFinished(() => manager?.stop());
  expect(manager).toBeDefined();
  expect(owner.executor).toBe(executor);
  expect(() => attachContacts(owner, opts, true)).toThrow('Attachment denied');
});

it('rewraps explicitly, preserves the backup and attaches only after authorization to a live owner', async () => {
  const home = dir();
  vi.stubEnv('HOME', home);
  vi.stubEnv('XDG_CONFIG_HOME', home + '/config');
  vi.stubEnv('TTLROOM_API_URL', 'https://ttlroom.dev');
  for (const key of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(key, undefined);
  onTestFinished(() => { vi.unstubAllEnvs(); vi.restoreAllMocks(); });
  const legacy = home + '/.ttlroom-contacts/demo';
  fs.mkdirSync(legacy, { recursive: true, mode: 0o700 });
  const vault = new Vault(legacy, 'demo', 'https://ttlroom.dev', 'old');
  vault.setInvite('revoke');
  vault.close();
  const original = fs.readFileSync(legacy + '/vault.json');
  expect(contactsDir('demo')).toBe(legacy);
  let stored = 'old';
  vi.spyOn(systemStore, 'read').mockImplementation(() => stored);
  vi.spyOn(systemStore, 'save').mockImplementation((_, secret) => { stored = secret; });
  vi.spyOn(vaultModule, 'tty').mockReturnValueOnce('new').mockReturnValueOnce('different').mockReturnValue('new');
  const opts = { profile: 'demo', keychain: true, 'socket-dir': home + '/ipc' };
  expect(() => migrateContacts(opts)).toThrow('Passphrases differ');
  expect(fs.readdirSync(home + '/config/ttlroom/profiles/demo').some(name => name.includes('.stage-'))).toBe(false);
  const backup = migrateContacts(opts);
  expect(stored).toBe('new');
  expect(fs.readFileSync(backup + '/demo/vault.json')).toEqual(original);
  expect(fs.readFileSync(contactsDir('demo') + '/vault.json')).not.toEqual(original);
  const ep = endpoint('demo', opts['socket-dir'], true);
  const stop = await watch(ep);
  try {
    expect(() => attachContacts(stop.owner, opts, false)).toThrow('Attachment denied');
    const manager = attachContacts(stop.owner, opts, true)!;
    expect(manager).toBeDefined();
    const closed = vi.spyOn(manager, 'stop');
    expect(() => attachContacts(stop.owner, opts, true)).toThrow('Attachment denied');
    expect(await request(ep, { method: 'status' })).toMatchObject({ version: '0.7.0', listenerStatus: 'invite_required' });
    await stop();
    expect(closed).toHaveBeenCalledOnce();
  } finally { await stop(); }
});
