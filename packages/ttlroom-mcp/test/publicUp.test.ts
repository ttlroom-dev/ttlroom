// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { doorPolicyHashSync, verifyDoor } from '@ttlroom/crypto/node';
import { doorPolicyPreimage } from '@ttlroom/crypto';
import { draftConfig, parseFaqDraft, renderFaqDraft, validateFaqDraft } from '../src/faqDraft.js';
import { factsSha256 } from '../src/publicDigest.js';
import { hostErrorMessage, publicHost } from '../src/publicHost.js';
import { acquirePublishLock, HostError } from '../src/publicLedger.js';
import { parseHostConfig } from '../src/publicResponder.js';
import { publicUp } from '../src/publicUp.js';
import { TTLRoomRelayClient, type SignedPublicCard } from '../src/relayClient.js';

const origin = 'https://example.invalid';
const base = parseHostConfig(readFileSync(new URL('../examples/endpoint.example.json', import.meta.url), 'utf8'));
const hash = factsSha256(base.facts);
let root: string, dir: string, file: string;
beforeEach(() => {
  for (const key of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(key, undefined);
  root = mkdtempSync(join(tmpdir(), 'public-up-'));
  dir = join(root, 'profile');
  file = join(root, 'faq.json');
  writeFileSync(file, JSON.stringify(base));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  rmSync(root, { recursive: true, force: true });
});

function fixture() {
  let remote: SignedPublicCard | undefined;
  const confirm = vi.fn(async () => true);
  const invite = vi.fn(async () => 'ttli_' + 'a'.repeat(43));
  const print = vi.fn();
  const state = { limit: false, loseCancel: false, lose: false, unavailable: false, mismatch: false, ignoreUpdate: false, drain: false, conflict: false, interrupt: false };
  const updates: Record<string, unknown>[] = [];
  const confirmations: Record<string, unknown>[] = [];
  let revision = 1, updateLocked = false;
  const requests: string[] = [];
  const transport = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    expect(init?.redirect).toBe('error');
    requests.push(String(url));
    if (String(url).endsWith('/invites/slug')) {
      expect(Object.keys(JSON.parse(String(init!.body)))).toEqual(['token']);
      return Response.json({ id: 'assigned-name' });
    }
    if (String(url).endsWith('/invites/redeem')) {
      const { token, ...body } = JSON.parse(String(init!.body));
      expect(Object.keys(body).sort()).toEqual(['descriptor', 'hostTokenSha256', 'id', 'pk', 'policySig']);
      expect(token.length).toBe(48);
      expect(body.descriptor.relayOperated).toBe(false);
      if (state.limit) return Response.json({ error: { code: 'RATE_LIMITED' } }, { status: 429, headers: { 'Retry-After': '17' } });
      remote = body;
      if (state.lose) throw new Error('lost');
      return Response.json({ id: body.id, relayOperated: false }, { status: 201 });
    }
    if (state.unavailable) return new Response(null, { status: 404 });
    if (String(url).endsWith('/host/card')) {
      const body = JSON.parse(String(init!.body));
      if (body.confirm) {
        confirmations.push(body);
        updateLocked = false;
        if (state.loseCancel) throw Error('lost cancellation response');
      } else {
        updates.push(body);
        if (state.conflict) return Response.json({ error: { code: 'CARD_CONFLICT' } }, { status: 409 });
        if (state.interrupt) {
          updateLocked = true;
          throw Error('disconnected during drain');
        }
        if (state.drain) {
          state.drain = false;
          updateLocked = true;
          return Response.json({ error: { code: 'CARD_DRAINING' } }, { status: 409, headers: { 'Retry-After': '1' } });
        }
        if (!state.ignoreUpdate) {
          remote = body;
          revision = 2;
          updateLocked = true;
        }
      }
      return Response.json({ revision: 2 });
    }
    if (String(url).endsWith('/host/status')) {
      expect(new Headers(init!.headers).has('Authorization')).toBe(true);
      return Response.json({ state: 'offline', paused: false, usage: {}, revision, updateLocked, policyHash: doorPolicyHashSync(remote!.descriptor) });
    }
    return Response.json({ ...remote, state: 'offline', ...(state.mismatch ? { pk: 'wrong' } : {}) });
  });
  const relay = new TTLRoomRelayClient(transport);
  const run = (...extra: string[]) => publicUp(['--config', file, '--dir', dir, '--origin', origin, '--register-only',
    ...extra], print, undefined, { confirm, invite, relay });
  return { run, state, requests, confirm, invite, print, updates, confirmations, relay, remote: () => remote! };
}

it('validates only the selected file with no network or identity', async () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const print = vi.fn();
  await publicHost(['validate', '--config', file], print);
  expect(JSON.parse(print.mock.calls[0]![0])).toMatchObject({ stage: 'validated_local', factsSha256: hash });
  expect(readdirSync(root)).toEqual(['faq.json']);
  expect(fetch).not.toHaveBeenCalled();
});

it('round trips localized chips, triggers and IDs, and reports the source line', () => {
  const source = '# Library guide\n- title-ru: Библиотека\n\n## hours: opening hours\n- chip: Hours\n- chip-ru: Часы\n- q: times\n- en: Nine.\n- ru: Девять.\n\n## books: borrow\n- chip: Books\n- chip-ru: Книги\n- en: Two.\n- ru: Две.';
  const draft = parseFaqDraft(source);
  expect(renderFaqDraft(draft)).toBe(source);
  const config = draftConfig(draft, { ...base, descriptor: { ...base.descriptor, relayOperated: true, ru: base.descriptor.en } });
  expect(validateFaqDraft(config)).toEqual(['hours', 'books']);
  expect(() => parseFaqDraft(source.replace('- q: times', '- q: '))).toThrow('line 7');
});

it('rejects mismatched topic expectations before consent or invite input', async () => {
  const f = fixture();
  writeFileSync(file, JSON.stringify({ ...base, topicIds: ['books', 'hours'] }));
  await expect(f.run()).rejects.toThrow('SIMULATION_FAQ_MISMATCH');
  expect(f.invite).not.toHaveBeenCalled();
  expect(f.confirm).not.toHaveBeenCalled();
  expect(f.requests).toEqual([]);
});

it('confirms before reading, signs only the public policy and preserves the key after a lost 201', async () => {
  const f = fixture();
  f.state.lose = true;
  await f.run();
  const key = readFileSync(join(dir, 'endpoint.key'));
  const card = f.remote();
  expect(verifyDoor(card.pk, doorPolicyPreimage({ origin, id: base.id,
    policyHash: doorPolicyHashSync(card.descriptor) }), card.policySig)).toBe(true);
  expect(f.print.mock.invocationCallOrder[0]).toBeLessThan(f.confirm.mock.invocationCallOrder[1]!);
  expect(f.confirm.mock.invocationCallOrder[1]).toBeLessThan(f.invite.mock.invocationCallOrder[0]!);
  await f.run();
  expect(f.invite).toHaveBeenCalledOnce();
  expect(f.requests.filter(s => s.endsWith('/redeem'))).toHaveLength(1);
  expect(readFileSync(join(dir, 'endpoint.key'))).toEqual(key);
  expect(JSON.stringify(f.print.mock.calls)).not.toMatch(/ttli_|ttlh_|hostTokenSha256/);
  expect(JSON.parse(f.print.mock.calls.at(-1)![0])).toMatchObject({ stage: 'registered',
    shareUrl: origin + '/a/' + base.id + '#pk=' + card.pk, studioAudience: 'author only',
    studioUrl: origin + '/connect#door=' + base.id + '&pk=' + card.pk });
});

it('reconciles ambiguous registration on rerun without replay even if the first lookup failed', async () => {
  const f = fixture();
  f.state.unavailable = f.state.lose = true;
  await expect(f.run()).rejects.toThrow('REGISTRATION_UNCONFIRMED');
  f.state.unavailable = false;
  f.state.mismatch = true;
  await expect(f.run()).rejects.toThrow('CARD_MISMATCH');
  f.state.mismatch = false;
  await f.run();
  expect(f.invite).toHaveBeenCalledOnce();
});

it('allows cancellation before redemption and fails closed on concurrent or corrupt state', async () => {
  const f = fixture();
  f.confirm.mockResolvedValueOnce(true).mockResolvedValueOnce(false);
  await expect(f.run()).rejects.toThrow('CANCELLED');
  expect(f.invite).not.toHaveBeenCalled();
  {
    using lock = acquirePublishLock(dir);
    await expect(f.run()).rejects.toThrow('LEDGER_LOCKED');
  }
  await f.run();
  writeFileSync(join(dir, 'endpoint.state.json'), '{}');
  await expect(f.run()).rejects.toThrow('INVALID_STATE');
  expect(f.invite).toHaveBeenCalledOnce();
});

it('refuses untrusted transport and never initializes an existing empty volume', async () => {
  const f = fixture();
  mkdirSync(dir, { mode: 0o700 });
  await expect(f.run()).rejects.toThrow('IDENTITY_MISSING');
  expect(readdirSync(dir)).toEqual([]);
  await expect(f.run('--origin', 'http://example.invalid')).rejects.toThrow();
  expect(f.requests).toEqual([]);
});

it('requires the exact facts base and publishes an atomic backup and reload marker', async () => {
  const f = fixture();
  await f.run();
  const changed = structuredClone(base);
  changed.facts[0]!.en = 'Ten.';
  writeFileSync(file, JSON.stringify(changed));
  await expect(f.run()).rejects.toThrow('STALE_BASE');
  await expect(f.run('--base-facts-sha256', '0'.repeat(64))).rejects.toThrow('STALE_BASE');
  await f.run('--base-facts-sha256', hash);
  expect(JSON.parse(readFileSync(join(dir, 'endpoint.json.prev'), 'utf8'))).toEqual(base);
  expect(readFileSync(join(dir, 'published'), 'utf8')).toContain(factsSha256(changed.facts));
  expect(f.updates).toEqual([]);
});

it('keeps the old config until pinned re-read and retries only the confirmed revision', async () => {
  const f = fixture();
  await f.run();
  const { pk, hostTokenSha256 } = f.remote();
  const changed = structuredClone(base);
  changed.descriptor.en.title = 'Library information';
  writeFileSync(file, JSON.stringify(changed));
  f.state.ignoreUpdate = true;
  await expect(f.run()).rejects.toThrow('CARD_MISMATCH');
  expect(JSON.parse(readFileSync(join(dir, 'endpoint.json'), 'utf8'))).toEqual(base);
  writeFileSync(file, JSON.stringify(base));
  f.confirm.mockResolvedValueOnce(false);
  await expect(f.run()).rejects.toThrow('CANCELLED');
  writeFileSync(file, JSON.stringify(changed));
  f.state.ignoreUpdate = false;
  await f.run();
  expect(f.updates[0]).toMatchObject({ pk, hostTokenSha256, revision: 1, previousPolicyHash: doorPolicyHashSync(base.descriptor) });
  expect(f.updates[0]).toEqual(f.updates[1]);
  expect(f.confirmations).toEqual([{ confirm: true, revision: 2, policyHash: doorPolicyHashSync(changed.descriptor) }]);
  expect(JSON.parse(readFileSync(join(dir, 'endpoint.json'), 'utf8'))).toEqual(changed);
});

it('refuses a different expected policy or draft before reporting status', async () => {
  const f = fixture();
  await f.run();
  const status = ['status', '--dir', dir, '--origin', origin];
  await expect(publicHost([...status, '--policy-hash', 'bad'])).rejects.toThrow('CARD_MISMATCH');
  writeFileSync(file, JSON.stringify(base).replace('nine', 'ten'));
  await expect(publicHost([...status, '--config', file])).rejects.toThrow('DRAFT_MISMATCH');
});

it('isolates the generated user service and removes only the unit', async () => {
  const { publicService } = await import('../src/publicService.js');
  const f = fixture();
  await f.run();
  const control = vi.fn(() => 'ActiveState=active');
  const os = { home: root, platform: 'linux' as const, node: '/usr/bin/node', cli: '/opt/ttlroom/cli.mjs',
    control, realpath: (s: string) => s };
  const service = (action: string) => publicService([action, '--profile', base.id, '--dir', dir], f.print, os);
  vi.stubEnv('XDG_CONFIG_HOME', join(root, 'config'));
  service('install');
  const unit = join(root, 'config/systemd/user/ttlroom-public-' + base.id + '.service');
  const source = readFileSync(unit, 'utf8');
  expect(source).toContain('/usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/node /opt/ttlroom/cli.mjs public-host run');
  expect(source).not.toMatch(/ttlh_|ttli_|CODEX|ORCA|NODE_OPTIONS/);
  service('status');
  service('uninstall');
  expect(control.mock.calls).toHaveLength(5);
  expect(readdirSync(dir)).toContain('endpoint.key');
  expect(() => readFileSync(unit)).toThrow('ENOENT');
  service('install');
  control.mockImplementationOnce(() => { writeFileSync(unit, 'foreign'); return ''; });
  expect(() => service('uninstall')).toThrow('SERVICE_CONFLICT');
  expect(readFileSync(unit, 'utf8')).toBe('foreign');
});

it('swaps a running FAQ handler at the next poll without touching the ledger lock', async () => {
  const f = fixture();
  await f.run();
  const stop = new AbortController();
  const relay = TTLRoomRelayClient.prototype;
  const descriptor = vi.spyOn(relay, 'getPublicDescriptor').mockResolvedValue({ ...f.remote(), state: 'online' });
  let calls = 0;
  const next = vi.spyOn(relay, 'hostNextKnock').mockImplementation(async () => {
    if (++calls === 1) {
      const changed = structuredClone(base);
      changed.facts[0]!.en = 'Ten.';
      writeFileSync(file, JSON.stringify(changed));
      await f.run('--base-facts-sha256', hash);
      expect(readFileSync(join(dir, 'serving'), 'utf8')).toContain(hash);
    } else {
      stop.abort();
      expect(readFileSync(join(dir, 'serving'), 'utf8')).toEqual(readFileSync(join(dir, 'published'), 'utf8'));
    }
    return { knocks: [] };
  });
  try {
    await publicHost(['run', '--dir', dir, '--origin', origin], f.print, stop.signal);
    expect(calls).toBe(2);
  } finally { descriptor.mockRestore(); next.mockRestore(); }
});

it('rejects a working agent before creating state or reading an invitation', async () => {
  vi.stubEnv('ORCA_TERMINAL_HANDLE', 'active');
  const f = fixture();
  await expect(f.run()).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
  expect(f.invite).not.toHaveBeenCalled();
  expect(readdirSync(root)).toEqual(['faq.json']);
});

it('checks current snapshot evidence before claiming online or answered', async () => {
  const { publicationStage } = await import('../src/publicUp.js');
  const { readIdentity } = await import('../src/publicHost.js');
  const f = fixture();
  await f.run();
  const host = { ...readIdentity(dir), config: base, origin, policyHash: doorPolicyHashSync(base.descriptor) };
  const marker = readFileSync(join(dir, 'published'));
  expect(publicationStage(dir, host, true)).toBe('registered');
  writeFileSync(join(dir, 'serving'), marker, { mode: 0o600 });
  expect(publicationStage(dir, host, true)).toBe('online');
  writeFileSync(join(dir, 'answered'), marker, { mode: 0o600 });
  expect(publicationStage(dir, host, true)).toBe('answered');
  expect(publicationStage(dir, host, false)).toBe('registered');
  writeFileSync(join(dir, 'published'), 'stale');
  expect(publicationStage(dir, host, true)).toBe('registered');
});

it('requests a slug before signing, then retries an identical same-key rename on the old route', async () => {
  const f = fixture();
  const { id, ...unbound } = base;
  writeFileSync(file, JSON.stringify(unbound));
  await f.run();
  expect(f.requests.slice(0, 2)).toEqual([origin + '/api/public/invites/slug', origin + '/api/public/invites/redeem']);
  expect(f.remote().id).toBe('assigned-name');
  const pk = f.remote().pk;
  f.state.drain = true;
  writeFileSync(file, JSON.stringify(base));
  await f.run();
  expect(f.updates).toHaveLength(2);
  expect(f.updates[0]).toEqual(f.updates[1]);
  expect(f.updates[1]).toMatchObject({ id, pk, revision: 1 });
  expect(f.requests.filter(x => x.endsWith('/host/card'))).toEqual(
    ['assigned-name', 'assigned-name', id].map(slug => origin + '/api/public/' + slug + '/host/card'));
  expect(f.invite).toHaveBeenCalledTimes(1);
});

it('rechecks the old pinned registration on conflict before releasing a rejected rename', async () => {
  const f = fixture();
  await f.run();
  f.state.conflict = true;
  writeFileSync(file, JSON.stringify({ ...base, id: 'another-name' }));
  await expect(f.run()).rejects.toMatchObject({ code: 'CARD_CONFLICT' });
  expect(f.requests.at(-1)).toBe(origin + '/api/public/' + base.id + '/host/status');
  expect(JSON.parse(readFileSync(join(dir, 'endpoint.json'), 'utf8'))).toEqual(base);
});

it('cancels an interrupted drain only after verifying and confirming the unchanged revision', async () => {
  const f = fixture();
  await f.run();
  f.state.interrupt = true;
  writeFileSync(file, JSON.stringify({ ...base, id: 'new-name' }));
  await expect(f.run()).rejects.toThrow();
  writeFileSync(file, JSON.stringify(base));
  await f.run();
  expect(f.confirmations).toEqual([{ confirm: true, revision: 1, policyHash: doorPolicyHashSync(base.descriptor) }]);
  expect(JSON.parse(readFileSync(join(dir, 'publication.json'), 'utf8')).pending).toBeUndefined();
});

it('retries a rejected redemption only after fresh consent and reports Retry-After', async () => {
  const f = fixture();
  f.state.limit = true;
  await expect(f.run()).rejects.toThrow('RATE_LIMITED');
  expect(JSON.parse(f.print.mock.calls.at(-1)![0])).toMatchObject({ retryAfterSeconds: 17 });
  expect(JSON.parse(readFileSync(join(dir, 'publication.json'), 'utf8')).phase).toBe('new');
  f.state.limit = false;
  f.confirm.mockResolvedValueOnce(false);
  await expect(f.run()).rejects.toThrow('CANCELLED');
  expect(f.invite).toHaveBeenCalledOnce();
  await f.run();
  expect(f.invite).toHaveBeenCalledTimes(2);
  expect(f.remote().id).toBe(base.id);
});

it.each(['lost cancel', 'answers only'])('cancels an unlocked pending edit after %s', async scenario => {
  const f = fixture();
  await f.run();
  const path = join(dir, 'publication.json');
  if (scenario === 'lost cancel') {
    f.state.interrupt = true;
    writeFileSync(file, JSON.stringify({ ...base, id: 'new-name' }));
    await expect(f.run()).rejects.toThrow();
    writeFileSync(file, JSON.stringify(base));
    f.state.loseCancel = true;
    await expect(f.run()).rejects.toThrow();
  } else {
    const receipt = JSON.parse(readFileSync(path, 'utf8'));
    receipt.pending = { id: base.id, revision: 1, policyHash: receipt.policyHash, facts: '0'.repeat(64) };
    writeFileSync(path, JSON.stringify(receipt));
  }
  f.confirm.mockResolvedValueOnce(false);
  await expect(f.run()).rejects.toThrow('CANCELLED');
  expect(JSON.parse(readFileSync(path, 'utf8')).pending).toBeDefined();
  await f.run();
  expect(JSON.parse(readFileSync(path, 'utf8')).pending).toBeUndefined();
  expect(f.confirmations).toHaveLength(scenario === 'lost cancel' ? 1 : 0);
});

it('reconciles a lost 201 against the author choice instead of the earlier slug suggestion', async () => {
  const f = fixture();
  const draft = { ...base, ...(await f.relay.suggestPublicSlug(origin, await f.invite())) };
  expect(draft.id).toBe('assigned-name');
  draft.id = 'chosen-name';
  writeFileSync(file, JSON.stringify(draft));
  f.state.lose = true;
  await f.run();
  expect(f.remote().id).toBe(draft.id);
  expect(f.requests).toContain(origin + '/api/public/chosen-name');
  expect(f.requests).not.toContain(origin + '/api/public/assigned-name');
  expect(JSON.parse(f.print.mock.calls.at(-1)![0]).shareUrl).toBe(origin + '/a/chosen-name#pk=' + f.remote().pk);
});

it('validates and registers Ollama offline without a key and checks wrappers before reading an invite', async () => {
  const f = fixture();
  const draft = { ...base, facts: [], descriptor: { ...base.descriptor, mode: 'custom', provider: 'Library' } };
  writeFileSync(file, JSON.stringify(draft));
  await expect(f.run('--selector', 'exec:/bin/sh')).rejects.toThrow('UNSAFE_SELECTOR');
  expect(f.invite).not.toHaveBeenCalled();
  expect(f.requests).toEqual([]);
  await publicHost(['validate', '--config', file], vi.fn());
  writeFileSync(file, JSON.stringify({ ...draft, descriptor: { ...draft.descriptor, mode: 'api', provider: 'Ollama' },
    api: { provider: 'Ollama', model: 'llama3.2', systemPrompt: 'Answer library questions.' } }));
  await publicHost(['validate', '--config', file], vi.fn());
  expect(await f.run()).toMatchObject({ selector: 'builtin:api' });
  expect(f.remote().descriptor.provider).toBe('Ollama');
});

it('keeps Markdown validation local and rejects relay-operated JSON', async () => {
  const md = join(root, 'guide.md');
  writeFileSync(md, '# Library guide\n\n## books: Books\n- chip: Books\n- en: Two per week.\n\n## hours: Hours\n- chip: Hours\n- en: Nine to five.');
  await publicHost(['validate', '--config', md], vi.fn());
  writeFileSync(file, JSON.stringify({ ...base, descriptor: { ...base.descriptor, relayOperated: true } }));
  await expect(publicHost(['validate', '--config', file], vi.fn())).rejects.toThrow('INVALID_CONFIG');
});

it.each(['api', 'custom'])('passes the verified %s selector into the isolated service', async mode => {
  const { publicService } = await import('../src/publicService.js');
  const f = fixture();
  const provider = mode === 'api' ? 'Ollama' : 'Library';
  const selector = mode === 'api' ? 'builtin:api' : 'exec:' + join(root, 'wrapper');
  if (mode === 'custom') writeFileSync(join(root, 'wrapper'), '#!/bin/sh\nexit 1', { mode: 0o700 });
  writeFileSync(file, JSON.stringify({ ...base, facts: [], descriptor: { ...base.descriptor, mode, provider },
    api: mode === 'api' ? { provider, model: 'llama3.2', systemPrompt: 'Answer library questions.' } : undefined }));
  await f.run('--selector', selector);
  vi.stubEnv('XDG_CONFIG_HOME', join(root, 'config'));
  publicService(['install', '--profile', base.id, '--dir', dir, '--selector', selector], f.print, {
    home: root, platform: 'linux', node: '/usr/bin/node', cli: '/opt/ttlroom/cli.mjs', control: () => '', realpath: s => s,
  });
  const unit = readFileSync(join(root, 'config/systemd/user/ttlroom-public-' + base.id + '.service'), 'utf8');
  expect(unit).toContain('--selector ' + selector);
  expect(unit).not.toContain('TTLROOM_PROVIDER_HARD_CAP_CONFIRMED');
});

it('explains host flags and recovery without printing bad input', async () => {
  const print = vi.fn();
  await publicHost(['-h'], print);
  expect(print).toHaveBeenCalledWith(expect.stringContaining('rename a bot link'));
  const error = await publicHost(['validate', '--unknown']).catch(error => error);
  expect(hostErrorMessage(error)).toBe('INVALID_ARGUMENT — run ttlroom-mcp public-host --help');
  expect(hostErrorMessage(new HostError('STOP_HOST_BEFORE_UPDATE'))).toContain('stop the host');
  expect(hostErrorMessage(new HostError('STALE_BASE'))).toContain('--base-facts-sha256');
  expect(hostErrorMessage(new HostError('SELECTOR_REQUIRED'))).toContain('--selector exec:');
  expect(hostErrorMessage(new HostError('UNSAFE_HOST_ENVIRONMENT'))).toContain('non-root');
});
