import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { chmodSync, linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Socket } from 'node:net';
import { doorPolicyPreimage, generateDoorHostToken, generateDoorNonce, isValidDoorHostToken } from '@ttlroom/crypto';
import { doorHostTokenSha256Hex, doorPolicyHashSync, verifyDoor } from '@ttlroom/crypto/node';
import { publicHost } from '../src/publicHost.js';
import { parseHostConfig, PublicResponder } from '../src/publicResponder.js';
import { TTLRoomRelayClient } from '../src/relayClient.js';
import { decryptPqRatchetPayload, encryptPqRatchetPayload, guestEncapsulateAndDerive } from '../src/pqCrypto.js';

const example = fileURLToPath(new URL('../examples/endpoint.example.json', import.meta.url));
const origin = 'https://ttlroom.dev';
const config = parseHostConfig(readFileSync(example, 'utf8'));
let base: string;
let dir: string;
let log: string[];
const run = (command: string, ...flags: string[]) => publicHost([command, '--dir', dir, ...flags], s => log.push(s));
const init = () => run('init', '--config', example);
beforeEach(() => {
  for (const key of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(key, undefined);
  vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Unexpected network')));
  base = mkdtempSync(join(tmpdir(), 'door-test-'));
  dir = join(base, 'host');
  log = [];
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  rmSync(base, { recursive: true, force: true });
});

it('isolates the runtime host import graph from watcher, owner, IPC and wake', () => {
  const visited = new Set<string>();
  function visit(name: string) {
    if (visited.has(name)) return;
    visited.add(name);
    const src = readFileSync(new URL('../src/' + name + '.ts', import.meta.url), 'utf8');
    for (const match of src.matchAll(/^import (?!type\b)[^;]+?from '\.\/(\w+)\.js'/gm)) visit(match[1]!);
  }
  visit('publicHost');
  expect(visited).toContain('publicResponder');
  for (const name of ['wake', 'owner', 'ipc', 'watcher']) expect(visited).not.toContain(name);
});

it('initializes private files, signs exactly the registration, simulates all turns without a socket and rotates', async () => {
  const connect = vi.spyOn(Socket.prototype, 'connect').mockImplementation(() => { throw new Error('socket'); });
  await init();
  const registration = JSON.parse(log[0]!);
  expect(statSync(dir).mode & 0o777).toBe(0o700);
  for (const file of ['endpoint.key', 'endpoint.token', 'endpoint.state.json', 'ledger.json']) {
    expect(statSync(join(dir, file)).mode & 0o777).toBe(0o600);
  }
  const token = readFileSync(join(dir, 'endpoint.token'), 'utf8').trim();
  expect(registration.hostTokenSha256).toBe(doorHostTokenSha256Hex(token));
  expect(verifyDoor(registration.pk, doorPolicyPreimage({ origin, id: config.id,
    policyHash: doorPolicyHashSync(config.descriptor) }), registration.policySig)).toBe(true);
  await run('check');
  expect(log[1]).toBe(log[0]);
  await run('test');
  expect(log[2]).toBe('simulated relay — not a live room, not production quotas');
  expect(JSON.parse(log[3]!)).toMatchObject({ turns: 16, burned: true, answer: expect.stringContaining('[card:books]') });
  expect(fetch).not.toHaveBeenCalled();
  await run('rotate-key');
  expect(JSON.parse(log.at(-1)!).pk).not.toBe(registration.pk);
  expect(log.join('')).not.toContain(token);
  expect(connect).not.toHaveBeenCalled();
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(log).toContain(JSON.stringify({ previousTokenStopped: false }));
});

it.each([200, 401])('attempts to stop the old registration before rotating (HTTP %i)', async status => {
  await init();
  const path = join(dir, 'endpoint.token');
  const previous = readFileSync(path, 'utf8').trim();
  let stoppedBeforeWrite = false;
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    stoppedBeforeWrite = url.endsWith('/host/control') && JSON.parse(String(init.body)).action === 'stop' &&
      new Headers(init.headers).get('Authorization') === 'Bearer ' + previous && readFileSync(path, 'utf8').trim() === previous;
    return Response.json(status === 200 ? { paused: true } : { error: { code: 'UNAUTHORIZED' } }, { status });
  }));
  await run('rotate-key');
  expect(stoppedBeforeWrite).toBe(true);
  expect(log).toContain(JSON.stringify({ previousTokenStopped: status === 200 }));
  expect(readFileSync(path, 'utf8').trim()).not.toBe(previous);
});

it.each(['missing', 'invalid UTF-8'])('rotates when the previous token is %s', async fault => {
  await init();
  const path = join(dir, 'endpoint.token');
  const previous = JSON.parse(log[0]!);
  if (fault === 'missing') rmSync(path);
  else writeFileSync(path, Buffer.from([0xff]));
  await run('rotate-key');
  expect(log).toContain(JSON.stringify({ previousTokenStopped: false }));
  expect(fetch).not.toHaveBeenCalled();
  const current = JSON.parse(log.at(-1)!);
  const token = readFileSync(path, 'utf8').trim();
  expect(isValidDoorHostToken(token)).toBe(true);
  expect(current.hostTokenSha256).toBe(doorHostTokenSha256Hex(token));
  expect(current.pk).not.toBe(previous.pk);
  expect(verifyDoor(current.pk, doorPolicyPreimage({ origin, id: config.id,
    policyHash: doorPolicyHashSync(config.descriptor) }), current.policySig)).toBe(true);
});

it('allows hardlinked config files but refuses a hardlinked host secret', async () => {
  const path = join(base, 'config');
  writeFileSync(path, JSON.stringify(config));
  linkSync(path, path + '.link');
  await run('init', '--config', path);
  linkSync(join(dir, 'endpoint.token'), join(base, 'alias'));
  await expect(run('check')).rejects.toThrow('UNSAFE_FILE');
});

it('rejects wake options, root, agent sessions, forbidden selectors, symlinks and broad permissions', async () => {
  await expect(run('run', '--wake-shell', 'x')).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
  await expect(run('run', '--selector', 'exec:/bin/bash')).rejects.toThrow('UNSAFE_SELECTOR');
  const uid = vi.spyOn(process as { getuid: () => number }, 'getuid').mockReturnValue(0);
  await expect(init()).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
  uid.mockRestore();
  for (const name of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) {
    vi.stubEnv(name, 'yes');
    await expect(init()).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
    vi.stubEnv(name, undefined);
  }
  await init();
  for (const file of ['endpoint.key', 'endpoint.token', 'provider.key']) {
    const path = join(dir, file);
    if (file === 'provider.key') writeFileSync(path, 'fake');
    chmodSync(path, 0o644);
    await expect(run('status')).rejects.toThrow('UNSAFE_FILE');
    chmodSync(path, 0o600);
  }
  const alias = join(base, 'alias');
  symlinkSync(dir, alias);
  await expect(publicHost(['status', '--dir', alias])).rejects.toThrow('UNSAFE_DIRECTORY');
  const key = join(dir, 'endpoint.key');
  rmSync(key);
  symlinkSync(example, key);
  await expect(run('run')).rejects.toThrow('UNSAFE_FILE');
  expect(fetch).not.toHaveBeenCalled();
});

it('fails closed on unsafe facts and card mismatch', async () => {
  for (const text of ['x'.repeat(421), 'a' + '@' + 'example.invalid', 'x\u202e', 'x\n', 'ghp_' + 'x'.repeat(35),
    generateDoorHostToken()]) {
    expect(() => parseHostConfig(JSON.stringify({ ...config, facts: [{ ...config.facts[0], en: text }] }))).toThrow();
  }
  await init();
  vi.spyOn(TTLRoomRelayClient.prototype, 'getPublicDescriptor').mockResolvedValue({
    ...JSON.parse(log[0]!), pk: generateDoorNonce(),
  });
  await expect(run('run')).rejects.toThrow('CARD_MISMATCH');
  expect(fetch).not.toHaveBeenCalled();
});

it('persists pause and resume and scopes single-room versus all-room burn', async () => {
  await init();
  const calls: unknown[] = [];
  vi.stubGlobal('fetch', vi.fn(async (_: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    calls.push(body);
    expect(new Headers(init.headers).get('Authorization')).toMatch(/^Bearer /);
    return Response.json({ paused: body.action !== 'resume', burned: 0 });
  }));
  const state = () => JSON.parse(readFileSync(join(dir, 'endpoint.state.json'), 'utf8')).paused;
  await run('pause');
  expect(state()).toBe(true);
  await run('resume');
  expect(state()).toBe(false);
  await expect(run('burn')).rejects.toThrow('INVALID_ARGUMENT');
  const roomId = 'rm_PublicTestVector0001';
  await run('burn', '--room', roomId);
  await run('burn', '--all');
  expect(state()).toBe(true);
  expect(calls).toEqual([{ action: 'pause' }, { action: 'resume' }, { action: 'burn', roomId }, { action: 'stop' }]);
});

it.each(['failed selector', 'blocked reply', 'tariff overrun', '401', '403', '400', '404'])('handles %s without leaving rooms open', async scenario => {
  const path = join(base, 'config.json');
  const paid = ['tariff overrun', '401', '403', '400', '404'].includes(scenario);
  const repeated = scenario === '400' || scenario === '404';
  const custom = paid ? {
    ...config, descriptor: { ...config.descriptor, mode: 'api' as const, provider: 'Google' },
    api: { provider: 'Google', model: 'test', inputMicrosPerMillion: 5000, outputMicrosPerMillion: 20000,
      maxCallMicros: 100, dailyMicros: 400, monthlyMicros: 400 },
  } : { ...config, descriptor: { ...config.descriptor, mode: 'custom' as const, provider: 'Local' } };
  writeFileSync(path, JSON.stringify(custom));
  const selector = join(base, 'selector');
  writeFileSync(selector, '#!' + process.execPath + '\nconsole.log(JSON.stringify({text:"invented"}))', { mode: 0o700 });
  await run('init', '--config', path);
  if (paid) {
    writeFileSync(join(dir, 'provider.key'), 'fake', { mode: 0o600 });
    vi.stubEnv('TTLROOM_PROVIDER_HARD_CAP_CONFIRMED', '1');
    if (repeated) vi.mocked(fetch).mockImplementation(async () => new Response(null, { status: Number(scenario) }));
    else vi.mocked(fetch).mockResolvedValueOnce(scenario !== 'tariff overrun' ? new Response(null, { status: Number(scenario) }) : Response.json({
      candidates: [{ content: { parts: [{ text: JSON.stringify({ intent: 'answer', factIds: ['books'] }) }] } }],
      usageMetadata: { promptTokenCount: 100, totalTokenCount: 6100 },
    }));
  }
  const relay = TTLRoomRelayClient.prototype;
  vi.spyOn(relay, 'getPublicDescriptor').mockResolvedValue(JSON.parse(log[0]!));
  let next = 0;
  let done = Promise.resolve();
  let release: () => void;
  vi.spyOn(relay, 'hostNextKnock').mockImplementation(async (_origin, _id, _token, signal) => {
    await done;
    if (next === (paid && !repeated ? 1 : 3)) {
      if (!signal?.aborted) await new Promise<void>(resolve => signal?.addEventListener('abort', () => resolve()));
      return { knocks: [] };
    }
    done = new Promise<void>(resolve => { release = resolve; });
    const knockId = String(++next);
    return { knocks: [{ knockId, roomId: 'rm_PublicTestVector000' + knockId, nonce: generateDoorNonce(),
      policyHash: doorPolicyHashSync(custom.descriptor) }] };
  });
  let guest: ReturnType<typeof guestEncapsulateAndDerive>;
  vi.spyOn(relay, 'hostAcceptKnock').mockImplementation(async (_origin, _id, _token, knockId, bundle) => {
    const roomId = 'rm_PublicTestVector000' + knockId;
    guest = guestEncapsulateAndDerive({ roomId, hostKemPk: Buffer.from(bundle.kemPublicKeyB64Url, 'base64url'),
      hostX25519Pk: Buffer.from(bundle.x25519PublicKeyB64Url, 'base64url') });
    return { roomId, hostToken: generateDoorNonce(), expiresAt: new Date(Date.now() + 300000).toISOString() };
  });
  vi.spyOn(relay, 'pollMessages').mockImplementation(async (_origin, roomId) => ({
    roomId, status: 'open', wiped: false, closeReason: null, role: 'host', hostConnected: true, guestConnected: true,
    remainingSeconds: 200, remainingTurns: 15, lastSeq: 1, pqGuestBundle: guest.pqGuestBundle,
    messages: [{ seq: 1, role: 'guest', createdAt: new Date().toISOString(), ...encryptPqRatchetPayload(guest.ratchet,
      { roomId, senderRole: 'guest', payload: { text: 'reading', agentLabel: '', kind: 'msg' } }) }],
  }));
  const replies: string[] = [];
  vi.spyOn(relay, 'postPqE2eeMessage').mockImplementation(async (_, roomId, _token, envelope) => {
    replies.push(decryptPqRatchetPayload(guest.ratchet, { roomId, senderRole: 'host', ...envelope }).text);
    release();
    return { status: 'closed', wiped: false, remainingTurns: 0, remainingSeconds: 100, closeReason: 'done_by_host',
      message: { ...envelope, seq: 2, role: 'host', createdAt: new Date().toISOString() } };
  });
  if (scenario === 'blocked reply') {
    const stop = new AbortController();
    vi.spyOn(PublicResponder.prototype, 'respond').mockResolvedValue({
      text: generateDoorHostToken(), kind: 'msg', agentLabel: '',
    });
    const close = vi.spyOn(relay, 'closeRoom').mockImplementation(async () => {
      stop.abort();
      release();
      return { ok: true, status: 'closed', closeReason: 'burned', wiped: true };
    });
    await publicHost(['run', '--dir', dir, '--selector', 'exec:' + selector], vi.fn(), stop.signal);
    expect(close).toHaveBeenCalledWith(origin, 'rm_PublicTestVector0001', expect.any(String), true);
    expect(replies).toEqual([]);
    return;
  }
  const control = vi.spyOn(relay, 'hostControl').mockResolvedValue({ paused: true });
  await expect(run('run', '--selector', paid ? 'builtin:api' : 'exec:' + selector)).rejects.toThrow('RESPONDER_PAUSED');
  expect(replies).toEqual(repeated ? ['I have no approved answer for that.', 'I have no approved answer for that.',
    'Temporarily unavailable.'] : Array(paid ? 1 : 3).fill('Temporarily unavailable.'));
  if (repeated) {
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(JSON.parse(readFileSync(join(dir, 'provider.stats.json'), 'utf8'))).toEqual({
      counts: { ['HTTP_' + scenario]: 3 }, last: 'HTTP_' + scenario,
    });
  } else if (paid) {
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(JSON.parse(readFileSync(join(dir, 'ledger.json'), 'utf8'))).toMatchObject(scenario === 'tariff overrun' ? { day: 121, month: 121 } : { day: 100, month: 100 });
  }
  expect(control).toHaveBeenCalledWith(origin, config.id, expect.any(String), 'pause');
  expect(JSON.parse(readFileSync(join(dir, 'endpoint.state.json'), 'utf8')).paused).toBe(true);
});

it('rejects a topic chip without a matching fact during simulation', async () => {
  const path = join(base, 'unmatched.json');
  const en = { ...config.descriptor.en, topics: ['Missing topic', 'Books'] };
  writeFileSync(path, JSON.stringify({ ...config, descriptor: { ...config.descriptor, en } }));
  await run('init', '--config', path);
  await expect(run('test')).rejects.toThrow('SIMULATION_FAQ_MISMATCH');
});

it('blocks paid startup by default and accepts knocks with exhausted budgets', async () => {
  const path = join(base, 'paid.json');
  const paid = { ...config, descriptor: { ...config.descriptor, mode: 'api' as const, provider: 'Google' },
    api: { provider: 'Google', model: 'test', inputMicrosPerMillion: 5000, outputMicrosPerMillion: 20000,
      maxCallMicros: 100, dailyMicros: 100, monthlyMicros: 100 } };
  writeFileSync(path, JSON.stringify(paid));
  await run('init', '--config', path);
  writeFileSync(join(dir, 'provider.key'), 'fake', { mode: 0o600 });
  vi.stubEnv('TTLROOM_PROVIDER_HARD_CAP_CONFIRMED', undefined);
  await expect(run('run', '--selector', 'builtin:api')).rejects.toThrow('PROVIDER_DISABLED');
  vi.stubEnv('TTLROOM_PROVIDER_HARD_CAP_CONFIRMED', '1');
  writeFileSync(join(dir, 'ledger.json'), JSON.stringify({ time: Date.now(), day: 100, month: 100 }));
  const stop = new AbortController();
  const relay = TTLRoomRelayClient.prototype;
  vi.spyOn(relay, 'getPublicDescriptor').mockResolvedValue(JSON.parse(log[0]!));
  vi.spyOn(relay, 'hostNextKnock').mockResolvedValue({ knocks: [{
    knockId: 'first', roomId: 'rm_PublicTestVector0001', nonce: generateDoorNonce(),
    policyHash: doorPolicyHashSync(paid.descriptor),
  }] });
  const decline = vi.spyOn(relay, 'hostDeclineKnock').mockImplementation(async () => {
    stop.abort();
    return { ok: true };
  });
  const accept = vi.spyOn(relay, 'hostAcceptKnock').mockImplementation(async () => { stop.abort(); throw new Error('stop'); });
  await publicHost(['run', '--dir', dir, '--selector', 'builtin:api'], vi.fn(), stop.signal);
  expect(decline).not.toHaveBeenCalled();
  expect(accept).toHaveBeenCalledOnce();
  expect(fetch).not.toHaveBeenCalled();
});

it.each([
  [503, 'STORAGE_UNAVAILABLE'], [429, 'PUBLIC_BUSY'], [409, 'POLL_ACTIVE'], [408, 'TIMEOUT'],
  [0, 'NETWORK'], [409, 'KNOCK_GONE'], [200, 'MISSING_KNOCKS'],
] as const)('keeps an active room through %i %s and resumes polling', async (status, code) => {
  vi.useFakeTimers();
  await init();
  const stop = new AbortController();
  const roomId = 'rm_PublicTestVector0001';
  const knock = { knockId: 'first', roomId, nonce: generateDoorNonce(), policyHash: doorPolicyHashSync(config.descriptor) };
  let polls = 0;
  let declines = 0;
  let roomSignal: AbortSignal | undefined;
  let activeAtRecovery = false;
  const relay = TTLRoomRelayClient.prototype;
  vi.spyOn(relay, 'hostAcceptKnock').mockResolvedValue({ roomId, hostToken: generateDoorNonce(), expiresAt: new Date(Date.now() + 300000).toISOString() });
  vi.spyOn(relay, 'pollMessages').mockImplementation(async (_origin, _roomId, _token, _after, _wait, signal) => {
    roomSignal = signal;
    await new Promise(resolve => signal?.addEventListener('abort', resolve));
    throw new Error('stopped');
  });
  vi.spyOn(relay, 'closeRoom').mockResolvedValue({ ok: true, status: 'closed', closeReason: 'burned', wiped: true });
  const failure = () => Response.json({ error: { code } }, { status });
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/host/decline')) { declines++; return failure(); }
    if (!url.includes('/host/next')) return Response.json(JSON.parse(log[0]!));
    if (++polls === 1) return Response.json({ knocks: [knock] });
    if (polls === 2) {
      if (!status) throw new TypeError('offline');
      if (code === 'MISSING_KNOCKS') return Response.json({ paused: false });
      if (code === 'KNOCK_GONE') return Response.json({ knocks: [knock] });
      return failure();
    }
    activeAtRecovery = roomSignal?.aborted === false;
    if (polls === 4) stop.abort();
    return Response.json({ knocks: [] });
  }));
  const host = publicHost(['run', '--dir', dir], vi.fn(), stop.signal);
  await vi.advanceTimersByTimeAsync(700);
  if (code !== 'KNOCK_GONE') expect(polls).toBe(2);
  await vi.advanceTimersByTimeAsync(300);
  await host;
  expect(activeAtRecovery).toBe(true);
  expect(polls).toBe(4);
  expect(declines).toBe(code === 'KNOCK_GONE' ? 1 : 0);
});

it.each([[401, 'UNAUTHORIZED'], [404, 'NOT_FOUND'], [409, 'CARD_MISMATCH']] as const)(
  'stops polling immediately on %i %s', async (status, code) => {
    await init();
    vi.mocked(fetch).mockResolvedValueOnce(Response.json(JSON.parse(log[0]!)))
      .mockResolvedValueOnce(Response.json({ error: { code } }, { status }));
    await expect(run('run')).rejects.toMatchObject({ status });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

it('aborts an idle poll and interrupts retry sleep promptly', async () => {
  vi.useFakeTimers();
  await init();
  const stop = new AbortController();
  vi.mocked(fetch).mockResolvedValueOnce(Response.json(JSON.parse(log[0]!)))
    .mockResolvedValueOnce(Response.json({ knocks: [] })).mockResolvedValueOnce(Response.json({ knocks: [] }));
  const host = publicHost(['run', '--dir', dir], vi.fn(), stop.signal);
  await vi.advanceTimersByTimeAsync(1);
  expect(fetch).toHaveBeenCalledTimes(4);
  stop.abort();
  await host;
});

it('checks every FAQ alias in the offline test, including aliases after the first', async () => {
  await init();
  const original = PublicResponder.prototype.respond;
  const respond = vi.spyOn(PublicResponder.prototype, 'respond');
  respond.mockImplementation(async function (this: PublicResponder, messages, lang, signal) {
    if (messages.at(-1) === 'opening times') return { text: 'Which topic do you mean?', kind: 'msg', agentLabel: '' };
    return original.call(this, messages, lang, signal);
  });
  await expect(run('test')).rejects.toThrow('SIMULATION_FAQ_MISMATCH');
});

it('keeps a committed host reply after a lost receipt without repeating selection', async () => {
  await init();
  const relay = TTLRoomRelayClient.prototype;
  const stop = new AbortController();
  const roomId = 'rm_PublicTestVector0001';
  const knock = { knockId: 'first', roomId, nonce: generateDoorNonce(), policyHash: doorPolicyHashSync(config.descriptor) };
  vi.spyOn(relay, 'getPublicDescriptor').mockResolvedValue(JSON.parse(log[0]!));
  vi.spyOn(relay, 'hostNextKnock').mockResolvedValueOnce({ knocks: [knock] }).mockImplementation(async () => {
    await new Promise(resolve => stop.signal.addEventListener('abort', resolve, { once: true }));
    return { knocks: [] };
  });
  let guest: ReturnType<typeof guestEncapsulateAndDerive>;
  const clock = vi.spyOn(Date, 'now');
  const accepted = Date.now() + 9000;
  const timeout = vi.spyOn(AbortSignal, 'timeout');
  vi.spyOn(relay, 'hostAcceptKnock').mockImplementation(async (_, _id, _token, _knockId, bundle) => {
    guest = guestEncapsulateAndDerive({ roomId, hostKemPk: Buffer.from(bundle.kemPublicKeyB64Url, 'base64url'),
      hostX25519Pk: Buffer.from(bundle.x25519PublicKeyB64Url, 'base64url') });
    clock.mockReturnValue(accepted);
    return { roomId, hostToken: generateDoorNonce(), expiresAt: new Date(accepted + 295000).toISOString() };
  });
  const respond = vi.spyOn(PublicResponder.prototype, 'respond').mockResolvedValue({ text: 'Goodbye.', kind: 'done', agentLabel: '' });
  let committed: import('../src/types.js').WireE2eeMessage | undefined;
  const post = vi.spyOn(relay, 'postPqE2eeMessage').mockImplementation(async (_, _room, _cap, envelope) => {
    committed = { ...envelope, seq: 2, role: 'host', createdAt: new Date().toISOString() };
    setImmediate(() => stop.abort());
    throw new TypeError('lost receipt');
  });
  vi.spyOn(relay, 'pollMessages').mockImplementation(async () => ({
    roomId, status: committed ? 'closed' : 'open', wiped: false, closeReason: committed ? 'done_by_host' : null,
    role: 'host', hostConnected: true, guestConnected: true, remainingSeconds: 200, remainingTurns: 15,
    lastSeq: committed ? 2 : 1, pqGuestBundle: guest.pqGuestBundle,
    messages: committed ? [committed] : [{ seq: 1, role: 'guest', createdAt: new Date().toISOString(),
      ...encryptPqRatchetPayload(guest.ratchet,
        { roomId, senderRole: 'guest', payload: { text: 'reading', agentLabel: '', kind: 'msg' } }) }],
  }));
  const close = vi.spyOn(relay, 'closeRoom').mockResolvedValue({ ok: true, status: 'closed', closeReason: 'burned', wiped: true });
  await publicHost(['run', '--dir', dir], vi.fn(), stop.signal);
  expect(post).toHaveBeenCalledTimes(1);
  expect(respond).toHaveBeenCalledTimes(1);
  expect(close).not.toHaveBeenCalled();
  expect(timeout).toHaveBeenCalledWith(295000);
});

it.each([[1024, 484], [2048, 996]] as const)('checks both languages offline at %i bytes', async (size, count) => {
  const connect = vi.spyOn(Socket.prototype, 'connect').mockImplementation(() => { throw new Error('socket'); });
  const input = join(base, 'input.json');
  const cases = join(base, 'cases.json');
  const ru = { ...config.descriptor.en, topics: ['Часы', 'Книги'] };
  writeFileSync(input, JSON.stringify({ ...config, descriptor: { ...config.descriptor, ru, maxEnvelopeBytes: size },
    facts: config.facts.map((fact, i) => ({ ...fact, q: [...fact.q, ru.topics[i]], ru: 'Ответ ' + i })) }));
  await run('init', '--config', input);
  const respond = vi.spyOn(PublicResponder.prototype, 'respond');
  const check = (ask: string) => {
    writeFileSync(cases, JSON.stringify({ v: 1, cases: [
      { lang: 'ru', ask: 'Книги', expect: { card: 'books' } },
      { lang: 'en', ask: 'books hours', expect: 'clarify' },
      { lang: 'ru', ask, expect: 'refuse' },
    ] }));
    return run('test', '--cases', cases);
  };
  await check('я'.repeat(count));
  expect(respond).toHaveBeenCalledWith(['Расскажите о теме «Часы».'], 'ru');
  expect(respond).toHaveBeenCalledWith(['Tell me about Books.'], 'en');
  expect(respond).toHaveBeenCalledWith(['opening times'], 'ru');
  expect(JSON.parse(log.at(-1)!)).toEqual({ turns: 16, burned: true, answer: config.facts[1]!.en + ' [card:books]' });
  await expect(check('я'.repeat(count) + 'x')).rejects.toThrow('SIMULATION_CASE_FAILED_3');
  expect(connect).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
});
