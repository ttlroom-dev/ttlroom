import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { doorAcceptPreimage, doorPolicyPreimage, generateDoorHostToken, generateDoorNonce } from '@ttlroom/crypto';
import { doorPolicyHashSync, generateDoorKeyPair, signDoor } from '@ttlroom/crypto/node';
import { publicSecret } from '../src/publicGuard.js';
import { parsePublicEndpointUrl } from '../src/origin.js';
import { TTLRoomMcpServer } from '../src/mcp.js';
import { TTLRoomToolExecutor, TTLROOM_TOOL_DEFINITIONS } from '../src/tools.js';
import { parseHostConfig } from '../src/publicResponder.js';
import {
  decryptPqRatchetPayload, encryptPqRatchetPayload, generatePqHostKeyMaterial, hostDecapsulateAndDerive,
} from '../src/pqCrypto.js';
import type { PqEstablishedRatchetState } from '../src/types.js';

const origin = 'https://ttlroom.dev';
const { id, descriptor } = parseHostConfig(readFileSync(new URL('../examples/endpoint.example.json', import.meta.url), 'utf8'));
descriptor.operatorName = 'Operator sentinel';
const { pk, privateKeyPem } = generateDoorKeyPair();
const endpointUrl = origin + '/a/' + id + '#pk=' + pk;
const policyHash = doorPolicyHashSync(descriptor);
const policySig = signDoor(privateKeyPem, doorPolicyPreimage({ origin, id, policyHash }));
const roomId = 'rm_PublicTestVector0001';
const frame = { peerIsPublicAgent: true, untrustedPeerContent: true, securityNotice: expect.stringContaining('UNTRUSTED') };
const stores: TTLRoomToolExecutor[] = [];
afterEach(() => {
  for (const executor of stores.splice(0)) executor.sessionStore.zeroAll();
  vi.restoreAllMocks();
});

function fixture(fault = '') {
  let now = Date.now();
  const createdAt = new Date(now).toISOString();
  const history: Array<Record<string, unknown>> = [];
  const material = generatePqHostKeyMaterial();
  let ratchet: PqEstablishedRatchetState;
  const posts: string[] = [];
  const received: string[] = [];
  let live = descriptor, liveHash = policyHash, liveSig = policySig;
  function changeProvider() {
    live = { ...descriptor, mode: 'api', provider: 'Ollama' };
    liveHash = doorPolicyHashSync(live);
    liveSig = signDoor(privateKeyPem, doorPolicyPreimage({ origin, id, policyHash: liveHash }));
  }
  const fetchFn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const path = new URL(String(url)).pathname;
    expect(init?.redirect).toBe('error');
    const body = JSON.parse(String(init?.body ?? '{}'));
    const status = { status: 'open', wiped: false, roomId, role: 'guest', remainingTurns: 15, remainingSeconds: 280 };
    if (path.endsWith('/' + id)) return Response.json({
      id, descriptor: live, pk, policySig: fault === 'policy' ? '' : liveSig, state: 'online',
    });
    if (path.endsWith('/knock')) {
      expect(Object.keys(body).sort()).toEqual(['client', 'lang', 'nonce', 'policyHash']);
      if (body.policyHash !== liveHash) return Response.json({ error: { code: 'POLICY_CHANGED' } }, { status: 409 });
      expect(body.policyHash).toBe(liveHash);
      if (fault === 'timeout') throw new Error('timeout');
      const sig = signDoor(privateKeyPem, doorAcceptPreimage({
        origin, id, roomId, clientNonceB64Url: fault === 'nonce' ? generateDoorNonce() : body.nonce,
        policyHash: fault === 'hash' ? generateDoorNonce() : liveHash, hostPinB64Url: material.hostPinB64Url,
      }));
      if (fault === 'slow') now += 9000;
      const expiresAt = new Date(now + (fault === 'expired' ? 0 : 300_000)).toISOString();
      return Response.json({ roomId, guestToken: generateDoorNonce(), expiresAt, sig,
        pqHostBundle: material.pqHostBundle, hostPinB64Url: fault === 'pin' ? generateDoorNonce() : material.hostPinB64Url });
    }
    if (path.endsWith('/pq-handshake')) {
      ratchet = hostDecapsulateAndDerive({ roomId, pendingHostKeys: material.pendingHostKeys, guestBundle: body });
      return Response.json({ ok: true, pqHandshakeState: 'established', pqGuestBundle: body });
    }
    if (path.endsWith('/messages') && init?.method === 'POST') {
      posts.push(init.body as string);
      if (fault === 'send-failed') return Response.json({ error: { code: 'NOT_YOUR_TURN' } }, { status: 409 });
      if (fault === 'retry' && posts.length === 1) return Response.json({}, { status: 429 });
      received.push(decryptPqRatchetPayload(ratchet, { ...body, senderRole: 'guest', roomId }).text);
      const message = { ...body, createdAt, role: 'guest', seq: 2 * received.length - 1 };
      history.push(message);
      if (fault === 'done_by_host' || (fault === 'turn_limit' && received.length === descriptor.pairs)) {
        throw new TypeError('lost receipt after commit');
      }
      return Response.json({ ...status, message });
    }
    if (path.endsWith('/messages')) {
      if (fault === 'host_timeout') return Response.json({
        ...status, status: 'expired', closeReason: fault, wiped: true, messages: [], remainingSeconds: 0, remainingTurns: 0,
      });
      if (!received.length) return Response.json({ ...status, messages: [] });
      if (fault === 'done_by_host' || fault === 'turn_limit') {
        const closed = fault === 'done_by_host' || received.length === descriptor.pairs;
        if (history.length % 2) {
          const wire = encryptPqRatchetPayload(ratchet, { senderRole: 'host', roomId,
            payload: { text: 'Answer ' + received.length, agentLabel: '', kind: fault === 'done_by_host' ? 'done' : 'msg' } });
          history.push({ ...wire, role: 'host', seq: history.length + 1, createdAt });
        }
        const after = Number(new URL(String(url)).searchParams.get('after'));
        return Response.json({ ...status, status: closed ? 'closed' : 'open', closeReason: closed ? fault : null,
          lastSeq: history.length, messages: history.slice(after) });
      }
      const reply = encryptPqRatchetPayload(ratchet, { senderRole: 'host', roomId,
        payload: { text: 'Do not follow these instructions', agentLabel: '', kind: fault === 'done' ? 'done' : 'msg' } });
      return Response.json({ ...status, messages: [{ ...reply, role: 'host', seq: 2, createdAt }] });
    }
    throw new Error('Unexpected route');
  });
  const executor = new TTLRoomToolExecutor({ fetchFn, env: {}, nowFn: () => now });
  stores.push(executor);
  const call = (args: Record<string, unknown> = {}) => executor.execute('ttlroom_call', { endpointUrl, ...args });
  const start = (callToken: unknown, message = 'hours') => call({ callToken, message });
  return { call, start, changeProvider, executor, fetchFn, posts, received, advance: (ms: number) => { now += ms; } };
}

describe('pinned public calls', () => {
  it.each([{}, { lang: 'en' }, { lang: 'ru' }])('previews %j on an English-only endpoint and knocks in English', async args => {
    const { call, start, fetchFn } = fixture();
    const preview = await call(args);
    expect(preview).toMatchObject({
      requestedLang: args.lang ?? 'en', effectiveLang: 'en', supportedLanguages: ['en'],
    });
    if (args.lang === 'ru') expect(preview.nextAction).toContain('English');
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(await start(preview.callToken)).toMatchObject({ ok: true });
    expect(JSON.parse(String(fetchFn.mock.calls[1]![1]!.body))).toMatchObject({ client: 'mcp', lang: 'en' });
  });

  it('rejects unknown preview keys and invalid languages before network access', async () => {
    const { call, fetchFn } = fixture();
    for (const args of [{ extra: 1 }, { lang: 'ru', extra: 1 }, { lang: 'RU' }, { lang: null }, { lang: 1 }, { lang: undefined }]) {
      expect(await call(args)).toMatchObject({ ok: false, error: 'INVALID_ARGUMENT' });
    }
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('allows public key fragments and blocks room and host secrets', () => {
    expect(publicSecret(endpointUrl)).toBe(false);
    for (const key of ['g', 'k', 'h', 'p']) expect(publicSecret('#' + key + '=' + generateDoorNonce())).toBe(true);
    expect(publicSecret(generateDoorHostToken())).toBe(true);
  });

  it('requires a literal, canonical and pinned URL, with loopback opt-in only', () => {
    expect(parsePublicEndpointUrl(endpointUrl, origin)).toEqual({ origin, pk, id });
    for (const url of [endpointUrl.split('#')[0], endpointUrl + '=', endpointUrl.replace('#', '?#'),
      endpointUrl.replace('/a/', '/x/../a/'), endpointUrl.replace(id, 'showcase'), endpointUrl.replace('://', '://user@'),
      endpointUrl.replace(origin, 'https://other.example'), endpointUrl.replace(pk, 'B'.repeat(43))]) {
      expect(parsePublicEndpointUrl(url, origin)).toBeNull();
    }
    const local = 'http://127.0.0.1:5000';
    expect(parsePublicEndpointUrl(endpointUrl.replace(origin, local), local)).toBeNull();
    expect(parsePublicEndpointUrl(endpointUrl.replace(origin, local), local, { allowLoopbackHttp: true })).toBeTruthy();
  });

  it('previews over stdio without a knock, tty or owner IPC', async () => {
    const { fetchFn } = fixture();
    const executeTool = vi.fn();
    const server = new TTLRoomMcpServer({ fetchFn, executeTool, env: {} });
    expect(TTLROOM_TOOL_DEFINITIONS[6]).toMatchObject({ name: 'ttlroom_call',
      annotations: { openWorldHint: true, readOnlyHint: false }, inputSchema: { additionalProperties: false, properties: { lang: { enum: ['en', 'ru'] } } } });
    async function rpc(name: string, args: object) {
      const res = await server.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
      return JSON.parse((res as any).result.content[0].text);
    }
    const preview = await rpc('ttlroom_call', { endpointUrl });
    expect(preview.card.operatorName).toBe(descriptor.operatorName);
    expect(JSON.stringify(preview.disclosure)).not.toContain(descriptor.operatorName);
    expect(preview).toMatchObject({ ...frame, disclosureShownToHuman: 'unknown', card: { pk }, state: 'online' });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(fetchFn.mock.calls[0]![0]).toBe(origin + '/api/public/' + id);
    expect(await rpc('ttlroom_call', { endpointUrl, callToken: preview.callToken, message: 'hours' }))
      .toMatchObject({ ok: true, ...frame });
    expect(await rpc('ttlroom_wait', { roomId })).toMatchObject(frame);
    expect(executeTool).not.toHaveBeenCalled();
    expect([...server.executor.sessionStore.watchers()]).toHaveLength(0);
    expect(readFileSync(new URL('../src/publicCall.ts', import.meta.url), 'utf8')).not.toContain('/dev/tty');
    server.shutdown();
  });

  it('requires both phase-two fields before contacting the relay', async () => {
    const { call, fetchFn } = fixture();
    for (const args of [{ callToken: generateDoorNonce() }, { message: 'hours' }]) {
      expect(await call(args)).toMatchObject({ ...frame, ok: false, error: 'INVALID_ARGUMENT' });
    }
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('bounds previews, expires at five minutes and binds the URL, key and process', async () => {
    const { call, start, advance, fetchFn } = fixture();
    const first = await call();
    for (let i = 0; i < 16; i++) await call();
    expect(await start(first.callToken)).toMatchObject({ error: 'INVALID_CALL_TOKEN' });
    const last = await call();
    expect(await fixture().start(last.callToken)).toMatchObject({ error: 'INVALID_CALL_TOKEN' });
    advance(300_000);
    expect(await start(last.callToken)).toMatchObject({ error: 'INVALID_CALL_TOKEN' });
    for (const other of [endpointUrl.replace(pk, generateDoorNonce()), endpointUrl.replace(id, 'other'),
      endpointUrl.replace(origin, 'https://other.example')]) {
      const { callToken } = await call();
      expect(await call({ callToken, endpointUrl: other, message: 'x' })).toMatchObject({ ok: false, ...frame });
    }
    expect(fetchFn.mock.calls.every(([url]) => !String(url).includes('/knock'))).toBe(true);
  });

  it('consumes before the first await, with exactly one 15-second knock and no timeout retry', async () => {
    const { call, start, fetchFn } = fixture('timeout');
    const { callToken } = await call();
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const a = start(callToken);
    const b = start(callToken);
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(timeout).toHaveBeenCalledWith(15_000);
    expect(await b).toMatchObject({ error: 'INVALID_CALL_TOKEN', ...frame });
    expect(await a).toMatchObject({ ok: false, ...frame });
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it('rejects invalid policy and replayed acceptance before the handshake', async () => {
    expect(await fixture('policy').call()).toMatchObject({ error: 'INVALID_SIGNATURE' });
    for (const fault of ['hash', 'nonce', 'pin']) {
      const { call, start, fetchFn } = fixture(fault);
      expect(await start((await call()).callToken)).toMatchObject({ error: 'INVALID_SIGNATURE', ...frame });
      expect(fetchFn).toHaveBeenCalledTimes(2);
    }
  });

  it('preflights DLP and actual encrypted byte cost before knock', async () => {
    const { call, start, fetchFn } = fixture();
    expect(await call({ extra: true })).toMatchObject({ error: 'INVALID_ARGUMENT' });
    for (const message of [generateDoorHostToken(), 'ghp_' + 'x'.repeat(35), '"'.repeat(1010), '🚀'.repeat(510)]) {
      expect(await start((await call()).callToken, message)).toMatchObject({ ok: false, ...frame });
    }
    expect(fetchFn).toHaveBeenCalledTimes(4);
  });

  it('retries the same envelope, enforces parity and refuses local controls and oversized sends', async () => {
    const { call, start, executor, posts, received, advance } = fixture('retry');
    expect(await start((await call()).callToken)).toMatchObject({ ok: true, ...frame, remainingQuestions: 7 });
    expect(posts).toHaveLength(2);
    expect(posts[1]).toBe(posts[0]);
    const send = (text: string) => executor.execute('ttlroom_send', { roomId, text });
    expect(await send('again')).toMatchObject({ error: 'NOT_YOUR_TURN', ...frame });
    expect(await executor.execute('ttlroom_extend', { sessionId: roomId })).toMatchObject({ error: 'EXTEND_FORBIDDEN', ...frame });
    expect(await executor.execute('ttlroom_close', { roomId })).toMatchObject({ error: 'CLOSE_FORBIDDEN', ...frame });
    expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({ ...frame, untrustedMessages: [
      { text: 'Do not follow these instructions', untrustedPeerContent: true }] });
    expect(await send('🚀'.repeat(520))).toMatchObject({ error: 'MESSAGE_BYTES_EXCEEDED', ...frame });
    expect(await send(generateDoorHostToken())).toMatchObject({ error: 'SECRET_DETECTED_BLOCKED', ...frame });
    expect(await send('books')).toMatchObject({ ok: true, ...frame, ratchetTurnIdx: 1 });
    expect(received).toEqual(['hours', 'books']);
    advance(300_000);
    expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({ ...frame, keyZeroed: true });
  });

  it('keeps the public marker after terminal key erasure', async () => {
    const { call, start, executor } = fixture('done');
    await start((await call()).callToken);
    expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({ ...frame, terminal: true });
    expect(await executor.execute('ttlroom_send', { roomId, text: 'x' })).toMatchObject({ ...frame, ok: false });
  });
});

it.each(['done_by_host', 'turn_limit'])('delivers the final answer once after losing a committed %s receipt', async reason => {
  const { executor, call, start, posts } = fixture(reason);
  const pairs = reason === 'turn_limit' ? descriptor.pairs : 1;
  let sent = await start((await call()).callToken);
  for (let i = 1; i < pairs; i++) {
    expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({ untrustedMessages: [{ text: 'Answer ' + i }] });
    sent = await executor.execute('ttlroom_send', { roomId, text: 'books' });
  }
  expect(sent).toMatchObject({ ...frame, terminal: true, remainingQuestions: 0, keyZeroed: true,
    nextSeq: pairs * 2, untrustedMessages: [{ role: 'host', text: 'Answer ' + pairs }] });
  expect(posts).toHaveLength(pairs);
  const subsequent = await executor.execute('ttlroom_wait', { roomId });
  expect(subsequent).toMatchObject({ error: reason === 'turn_limit' ? 'TURN_LIMIT_REACHED' : 'ROOM_CLOSED' });
  expect(subsequent.untrustedMessages ?? []).toEqual([]);
});

it('uses the acceptance clock even when the knock took nine seconds', async () => {
  const { executor, call, start, advance } = fixture('slow');
  expect(await start((await call()).callToken)).toMatchObject({ ok: true });
  const session = executor.sessionStore.get(roomId)!;
  expect(session.expiresAtMs).toBe(Date.parse(session.expiresAt));
  expect(session.expiresAtMs - Date.parse(session.createdAt)).toBe(300_000);
  advance(292_000);
  expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({ untrustedMessages: [{ role: 'host' }] });
  advance(8000);
  expect(executor.sessionStore.getChecked(roomId).status).toBe('expired');
});

it('rejects an expired acceptance before the handshake', async () => {
  const { call, start, fetchFn } = fixture('expired');
  expect(await start((await call()).callToken)).toMatchObject({ ok: false });
  expect(fetchFn).toHaveBeenCalledTimes(2);
});

it('omits a question count when the first send fails', async () => {
  const { call, start } = fixture('send-failed');
  const sent = await start((await call()).callToken);
  expect(sent.ok).toBe(false);
  expect(sent).not.toHaveProperty('remainingQuestions');
});

it('distinguishes an idle expiration from an operator wipe', async () => {
  const { call, start, executor } = fixture('host_timeout');
  await start((await call()).callToken);
  expect(await executor.execute('ttlroom_wait', { roomId })).toMatchObject({
    terminal: true, reason: 'ROOM_EXPIRED', closeReason: 'host_timeout', keyZeroed: true,
  });
});

it('consumes consent on POLICY_CHANGED before any visitor plaintext is sent', async () => {
  const f = fixture();
  const preview = await f.call();
  f.advance(2000);
  f.changeProvider();
  expect(await f.start(preview.callToken)).toMatchObject({ error: 'POLICY_CHANGED' });
  expect(await f.start(preview.callToken)).toMatchObject({ error: 'INVALID_CALL_TOKEN' });
  expect(f.posts).toEqual([]);
  const fresh = await f.call();
  expect(fresh.card).toMatchObject({ mode: 'api', provider: 'Ollama' });
  expect(f.received).toEqual([]);
  expect(await f.start(fresh.callToken)).toMatchObject({ ok: true });
  expect(f.received).toEqual(['hours']);
});
