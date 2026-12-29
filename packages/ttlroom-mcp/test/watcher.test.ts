import { randomBytes } from 'node:crypto';
import { expect, it, onTestFinished, vi } from 'vitest';
import { encryptE2eePayload } from '../src/crypto';
import { TTLRoomRelayClient } from '../src/relayClient';
import { TTLRoomToolExecutor } from '../src/tools';
import { PQ_SUITE_ID, type RoomSession, type WireE2eeMessage } from '../src/types';
import { RoomWatcher, type Availability, type WatchOptions } from '../src/watcher';

const origin = 'http://127.0.0.1:1';
const roomId = 'rm_0123456789abcdef';
const headers = { 'Content-Type': 'text/event-stream; charset=utf-8' };

it('streams UTF-8 through split CRLF, ignores keepalive and presence and authenticates only in headers', async () => {
  const token = randomBytes(32).toString('base64url');
  const events: unknown[] = [];
  const relay = new TTLRoomRelayClient(async (input, init) => {
    expect(String(input)).toBe(origin + '/api/rooms/' + roomId + '/stream');
    expect(init?.redirect).toBe('error');
    const h = new Headers(init?.headers);
    expect(h.get('Accept')).toBe('text/event-stream');
    expect(h.get('X-Relay-Token') === token).toBe(true);
    expect(h.get('X-TTLRoom-Client')).toBe('mcp');
    expect(h.get('X-TTLRoom-Observe')).toBe('1');
    const wire = ': keepalive\r\n\r\nevent: presence\ndata: {}\n\nevent: snapshot\r\ndata: {"label":\r\ndata: "光"}\r\n\r\n' +
      'event: pq_handshake\ndata: {}\n\nevent: message\ndata: {}\n\nevent: closed\ndata: {}\n\n';
    return new Response(new ReadableStream({ start(c) {
      for (const byte of Buffer.from(wire)) c.enqueue(Uint8Array.of(byte));
      c.close();
    } }), { headers });
  });
  await relay.streamRoom(origin, roomId, token, {
    signal: new AbortController().signal, onEvent: (name, data) => { events.push([name, data]); },
  });
  expect(events).toEqual([['snapshot', { label: '光' }], ['pq_handshake', {}], ['message', {}], ['closed', {}]]);
});

it.each(['data: ' + 'a'.repeat(524289), ('data: ' + 'b'.repeat(999) + '\n').repeat(550)])(
  'bounds unterminated SSE lines and events', async wire => {
    const relay = new TTLRoomRelayClient(async () => new Response(wire, { headers }));
    await expect(relay.streamRoom(origin, roomId, '', {
      signal: new AbortController().signal, onEvent: vi.fn(),
    })).rejects.toThrow(/SSE_(LINE|EVENT)_LIMIT/);
  },
);

it('preserves subscriber admission errors for both transports', async () => {
  const relay = new TTLRoomRelayClient(async () =>
    Response.json({ error: { code: 'TOO_MANY_SUBSCRIBERS' } }, { status: 429 }));
  const expected = { status: 429, code: 'TOO_MANY_SUBSCRIBERS' };
  await expect(relay.streamRoom(origin, roomId, '', {
    signal: new AbortController().signal, onEvent: vi.fn(),
  })).rejects.toMatchObject(expected);
  await expect(relay.pollMessages(origin, roomId, '', 0, 25)).rejects.toMatchObject(expected);
});

function harness(options: WatchOptions & { recover?: boolean; firstGap?: boolean } = {}) {
  const log: string[] = [];
  const hints: Availability[] = [];
  const keyBytes = randomBytes(32);
  const history: WireE2eeMessage[] = [];
  const session: RoomSession = {
    role: 'host', roomId, origin, keyBytes, token: randomBytes(32).toString('base64url'),
    encryptionMode: 'e2ee', ownSeqs: new Set(), lastSeq: 0, createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(), expiresAtMs: Date.now() + 60_000, closed: false,
  };
  const wire = (seq: number): WireE2eeMessage => ({
    seq, createdAt: session.createdAt, role: 'guest', kind: 'msg',
    ...encryptE2eePayload(keyBytes, { roomId, role: 'guest', kind: 'msg', payload: { text: 'turn ' + seq } }),
  });
  let stream!: ReadableStreamDefaultController<Uint8Array>;
  let status = 200;
  let closed = false;
  let streams = 0;
  let polls = 0;
  const executor = new TTLRoomToolExecutor({ fetchFn: async (input, init) => {
    const url = new URL(String(input));
    expect(new Headers(init?.headers).get('X-TTLRoom-Observe')).toBe('1');
    if (url.pathname.endsWith('/stream')) {
      streams++;
      if (options.recover && streams === 1) return new Response('not SSE');
      return new Response(new ReadableStream({ start(c) { stream = c; } }), { headers });
    }
    if (url.pathname.endsWith('/status')) return Response.json({ roomId, role: 'host', status: 'open', wiped: false });
    log.push(url.search);
    polls++;
    if (!status) throw new Error('offline');
    if (status !== 200) return Response.json({}, { status });
    const after = options.firstGap && polls === 1 ? 1 : Number(url.searchParams.get('after'));
    return Response.json({
      roomId, role: 'host', status: closed ? 'closed' : 'open', wiped: false, lastSeq: history.at(-1)?.seq ?? 0,
      messages: history.filter(message => message.seq > after),
    });
  } });
  executor.sessionStore.set(session);
  const identity = { profile: 'test', generation: 'fresh', sessionHandle: 'opaque' };
  const watcher = new RoomWatcher(session, executor, identity, {
    onAvailability: hint => { hints.push(hint); }, retryMs: 5, probeMs: 100, ...options,
  });
  session.owner = { sessionHandle: identity.sessionHandle, watcher };
  watcher.start();
  onTestFinished(async () => { await watcher.stop(); executor.sessionStore.zeroAll(); });
  function emit(event: string, data: object) {
    stream.enqueue(Buffer.from('event: ' + event + '\ndata: ' + JSON.stringify({ roomId, ...data }) + '\n\n'));
  }
  return { history, wire, emit, hints, watcher, session, log, executor,
    stream: () => stream, close: () => { closed = true; }, streams: () => streams, respond: (code: number) => { status = code; } };
}

it('deduplicates snapshot overlap and a Classic envelope replay with a new sequence number', async () => {
  const { history, wire, emit, hints, watcher } = harness();
  history.push(wire(1), wire(2));
  emit('snapshot', { messages: history, lastSeq: 2 });
  emit('message', { message: history[1] });
  history.push({ ...history[0]!, seq: 3 });
  emit('message', { message: history[2] });
  await vi.waitFor(() => expect(watcher.status().seenSeq).toBe(3));
  expect(hints).toHaveLength(1);
  expect(watcher.status().processedSeq).toBe(0);
  const batch = await watcher.drain();
  expect(batch.untrustedMessages).toMatchObject([{ seq: 1 }, { seq: 2 }]);
  expect(batch.toSeq).toBe(3);
  expect((await watcher.drain(String(batch.batchId))).untrustedMessages).toEqual([]);
  expect(watcher.status().acknowledgedSeq).toBe(3);
});

it('uses ordered history for metadata-only snapshots and skips self hints before POST completion', async () => {
  const { history, wire, emit, hints, watcher, session, log } = harness();
  history.push({ ...wire(1), role: 'host' });
  emit('message', { message: history[0] });
  await vi.waitFor(() => expect(watcher.status().seenSeq).toBe(1));
  expect(hints).toHaveLength(0);
  session.ownSeqs.add(1);
  history.push(wire(2), wire(3));
  emit('snapshot', { lastSeq: 3, messages: [] });
  await vi.waitFor(() => expect(hints).toHaveLength(1));
  expect(log).toEqual(['?after=0&wait=0']);
  expect(watcher.status().processedSeq).toBe(0);
  expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 2 }, { seq: 3 }]);
});

it.each(['tamper', 'gap'])('latches a diagnostic on %s without advancing, retrying or releasing plaintext', async scenario => {
  const { history, wire, watcher, log, session } = harness();
  history.push(scenario === 'gap' ? wire(2) : { ...wire(1), ciphertext: 'invalid' });
  const result = await watcher.drain();
  const diagnostic = scenario === 'gap' ? 'INVALID_MESSAGE_ORDER' : 'DECRYPT_FAILED';
  expect(result).toEqual({ ok: false, error: diagnostic });
  expect(session.keyBytes.every(byte => !byte)).toBe(true);
  expect(watcher.status()).toMatchObject({ diagnostic, processedSeq: 0, acknowledgedSeq: 0, transport: 'stopped' });
  const calls = log.length;
  expect(await watcher.drain()).toEqual(result);
  expect(log).toHaveLength(calls);
});

it.each([401, 403, 404, 410])('retains a batch offline but invalidates it on confirmed HTTP %s', async code => {
  const { history, wire, watcher, respond, session } = harness();
  history.push(wire(1));
  const first = await watcher.drain();
  respond(0);
  expect((await watcher.drain()).error).toBe('NETWORK_ERROR');
  expect(watcher.status().hasUnackedBatch).toBe(true);
  respond(200);
  expect((await watcher.drain()).batchId).toBe(first.batchId);
  respond(code);
  expect(await watcher.drain()).toMatchObject({
    ok: true, terminal: true, keyZeroed: true, roomStatus: code === 410 ? 'expired' : 'closed',
    wiped: false, retryable: false, reason: code === 410 ? 'ROOM_EXPIRED' : 'RELAY_ACCESS_LOST', untrustedMessages: [],
  });
  expect(session.closed).toBe(true);
  expect(watcher.status().hasUnackedBatch).toBe(false);
});

it('holds only one bounded batch and accepts a receipt on the next drain', async () => {
  const { history, wire, watcher } = harness();
  for (let seq = 1; seq <= 42; seq++) history.push(wire(seq));
  const [a, b] = await Promise.all([watcher.drain(), watcher.drain()]);
  expect(a.batchId).toBe(b.batchId);
  expect(a.untrustedMessages).toHaveLength(40);
  const next = await watcher.drain(String(a.batchId));
  expect(next.untrustedMessages).toMatchObject([{ seq: 41 }, { seq: 42 }]);
  expect(watcher.status()).toMatchObject({ acknowledgedSeq: 40, processedSeq: 42 });
  expect((await watcher.ack(String(a.batchId))).ok).toBe(true);
  expect(watcher.status().hasUnackedBatch).toBe(true);
});

it('recovers a gap from the committed cursor before processing the first out-of-order response', async () => {
  const { history, wire, watcher, log } = harness({ firstGap: true });
  history.push(wire(1), wire(2));
  expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 1 }, { seq: 2 }]);
  expect(log).toEqual(['?after=0&wait=0', '?after=0&wait=0']);
  expect(watcher.status()).toMatchObject({ processedSeq: 2, acknowledgedSeq: 0 });
});

it('probes back to SSE after polling and keeps the lease across snapshot replay', async () => {
  const { history, wire, watcher, log, emit, hints, streams } = harness({ recover: true });
  history.push(wire(1));
  await vi.waitFor(() => expect(streams()).toBe(2));
  expect(log).toContain('?after=1&wait=25');
  expect(watcher.status()).toMatchObject({ transport: 'sse', seenSeq: 1, processedSeq: 0 });
  emit('snapshot', { lastSeq: 1, messages: history });
  emit('message', { message: wire(2) });
  await vi.waitFor(() => expect(watcher.status().seenSeq).toBe(2));
  expect(hints).toHaveLength(1);
  await watcher.stop();
  expect(watcher.status().transport).toBe('stopped');
});

it('extends the watchdog on keepalive and cancels the reader after a stalled heartbeat', async () => {
  vi.useFakeTimers();
  try {
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const cancel = vi.fn();
    const relay = new TTLRoomRelayClient(async () => new Response(new ReadableStream({
      start(c) { controller = c; }, cancel,
    }), { headers }));
    const stream = relay.streamRoom(origin, roomId, '', {
      signal: new AbortController().signal, onEvent: vi.fn(), heartbeatMs: 100, sseFallbackTimeoutMs: 50,
    });
    const rejected = expect(stream).rejects.toThrow('SSE_TIMEOUT');
    await vi.advanceTimersByTimeAsync(40);
    controller.enqueue(Buffer.from(': keepalive\n\n'));
    await vi.advanceTimersByTimeAsync(80);
    expect(cancel).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(20);
    await rejected;
    expect(cancel).toHaveBeenCalledOnce();
  } finally {
    vi.useRealTimers();
  }
});

it('keeps the long-poll cursor behind a concurrent peer gap when POST returns first', async () => {
  const { watcher, log, hints, history, wire, session } = harness({ recover: true, probeMs: 10_000 });
  session.ownSeqs.add(1);
  watcher.sent(1);
  history.push({ ...wire(1), role: 'host' });
  await vi.waitFor(() => expect(log).toContain('?after=1&wait=25'));
  log.length = 0;
  session.ownSeqs.add(3);
  watcher.sent(3);
  history.push(wire(2), { ...wire(3), role: 'host' });
  await vi.waitFor(() => expect(log).toContain('?after=3&wait=25'));
  expect(log[0]).toBe('?after=1&wait=25');
  expect(hints).toMatchObject([{ highestSeq: 3, reason: 'message' }]);
  expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 2 }]);
});

it.each(['empty', 'self', '409'])('retires a closed %s history with no unread peers immediately', async scenario => {
  const { watcher, session, executor, close, emit, history, wire } = harness();
  if (scenario === 'self') {
    history.push({ ...wire(1), role: 'host' });
    session.ownSeqs.add(1);
  }
  close();
  if (scenario === '409') watcher.closedByPost();
  else emit('closed', { wiped: false });
  await vi.waitFor(() => expect(session.closed).toBe(true));
  expect(session.keyBytes.every(byte => !byte)).toBe(true);
  expect(session.token).toBe('');
  expect(executor.sessionStore.peekClosed(roomId)?.closed).toBe(true);
  expect(await watcher.drain()).toMatchObject({ terminal: true, roomStatus: 'closed', keyZeroed: true });
});

it.each(['final', 'burn'])('retries transient 409 history and still observes %s', async scenario => {
  const { watcher, respond, close, log, history, wire, session, hints, emit } = harness({ retryMs: 100 });
  respond(0);
  watcher.closedByPost();
  expect(session.finalTurnOnly).toBe(true);
  await vi.waitFor(() => expect(log.length).toBeGreaterThan(0));
  expect(watcher.status().transport).toBe('sse');
  if (scenario === 'burn') {
    emit('closed', { wiped: true });
    await vi.waitFor(() => expect(session.closed).toBe(true));
    expect(await watcher.drain()).toMatchObject({ terminal: true, wiped: true });
  } else {
    history.push(wire(1));
    close();
    respond(200);
    await vi.waitFor(() => expect(hints).toHaveLength(1));
    expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 1 }]);
  }
});

it('erases keys on receipt of a valid prefix preceding a fatal decrypt failure', async () => {
  const { watcher, history, wire, session } = harness();
  history.push(wire(1), { ...wire(2), ciphertext: 'invalid' });
  const prefix = await watcher.drain();
  expect(prefix.untrustedMessages).toMatchObject([{ seq: 1 }]);
  expect(session.keyBytes.some(Boolean)).toBe(true);
  expect((await watcher.ack(String(prefix.batchId))).ok).toBe(true);
  expect(session.keyBytes.some(Boolean)).toBe(false);
  expect((await watcher.drain()).error).toBe('DECRYPT_FAILED');
});

it.each(['retry', 'drain', 'stop'])('handles rejected availability on an idle stream with %s', async scenario => {
  vi.useFakeTimers();
  try {
    const wake = vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue(undefined);
    const { watcher, history, wire, emit, stream } = harness({ onAvailability: wake, retryMs: 100 });
    history.push(wire(1));
    emit('message', { message: history[0] });
    await vi.advanceTimersByTimeAsync(50);
    expect(wake).toHaveBeenCalledOnce();
    stream().enqueue(Buffer.from(': keepalive\n'));
    if (scenario === 'stop') await watcher.stop();
    if (scenario === 'drain') await watcher.drain();
    await vi.advanceTimersByTimeAsync(500);
    expect(wake).toHaveBeenCalledTimes(scenario === 'retry' ? 2 : 1);
  } finally {
    vi.useRealTimers();
  }
});

it.each([
  ['snapshot', { messages: {}, lastSeq: 1 }],
  ['snapshot', { messages: [], lastSeq: -1 }],
  ['message', { message: { seq: 0, role: 'guest' } }],
  ['message', { message: { seq: 1, role: 'unknown' } }],
  ['closed', { roomId: 'wrong', wiped: true }],
] as const)('recovers from a malformed %s hint using authoritative history', async (event, data) => {
  const { watcher, history, wire, emit, hints, log } = harness({ probeMs: 10_000 });
  history.push(wire(1));
  emit(event, data);
  await vi.waitFor(() => expect(log).toContain('?after=1&wait=25'));
  expect(watcher.failure).toBeUndefined();
  expect(hints).toHaveLength(1);
  expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 1 }]);
});

it('resets consecutive EOF failures after healthy SSE events', async () => {
  const { streams, stream, emit, log } = harness({ probeMs: 10_000 });
  for (let count = 1; count <= 2; count++) {
    emit('snapshot', { messages: [], lastSeq: 0 });
    stream().close();
    await vi.waitFor(() => expect(streams()).toBe(count + 1));
  }
  expect(log.some(entry => entry.endsWith('wait=25'))).toBe(false);
});

it('bounds decoder slices and accepts standalone comments, empty events, bare CR and mid-event EOF', async () => {
  const events: string[] = [];
  const decode = vi.spyOn(TextDecoder.prototype, 'decode');
  try {
    const relay = new TTLRoomRelayClient(async () => new Response(new ReadableStream({ start(c) {
      c.enqueue(Buffer.from((':' + 'x'.repeat(1024) + '\n').repeat(520)));
      c.enqueue(Buffer.from('event: message\n\nevent: message\ndata:\n\nevent: snapshot\rdata: {}\r\revent: message\rdata: {}\r'));
      c.enqueue(Buffer.from('\revent: closed\ndata: {"partial":'));
      c.close();
    } }), { headers }));
    await relay.streamRoom(origin, roomId, '', {
      signal: new AbortController().signal, onEvent: name => { events.push(name); },
    });
    expect(decode.mock.calls.every(([input]) => (input?.byteLength ?? 0) <= 65536)).toBe(true);
    expect(events).toEqual(['snapshot', 'message']);
  } finally {
    decode.mockRestore();
  }
});

it('bounds the entire bridged wait including a blocked room queue before the IPC deadline', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, executor, log } = harness({ enabled: false });
    let release!: () => void;
    const operation = executor.sessionStore.runRoomOperation(roomId, () => new Promise<void>(resolve => { release = resolve; }));
    const wait = watcher.wait(30);
    await vi.advanceTimersByTimeAsync(50_000);
    expect(await wait).toEqual({ ok: false, error: 'WAIT_TIMEOUT' });
    release();
    await operation;
    expect(log).toHaveLength(0);
  } finally {
    vi.useRealTimers();
  }
});

it('returns the closed receipt on drain after a terminal batch and an own-only tail', async () => {
  const { watcher, history, wire, close, session } = harness();
  history.push(...Array.from({ length: 40 }, (_, i) => wire(i + 1)), { ...wire(41), role: 'host' });
  session.ownSeqs.add(41);
  close();
  const batch = await watcher.drain();
  expect(batch).toMatchObject({ terminal: true, keyZeroed: false, ackRequired: true, toSeq: 40 });
  expect(await watcher.drain(String(batch.batchId))).toMatchObject({
    ok: true, terminal: true, keyZeroed: true, roomStatus: 'closed', acknowledgedSeq: 41, untrustedMessages: [],
  });
  expect(session.keyBytes.some(Boolean)).toBe(false);
});

it('aborts an in-flight history read when the total wait budget runs out', async () => {
  vi.useFakeTimers();
  try {
    const { executor, watcher } = harness({ enabled: false });
    const aborted = vi.fn();
    vi.spyOn(executor.relay, 'pollMessages').mockImplementationOnce((_origin, _room, _token, _after, _wait, signal) =>
      new Promise((_, reject) => signal!.addEventListener('abort', () => { aborted(); reject(signal!.reason); })));
    const wait = watcher.wait(30);
    await vi.advanceTimersByTimeAsync(50_000);
    expect(await wait).toEqual({ ok: false, error: 'WAIT_TIMEOUT' });
    expect(aborted).toHaveBeenCalledOnce();
  } finally {
    vi.useRealTimers();
  }
});

it('reserves the final drain budget after a slow initial read instead of timing out idle', async () => {
  vi.useFakeTimers();
  try {
    const { executor, watcher, log } = harness({ enabled: false });
    const poll = executor.relay.pollMessages.bind(executor.relay);
    vi.spyOn(executor.relay, 'pollMessages').mockImplementationOnce(async (...args) => {
      await new Promise(resolve => setTimeout(resolve, 27_000));
      return poll(...args);
    });
    const wait = watcher.wait(30);
    await vi.advanceTimersByTimeAsync(35_001);
    expect(log).toHaveLength(2);
    expect(await wait).toMatchObject({ ok: true, untrustedMessages: [] });
  } finally {
    vi.useRealTimers();
  }
});

it('coalesces snapshot replay, caps wake leases and keeps manual drain available', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, history, hints, emit, wire, stream } = harness({ leaseMs: 100, maxWakes: 2 });
    stream().enqueue(Buffer.from(': keepalive\n'));
    emit('presence', {});
    await vi.advanceTimersByTimeAsync(200);
    expect(hints).toHaveLength(0);
    history.push(wire(1));
    emit('snapshot', { lastSeq: 1, messages: history });
    emit('snapshot', { lastSeq: 1, messages: history });
    await vi.advanceTimersByTimeAsync(10);
    expect(hints).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(hints).toHaveLength(2);
    expect(watcher.status().wake).toMatchObject({
      state: 'budget_exhausted', totalWakes: 2, maxWakes: 2, lastErrorCode: 'WAKE_BUDGET_EXCEEDED',
    });
    const batch = await watcher.drain();
    expect(batch.untrustedMessages).toMatchObject([{ seq: 1 }]);
    expect((await watcher.ack(String(batch.batchId))).ok).toBe(true);
    history.push(wire(2));
    emit('message', { message: history[1] });
    await vi.advanceTimersByTimeAsync(500);
    expect(hints).toHaveLength(2);
    expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 2 }]);
  } finally {
    vi.useRealTimers();
  }
});

it.each(['burn', 'expiry', 'receipt', 'stop'])('cancels accepted lease recovery on %s', async action => {
  vi.useFakeTimers();
  try {
    const { watcher, history, wire, hints, emit, session } = harness({ leaseMs: 100 });
    history.push(wire(1));
    emit('message', { message: history[0] });
    await vi.advanceTimersByTimeAsync(10);
    const first = await watcher.drain();
    expect(first.ackRequired).toBe(true);
    if (action === 'stop') await watcher.stop();
    if (action === 'receipt') await watcher.ack(String(first.batchId));
    if (action === 'burn') emit('closed', { wiped: true });
    if (action === 'expiry') vi.setSystemTime(session.expiresAtMs);
    await vi.advanceTimersByTimeAsync(400);
    expect(hints).toHaveLength(1);
    expect(watcher.status().hasUnackedBatch).toBe(false);
    if (action === 'burn' || action === 'expiry') expect(session.closed).toBe(true);
  } finally {
    vi.useRealTimers();
  }
});

it('pauses the lease during a slow drain and resumes recovery after an offline read', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, history, wire, hints, emit, executor } = harness({ leaseMs: 100 });
    history.push(wire(1));
    emit('message', { message: history[0] });
    await vi.advanceTimersByTimeAsync(10);
    vi.spyOn(executor.relay, 'pollMessages').mockImplementationOnce(async () => {
      await new Promise(resolve => setTimeout(resolve, 300));
      throw new Error('offline');
    });
    const read = watcher.drain();
    await vi.advanceTimersByTimeAsync(310);
    expect((await read).error).toBe('NETWORK_ERROR');
    expect(hints).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(100);
    expect(hints).toHaveLength(2);
    expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 1 }]);
  } finally {
    vi.useRealTimers();
  }
});

it('paces wake recovery across four failed waits during a history outage', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, history, wire, emit, hints, respond } = harness({ maxWakes: 3, leaseMs: 100 });
    history.push(wire(1));
    emit('message', { message: history[0] });
    await vi.advanceTimersByTimeAsync(5);
    respond(0);
    for (let i = 0; i < 4; i++) {
      expect(await watcher.wait(30)).toMatchObject({ ok: false, error: 'NETWORK_ERROR' });
      expect(watcher.status().wake).toMatchObject({ state: 'leased', totalWakes: 1 });
    }
    await vi.advanceTimersByTimeAsync(99);
    expect(hints).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(hints).toHaveLength(2);
    respond(200);
    expect((await watcher.drain()).untrustedMessages).toMatchObject([{ seq: 1 }]);
  } finally {
    vi.useRealTimers();
  }
});

it('wakes immediately when an SSE turn races an empty join drain', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, history, wire, emit, hints, executor } = harness();
    watcher.start(true);
    const poll = executor.relay.pollMessages.bind(executor.relay);
    vi.spyOn(executor.relay, 'pollMessages').mockImplementationOnce(async (...args) => {
      const empty = await poll(...args);
      history.push(wire(1));
      emit('message', { message: history[0] });
      await new Promise(resolve => setTimeout(resolve, 20));
      return empty;
    });
    const drain = watcher.drain();
    await vi.advanceTimersByTimeAsync(10);
    expect(watcher.status()).toMatchObject({ seenSeq: 1, wake: { state: 'draining', totalWakes: 0 } });
    await vi.advanceTimersByTimeAsync(10);
    expect(await drain).toMatchObject({ ok: true, untrustedMessages: [] });
    expect(watcher.status().wake).toMatchObject({ state: 'leased', totalWakes: 1 });
    expect(hints).toMatchObject([{ reason: 'message', highestSeq: 1 }]);
  } finally {
    vi.useRealTimers();
  }
});

it('preserves an opted-in PQ handshake hint when the active wait times out', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, session, hints, executor } = harness({ enabled: false, notifyPqReady: true });
    session.encryptionMode = 'pq_e2ee';
    session.pq = { suite: PQ_SUITE_ID, handshakeState: 'awaiting_guest', ratchet: null, pendingHostKeys: null };
    vi.spyOn(executor.relay, 'pollMessages').mockImplementationOnce((_origin, _room, _token, _after, _wait, signal) =>
      new Promise((_, reject) => signal!.addEventListener('abort', () => reject(signal!.reason))));
    const wait = watcher.wait(30);
    await vi.advanceTimersByTimeAsync(49_999);
    session.pq.handshakeState = 'established';
    watcher.handshakeEstablished();
    expect(hints).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1);
    expect(await wait).toEqual({ ok: false, error: 'WAIT_TIMEOUT' });
    expect(hints).toMatchObject([{ reason: 'handshake_established', highestSeq: 0 }]);
    expect(watcher.status().wake).toMatchObject({ state: 'leased', totalWakes: 1 });
  } finally {
    vi.useRealTimers();
  }
});

it('never reissues a handshake-only wake after a replayed snapshot', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, emit, hints, wire } = harness({ leaseMs: 100, notifyPqReady: true });
    watcher.handshakeEstablished();
    await vi.advanceTimersByTimeAsync(150);
    emit('snapshot', { lastSeq: 0, messages: [] });
    await vi.advanceTimersByTimeAsync(150);
    expect(hints).toMatchObject([{ reason: 'handshake_established' }]);
    emit('message', { message: wire(1) });
    await vi.advanceTimersByTimeAsync(10);
    expect(hints[1]?.reason).toBe('message');
  } finally {
    vi.useRealTimers();
  }
});

it('reserves both status and history requests for a slow awaiting PQ host', async () => {
  vi.useFakeTimers();
  try {
    const { executor, watcher, session, log } = harness({ enabled: false });
    session.encryptionMode = 'pq_e2ee';
    session.pq = { suite: PQ_SUITE_ID, handshakeState: 'awaiting_guest', ratchet: null, pendingHostKeys: null };
    const status = executor.relay.getStatus.bind(executor.relay);
    const poll = executor.relay.pollMessages.bind(executor.relay);
    const delay = () => new Promise(resolve => setTimeout(resolve, 9000));
    vi.spyOn(executor.relay, 'getStatus').mockImplementation(async (...args) => { await delay(); return status(...args); });
    vi.spyOn(executor.relay, 'pollMessages').mockImplementation(async (...args) => { await delay(); return poll(...args); });
    const wait = watcher.wait(30);
    await vi.advanceTimersByTimeAsync(43_001);
    expect(log).toHaveLength(2);
    expect(await wait).toMatchObject({ ok: true, pqHandshakeState: 'awaiting_guest', untrustedMessages: [] });
  } finally {
    vi.useRealTimers();
  }
});

it('spends no wake budget across four active waits then wakes on the fifth peer turn', async () => {
  vi.useFakeTimers();
  try {
    const { watcher, history, wire, hints, emit } = harness({ maxWakes: 3 });
    for (let seq = 1; seq <= 4; seq++) {
      const wait = watcher.wait(30);
      await vi.advanceTimersByTimeAsync(5);
      expect(watcher.status().wake.state).toBe('draining');
      const message = wire(seq);
      history.push(message);
      emit('message', { message });
      await vi.advanceTimersByTimeAsync(5);
      const batch = await wait;
      expect(batch.untrustedMessages).toMatchObject([{ seq }]);
      expect((await watcher.ack(String(batch.batchId))).ok).toBe(true);
      expect(watcher.status().wake).toMatchObject({ state: 'idle', totalWakes: 0 });
      expect(hints).toHaveLength(0);
    }
    history.push(wire(5));
    emit('message', { message: history[4] });
    await vi.advanceTimersByTimeAsync(5);
    expect(hints).toMatchObject([{ highestSeq: 5 }]);
    expect(watcher.status().wake).toMatchObject({ state: 'leased', totalWakes: 1 });
  } finally {
    vi.useRealTimers();
  }
});

it('reschedules cleanup on a peer extension, ignores stale status and wipes at the new deadline', async () => {
  vi.useFakeTimers();
  try {
    const { session, emit, executor } = harness();
    const next = session.expiresAtMs + 300_000;
    const old = session.expiresAt;
    emit('extend', { expiresAt: new Date(next).toISOString() });
    emit('status', { expiresAt: old });
    await vi.advanceTimersByTimeAsync(1);
    expect(session.expiresAtMs).toBe(next);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(executor.sessionStore.get(roomId) === session).toBe(true);
    expect(session.keyBytes.some(Boolean)).toBe(true);
    await vi.advanceTimersByTimeAsync(300_000);
    expect(session.closed).toBe(true);
    expect(session.keyBytes.some(Boolean)).toBe(false);
  } finally { vi.useRealTimers(); }
});

it('retains 2400 Classic fingerprints and fails closed on overflow', async () => {
  const { history, wire, watcher } = harness({ enabled: false });
  const first = wire(1);
  const second = wire(2);
  let receipt: string | undefined;
  for (let offset = 0; offset < 2400; offset += 40) {
    history.length = 0;
    for (let n = offset + 1; n <= offset + 40; n++) history.push(n === 1 ? first : n === 2 ? second : wire(n));
    const batch = await watcher.drain(receipt);
    expect(batch.untrustedMessages).toHaveLength(40);
    receipt = String(batch.batchId);
  }
  history.length = 0;
  history.push({ ...first, seq: 2401 }, wire(2402), { ...second, seq: 2403 }, { ...first, seq: 2404 });
  expect(await watcher.drain(receipt)).toMatchObject({ ok: false, error: 'ROOM_LIMIT_REACHED' });
  expect(watcher.status().processedSeq).toBe(2401);
});

it.each(['leased', 'retrying'])('renews a %s wake across an SSE extension near expiry', async state => {
  vi.useFakeTimers();
  try {
    const notify = vi.fn().mockResolvedValue(undefined);
    if (state === 'retrying') notify.mockRejectedValueOnce(new Error());
    const { session, emit, wire, watcher } = harness({ onAvailability: notify, retryMs: 2000, heartbeatMs: 180_000 });
    await vi.advanceTimersByTimeAsync(59_000);
    emit('message', { message: wire(1) });
    await vi.advanceTimersByTimeAsync(1);
    expect(watcher.status().wake.state).toBe(state);
    emit('extend', { expiresAt: new Date(session.expiresAtMs + 300_000).toISOString() });
    await vi.advanceTimersByTimeAsync(state === 'retrying' ? 2000 : 120_000);
    expect(notify).toHaveBeenCalledTimes(2);
    expect(session.closed).toBe(false);
  } finally { vi.useRealTimers(); }
});

it('stops before a 96 KiB boundary and resumes at the first undelivered Classic message', async () => {
  const { history, session, watcher, wire } = harness({ enabled: false });
  for (let seq = 1; seq <= 8; seq++) {
    history.push({ ...wire(seq), ...encryptE2eePayload(session.keyBytes, {
      roomId, role: 'guest', kind: 'msg', payload: { text: 'x'.repeat(16_300) },
    }) });
  }
  const first = await watcher.drain();
  expect(Buffer.byteLength(JSON.stringify(first.untrustedMessages))).toBeLessThanOrEqual(98_304);
  expect(Object.keys(first).indexOf('batchId')).toBeLessThan(Object.keys(first).indexOf('untrustedMessages'));
  expect(first.toSeq).toBe(5);
  const second = await watcher.drain(String(first.batchId));
  expect(second.fromSeq).toBe(6);
  expect(second.toSeq).toBe(8);
});

it('re-signals a stalled unacknowledged batch only after approval and preserves the wake budget', async () => {
  const { wakeProbe } = await import('./ownerFixture');
  const { command, calls, responses } = await wakeProbe();
  responses.push({ exit: 1, output: { error: { code: 'agent_unknown' } } });
  const target = 'orca_session_id:00000000-0000-4000-8000-000000000002';
  const { watcher, wire, history, emit, executor } = harness({
    adapter: { kind: 'orca', command, target: target.replace(/2$/, '1') },
    approveTarget: async selector => selector === target, maxWakes: 2,
  });
  history.push(wire(1));
  emit('message', { message: history[0] });
  await vi.waitFor(() => expect(watcher.status().wake.lastErrorCode).toBe('WAKE_TARGET_UNKNOWN'));
  const old = await watcher.drain();
  expect(watcher.status().wake.state).toBe('stalled');
  const context = { generation: 'fresh', bridgeId: 'B', sessionHint: target };
  expect(await watcher.claim({ ...context, sessionHint: 'untrusted' })).toMatchObject({ wake: 'no_target' });
  expect(await watcher.claim({ ...context, generation: 'stale' })).toMatchObject({ error: 'GENERATION_MISMATCH' });
  expect(watcher.status().wake.totalWakes).toBe(1);
  const fresh = await executor.execute('ttlroom_wait', { roomId, claimWake: true }, context);
  expect(fresh).toMatchObject({ wakeClaimed: true, batchId: old.batchId, redelivered: true });
  await vi.waitFor(() => expect(calls[1]?.argv[2]).toBe(target));
  expect(watcher.status().wake.totalWakes).toBe(2);
  expect(watcher.status().wake.lastErrorCode).toBeUndefined();
  await watcher.ack(String(fresh.batchId));
  history.push(wire(2));
  emit('message', { message: history[1] });
  await vi.waitFor(() => expect(watcher.status().wake.state).toBe('budget_exhausted'));
  expect(calls).toHaveLength(2);
});

it('rejects a claim when closure wins during target verification', async () => {
  let confirm!: (approved: boolean) => void;
  const { watcher } = harness({
    adapter: { kind: 'orca', command: '/bin/false', target: 'old' },
    approveTarget: () => new Promise(resolve => { confirm = resolve; }),
  });
  const pending = watcher.claim({ generation: 'fresh', bridgeId: 'B', sessionHint: '00000000-0000-4000-8000-000000000002' });
  watcher.closedByPost();
  confirm(true);
  expect((await pending).ok).toBe(false);
  expect(watcher.permits('A')).toBe(true);
});

it('leaves the original target intact after a passive read and a refused claim', async () => {
  const { wakeProbe } = await import('./ownerFixture');
  const { command, calls } = await wakeProbe();
  const target = 'orca_session_id:00000000-0000-4000-8000-000000000001';
  const approveTarget = vi.fn(async () => false);
  const { wire, history, emit, executor } = harness({ adapter: { kind: 'orca', command, target }, approveTarget });
  const context = { generation: 'fresh', bridgeId: 'B', sessionHint: target.replace(/1$/, '2') };
  const passive = executor.execute('ttlroom_wait', { roomId, waitSeconds: 1 }, context);
  history.push(wire(1));
  const first = await passive;
  expect(first.untrustedMessages).toMatchObject([{ seq: 1 }]);
  expect(approveTarget).not.toHaveBeenCalled();
  expect(await executor.execute('ttlroom_wait', { roomId, claimWake: true }, context)).toMatchObject({ wake: 'no_target' });
  expect(approveTarget).toHaveBeenCalledOnce();
  const receipt = await executor.execute('ttlroom_wait', { roomId, waitSeconds: 1, ackBatchId: first.batchId }, context);
  expect(receipt.timedOut).toBe(true);
  history.push(wire(2));
  emit('message', { message: history[1] });
  await vi.waitFor(() => expect(calls[0]?.argv[2]).toBe(target));
});

it.each([450, 950])('renews the claimed bridge lease when turn two arrives after %i ms', async delay => {
  const { wakeProbe } = await import('./ownerFixture');
  const { command, calls } = await wakeProbe();
  const target = 'orca_session_id:00000000-0000-4000-8000-000000000002';
  const { watcher, wire, history, emit, executor } = harness({
    adapter: { kind: 'orca', command, target: target.replace(/2$/, '1') },
    approveTarget: async selector => selector === target, leaseMs: 800,
  });
  history.push(wire(1));
  emit('message', { message: history[0] });
  await vi.waitFor(() => expect(watcher.status().wake.state).toBe('leased'));
  const first = await watcher.drain();
  const context = { generation: 'fresh', bridgeId: 'B', sessionHint: target };
  const claimed = await executor.execute('ttlroom_wait', { roomId, claimWake: true }, context);
  expect(claimed).toMatchObject({ redelivered: true, batchId: first.batchId, wakeClaimed: true });
  await vi.waitFor(() => expect(watcher.status().wake.state).toBe('leased'));
  const next = executor.execute('ttlroom_wait', { roomId, ackBatchId: claimed.batchId, waitSeconds: 3 }, context);
  await new Promise(resolve => setTimeout(resolve, delay));
  history.push(wire(2));
  emit('message', { message: history[1] });
  const second = await next;
  expect(second.untrustedMessages).toMatchObject([{ seq: 2 }]);
  await new Promise(resolve => setTimeout(resolve, 450));
  expect(calls).toHaveLength(2);
  await vi.waitFor(() => expect(calls[2]?.argv[2]).toBe(target), { timeout: 1500 });
});
