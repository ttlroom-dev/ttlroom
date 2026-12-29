import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { McpSnippet } from '../src/public/EndpointCard';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import vector from '../../../packages/ttlroom-crypto/vectors/door-v1.json';
import { isValidDoorDescriptor } from '@ttlroom/crypto';
import type { PqRatchetSession } from '../src/pqCrypto';
import { DoorClock, GuestChat, endpointUrl, envelopeBytes, knock, publicSecret, readCard } from '../src/public/doorClient';

const { origin, wire } = vector;
const { id, pk } = wire.showcase;
const signal = new AbortController().signal;
const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubGlobal('location', { origin });
  vi.stubGlobal('fetch', fetchMock.mockReset());
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('reads the signed browser card and builds the pinned MCP URL without admitting a room', async () => {
  fetchMock.mockResolvedValueOnce(Response.json(wire.endpoint));
  expect(endpointUrl(id, pk)).toBe(origin + '/a/' + id + '#pk=' + pk);
  expect(await readCard(id, null, signal)).toMatchObject({ policyHash: wire.knock.policyHash });
  expect(fetchMock).toHaveBeenCalledExactlyOnceWith(
    '/api/public/' + id,
    expect.objectContaining({
      method: 'GET',
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    }),
  );
});

it('refuses malformed public links before fetching and rejects substituted keys and budgets', async () => {
  await expect(readCard('showcase', pk, signal)).rejects.toMatchObject({ code: 'INVALID_LINK' });
  await expect(readCard(id, '', signal)).rejects.toMatchObject({ code: 'INVALID_LINK' });
  expect(fetchMock).not.toHaveBeenCalled();
  fetchMock.mockResolvedValueOnce(Response.json(wire.endpoint));
  await expect(readCard(id, wire.knock.nonce, signal)).rejects.toMatchObject({ code: 'MISMATCH' });
  const altered = structuredClone(wire.endpoint);
  altered.descriptor.pairs = 4;
  fetchMock.mockResolvedValueOnce(Response.json(altered));
  await expect(readCard(id, pk, signal)).rejects.toMatchObject({ code: 'MISMATCH' });
});

it('sends only admission fields and stops before handshake on an accept for a different nonce', async () => {
  fetchMock.mockResolvedValueOnce(Response.json(wire.endpoint));
  const card = await readCard(id, pk, signal);
  fetchMock.mockResolvedValueOnce(
    Response.json({
      ...wire.guestCreated,
      expiresAt: new Date(Date.now() + 300000).toISOString(),
    }),
  );
  const accepted = vi.fn();
  await expect(knock(card, 'ru', signal, accepted)).rejects.toMatchObject({ code: 'MISMATCH' });
  expect(accepted).not.toHaveBeenCalled();
  expect(fetchMock).toHaveBeenCalledTimes(2);
  const [url, init] = fetchMock.mock.calls[1]!;
  expect(url).toBe('/api/public/' + id + '/knock');
  expect(JSON.parse(String(init?.body))).toEqual({
    nonce: expect.stringMatching(/^[\w-]{43}$/),
    policyHash: card.policyHash,
    client: 'web',
    lang: 'ru',
  });
});

it('meters UTF-8, JSON escapes and the authentication tag and blocks room capabilities', () => {
  const text = 'Книга "A"\n';
  expect(envelopeBytes(text)).toBe(
    Buffer.byteLength(JSON.stringify({ text, agentLabel: '', kind: 'msg' })) + 16,
  );
  expect(publicSecret('#g=' + wire.knock.nonce)).toBe(true);
  expect(publicSecret('ttlh' + '_' + wire.knock.nonce)).toBe(true);
});

it.each([21, 46, 121, -121, 0])('keeps relay deadlines on a monotonic clock with %is browser skew', offset => {
  const server = Date.UTC(2026, 8, 1);
  let elapsed = 0;
  vi.spyOn(Date, 'now').mockImplementation(() => server + offset * 1000 + elapsed);
  vi.spyOn(performance, 'now').mockImplementation(() => 700 + elapsed);
  const timestamp = (ms: number) => new Date(server + ms).toISOString();
  const clock = new DoorClock(timestamp(180_000), 180, new Date(server).toUTCString());
  expect(clock.secondsLeft()).toBe(20);
  elapsed = 1200;
  expect(clock.secondsLeft()).toBe(19);
  clock.sent(timestamp(1000));
  expect(clock.secondsLeft()).toBe(45);
  elapsed = 6000;
  // A delayed reply must not restart a fresh 120 seconds at receipt.
  clock.answered(timestamp(3000));
  expect(clock.secondsLeft()).toBe(117);
  elapsed = 70_000;
  clock.sent(timestamp(70_000));
  expect(clock.secondsLeft()).toBe(45);
  elapsed = 75_000;
  clock.answered(timestamp(75_000));
  expect(clock.secondsLeft()).toBe(105);
  elapsed = 180_000;
  expect(clock.secondsLeft()).toBe(0);
});

it('bounds activity by the original relay expiry and rejects invalid or expired acceptances', () => {
  const server = Date.UTC(2026, 8, 1);
  const date = new Date(server).toUTCString();
  vi.spyOn(Date, 'now').mockReturnValue(server - 120_000);
  const clock = new DoorClock(new Date(server + 179_000).toISOString(), 180, date);
  expect(clock.secondsLeft()).toBe(19);
  expect(() => new DoorClock(date, 180, date)).toThrow('ROOM_EXPIRED');
  expect(() => new DoorClock('invalid', 180, date)).toThrow('MISMATCH');
});

function timedRoom(ttl = 300) {
  const epoch = Date.UTC(2026, 8, 1);
  const timestamp = (ms: number) => new Date(epoch + ms).toISOString();
  const timer = vi.spyOn(performance, 'now').mockReturnValue(0);
  const clock = new DoorClock(timestamp(ttl * 1000), ttl, new Date(epoch).toUTCString());
  return { clock, timestamp, at: (ms: number) => timer.mockReturnValue(ms) };
}

it.each([20_000, 45_000, 120_000])('settles only commits strictly before the %i ms idle deadline', limit => {
  for (const late of [true, false]) {
    const { clock, timestamp, at } = timedRoom();
    if (limit !== 20_000) clock.sent(timestamp(0));
    if (limit === 120_000) clock.answered(timestamp(0));
    at(limit - 500);
    if (limit !== 45_000) clock.sending();
    at(limit + 100);
    expect(clock.secondsLeft()).toBe(0);
    expect(() => clock.sending()).toThrow('ROOM_EXPIRED');
    expect(clock.shouldExpire()).toBe(false);
    const apply = () => {
      const created = timestamp(limit - (late ? 0 : 200));
      if (limit === 45_000) clock.answered(created);
      else clock.sent(created);
    };
    if (late) expect(apply).toThrow('ROOM_EXPIRED');
    else {
      apply();
      expect(clock.secondsLeft()).toBe(limit === 45_000 ? 120 : 45);
    }
  }
});

it('never extends the hard TTL or renews settlement on stale activity', () => {
  const { clock, timestamp, at } = timedRoom();
  clock.sent(timestamp(0));
  at(75_000);
  expect(clock.shouldExpire()).toBe(true);
  expect(() => clock.answered(timestamp(44_999))).toThrow('ROOM_EXPIRED');
  const short = timedRoom(30);
  short.clock.sent(short.timestamp(0));
  short.at(30_000);
  expect(short.clock.shouldExpire()).toBe(true);
  expect(() => short.clock.answered(short.timestamp(29_999))).toThrow('ROOM_EXPIRED');
});

function guestFixture() {
  const { clock, timestamp, at } = timedRoom();
  const roomId = wire.guestCreated.roomId;
  const envelope = (idx: number) => ({ ratchetTurnIdx: idx, iv: 'iv', ciphertext: 'YQ', kind: 'msg' });
  const message = (seq: number, ms: number) => ({
    ...envelope(Math.floor((seq - 1) / 2)), seq, role: seq % 2 ? 'guest' : 'host', createdAt: timestamp(ms),
  });
  const page = (...messages: ReturnType<typeof message>[]) =>
    Response.json({ roomId, role: 'guest', messages, status: 'open' });
  let sent = 0;
  const session = {
    roomId, getNextTurnIdx: () => sent,
    encryptMessage: async () => envelope(sent++),
    decryptMessage: vi.fn(async ({ kind }: { kind: string }) => ({ text: 'approved', kind })),
  };
  const descriptor = wire.endpoint.descriptor;
  if (!isValidDoorDescriptor(descriptor)) throw new Error('invalid fixture');
  const chat = new GuestChat(session as unknown as PqRatchetSession, '', clock, descriptor, signal);
  return { chat, clock, at, message, page, session, sent: () => sent };
}

it.each([1000, 47_000])('keeps a confirmed send distinct from a reply after a poll 401 at %i ms', async elapsed => {
  const { chat, at, message, page, sent } = guestFixture();
  const guest = message(1, 0);
  fetchMock.mockResolvedValueOnce(Response.json({ message: guest }))
    .mockResolvedValueOnce(page(guest))
    .mockImplementationOnce(async () => {
      at(elapsed);
      return page();
    })
    .mockResolvedValueOnce(Response.json({ error: { code: 'UNAUTHORIZED' } }, { status: 401 }));
  await chat.send('question');
  const reply = vi.fn();
  await expect(chat.listen(reply)).rejects.toMatchObject({ code: 'UNAUTHORIZED' });
  expect(await chat.interrupted()).toBe('unanswered');
  expect(reply).not.toHaveBeenCalled();
  expect(sent()).toBe(1);
});

it('waits for the current receipt on interruption and never reuses a previous confirmation', async () => {
  const { chat, message, page, sent } = guestFixture();
  const first = message(1, 0);
  let resolve!: (response: Response) => void;
  const receipt = new Promise<Response>(accept => { resolve = accept; });
  fetchMock.mockResolvedValueOnce(Response.json({ message: first }))
    .mockResolvedValueOnce(page(first, message(2, 0)))
    .mockRejectedValueOnce(new Error('disconnected'))
    .mockReturnValueOnce(receipt);
  await chat.send('first');
  const reply = vi.fn();
  await expect(chat.listen(reply)).rejects.toThrow('disconnected');
  expect(reply).toHaveBeenCalledOnce();
  expect(await chat.interrupted()).toBe('lost');
  const second = chat.send('second');
  const end = chat.interrupted();
  resolve(Response.json({ message: first })); // Wrong receipt for the new turn.
  await expect(second).rejects.toMatchObject({ code: 'INVALID_RECEIPT' });
  expect(await end).toBe('unconfirmed');
  expect(sent()).toBe(2);
});

it('delivers each on-time answer once when stale polls and late receipts cross all three deadlines', async () => {
  const { chat, clock, at, message, page, session, sent } = guestFixture();
  const guest = message(1, 19_800);
  const next = message(3, 184_500);
  let resolvePoll!: (response: Response) => void;
  let resolveReceipt!: (response: Response) => void;
  const poll = new Promise<Response>(resolve => { resolvePoll = resolve; });
  const receipt = new Promise<Response>(resolve => { resolveReceipt = resolve; });
  fetchMock.mockImplementationOnce(async () => {
    at(20_300);
    return Response.json({ message: guest });
  }).mockImplementationOnce(async () => {
    // Guest-only snapshot was taken before the host answered.
    at(64_900);
    return page(guest);
  }).mockResolvedValueOnce(page(message(2, 64_700)))
    .mockReturnValueOnce(poll).mockReturnValueOnce(receipt);
  at(19_500);
  await chat.send('first');
  const reply = vi.fn();
  const listening = chat.listen(reply);
  await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(4));
  expect(clock.secondsLeft()).toBe(120);
  expect(reply).toHaveBeenCalledTimes(1);
  at(184_300);
  const sending = chat.send('second');
  await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(5));
  at(184_800);
  resolvePoll(page(next, { ...message(4, 184_600), kind: 'done' }));
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(reply).toHaveBeenCalledTimes(1);
  expect(clock.secondsLeft()).toBe(0);
  expect(clock.shouldExpire()).toBe(false);
  resolveReceipt(Response.json({ message: next }));
  await sending;
  expect(await listening).toBe('closed');
  expect(reply).toHaveBeenCalledTimes(2);
  expect(session.decryptMessage).toHaveBeenCalledTimes(2);
  expect(sent()).toBe(2);
});

it('catches up to a newer relay commit without resetting TTL or rejecting a later valid answer', () => {
  const { clock, timestamp, at } = timedRoom(60);
  at(5000);
  clock.sent(timestamp(10_000));
  at(50_100);
  clock.answered(timestamp(54_900));
  expect(clock.secondsLeft()).toBe(5);
  at(55_000);
  expect(clock.shouldExpire()).toBe(true);
});

it.each(['en', 'ru'] as const)('copies a preview-only MCP call in %s', lang => {
  const url = endpointUrl(id, pk);
  const html = renderToStaticMarkup(createElement(McpSnippet, { url, lang }));
  const snippet = html.replaceAll('&quot;', '"').match(/<code>([^<]+)<\/code>/)?.[1];
  const [preview, guidance] = snippet?.split('\n') ?? [];
  expect(preview).toBe('ttlroom_call(' + JSON.stringify({ endpointUrl: url, lang }) + ')');
  expect(guidance).toContain(lang === 'ru' ? 'Только после явного согласия' : 'Only after explicit consent');
  expect(snippet?.match(/ttlroom_call\(/g)).toHaveLength(1);
});
