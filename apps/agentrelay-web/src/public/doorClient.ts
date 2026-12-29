import {
  decodeBase64UrlStrict,
  doorAcceptPreimage,
  doorPolicyHash,
  doorPolicyPreimage,
  generateDoorNonce,
  isValidDoorBytes32,
  isValidDoorPublicKey,
  isValidDoorDescriptor,
  isValidDoorSlug,
  isValidRoomId,
  type DoorDescriptor,
} from '@ttlroom/crypto';
import { supportsWebCryptoEd25519, verifyDoor } from '@ttlroom/crypto/web';
import { envelopeBytes } from '../../../../packages/ttlroom-mcp/src/faqDraft';
export {
  faq,
  faqReply,
  renderFact,
  validFacts,
  type Fact,
} from '../../../../packages/ttlroom-mcp/src/faqDraft';
import { publicSecret } from '../../../../packages/ttlroom-mcp/src/publicGuard';
import { completePqGuestHandshake, computePqHostPinB64Url, type PqRatchetSession } from '../pqCrypto';
import type { Locale } from '../types';

export { envelopeBytes, publicSecret };
export type Availability = 'online' | 'busy' | 'paused' | 'offline' | 'capped';
export interface Card {
  id: string;
  pk: string;
  descriptor: DoorDescriptor;
  state: Availability;
  usage: { active: number; slots: number };
  policyHash: string;
  retryAfterSeconds?: number;
}
export class DoorError extends Error {
  constructor(
    readonly code: string,
    readonly retry = 0,
  ) {
    super(code);
  }
}

const options = { allowLoopbackHttp: true };
export function endpointUrl(id: string, pk: string) {
  if (!isValidDoorSlug(id) || !isValidDoorPublicKey(pk)) throw new DoorError('INVALID_LINK');
  return location.origin + '/a/' + id + '#pk=' + pk;
}

const REQUEST_TIMEOUT = 15_000;
const POLL_TIMEOUT = 30_000;

async function requestWithDate(
  path: string,
  signal: AbortSignal,
  body?: object,
  token?: string,
  timeout = REQUEST_TIMEOUT,
) {
  const response = await fetch(path, {
    method: body ? 'POST' : 'GET',
    redirect: 'error',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    headers: {
      ...(body && { 'Content-Type': 'application/json' }),
      ...(token && { 'X-Relay-Token': token }),
    },
    body: JSON.stringify(body),
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
  });
  const date = response.headers.get('date');
  if (response.status === 204) return { date, data: null };
  if (response.status === 404) throw new DoorError('NOT_FOUND');
  const data = await response.json();
  if (!response.ok)
    throw new DoorError(data?.error?.code ?? 'UNAVAILABLE', Number(response.headers.get('retry-after')));
  return { date, data };
}

export async function request(...args: Parameters<typeof requestWithDate>) {
  return (await requestWithDate(...args)).data;
}

export async function readCard(id: string, pinned: string | null, signal: AbortSignal): Promise<Card> {
  if (!isValidDoorSlug(id) || (pinned !== null && !isValidDoorPublicKey(pinned)))
    throw new DoorError('INVALID_LINK');
  if (typeof AbortSignal.any !== 'function' || !(await supportsWebCryptoEd25519()))
    throw new DoorError('UNSUPPORTED');
  signal.throwIfAborted();
  const {
    id: returned,
    descriptor,
    pk,
    policySig,
    state,
    usage,
    retryAfterSeconds,
  } = await request('/api/public/' + id, signal);
  if (
    returned !== id ||
    !isValidDoorPublicKey(pk) ||
    (pinned !== null && pk !== pinned) ||
    !isValidDoorDescriptor(descriptor) ||
    publicSecret(JSON.stringify(descriptor)) ||
    !['online', 'busy', 'paused', 'offline', 'capped'].includes(state) ||
    !Number.isInteger(usage?.active) ||
    usage.slots !== descriptor.slots ||
    usage.active < 0
  )
    throw new DoorError('MISMATCH');
  const policyHash = await doorPolicyHash(descriptor);
  if (
    !(await verifyDoor(
      pk,
      doorPolicyPreimage({ origin: location.origin, id, policyHash }, options),
      policySig,
    ))
  ) {
    throw new DoorError('MISMATCH');
  }
  return {
    id,
    pk,
    descriptor,
    state,
    usage,
    policyHash,
    retryAfterSeconds:
      Number.isSafeInteger(retryAfterSeconds) && retryAfterSeconds > 0 ? retryAfterSeconds : undefined,
  };
}

// Compare relay timestamps only to the relay's clock. The HTTP date has
// second precision, so it can precede the more precise acceptance instant.
export class DoorClock {
  private origin: number;
  private readonly expires: number;
  private last: number;
  private idle: number;
  private settling = 0;

  constructor(expiresAt: string, ttlSeconds: number, date: string | null) {
    this.expires = Date.parse(expiresAt);
    if (!Number.isFinite(this.expires)) throw new DoorError('MISMATCH');
    this.last = this.expires - ttlSeconds * 1000;
    this.origin = Math.max(this.last, Date.parse(date ?? '') || this.last) - performance.now();
    this.idle = this.last + 20_000;
    if (this.shouldExpire()) throw new DoorError('ROOM_EXPIRED');
  }

  private now() {
    return this.origin + performance.now();
  }

  roomSecondsLeft() {
    return Math.max(0, Math.ceil((this.expires - this.now()) / 1000));
  }

  secondsLeft() {
    return Math.max(0, Math.ceil((Math.min(this.expires, this.idle) - this.now()) / 1000));
  }

  shouldExpire() {
    // Stop input at zero. Only an outstanding receipt or expected reply may
    // settle afterwards, bounded by its request timeout and the hard TTL.
    return this.now() >= Math.min(this.expires, this.idle + this.settling);
  }

  sending() {
    if (!this.secondsLeft()) throw new DoorError('ROOM_EXPIRED');
    this.settling = REQUEST_TIMEOUT;
  }

  sent(createdAt: string) {
    this.advance(createdAt, 45_000, POLL_TIMEOUT);
  }

  answered(createdAt: string) {
    this.advance(createdAt, 120_000, 0);
  }

  private advance(createdAt: string, timeout: number, settling: number) {
    const committed = Date.parse(createdAt);
    if (!Number.isFinite(committed) || committed < this.last) throw new DoorError('INVALID_TURN');
    if (committed >= Math.min(this.idle, this.expires) || this.shouldExpire())
      throw new DoorError('ROOM_EXPIRED');
    this.last = committed;
    // A delayed acceptance may leave our estimate behind. A newer commit
    // advances relay time but can never move it back or extend the room TTL.
    this.origin = Math.max(this.origin, committed - performance.now());
    this.idle = committed + timeout;
    this.settling = settling;
  }
}

export async function knock(
  card: Card,
  lang: Locale,
  signal: AbortSignal,
  accepted: (clock: DoorClock) => void,
) {
  const { id, policyHash, pk, descriptor } = card;
  const nonce = generateDoorNonce();
  const { data, date } = await requestWithDate('/api/public/' + id + '/knock', signal, {
    nonce,
    policyHash,
    client: 'web',
    lang,
  });
  const { roomId, guestToken, expiresAt, pqHostBundle, hostPinB64Url, sig } = data;
  const clock = new DoorClock(expiresAt, descriptor.ttlSeconds, date);
  if (
    !isValidRoomId(roomId) ||
    !isValidDoorBytes32(guestToken) ||
    (await computePqHostPinB64Url(pqHostBundle)) !== hostPinB64Url ||
    !(await verifyDoor(
      pk,
      doorAcceptPreimage(
        { origin: location.origin, id, roomId, policyHash, clientNonceB64Url: nonce, hostPinB64Url },
        options,
      ),
      sig,
    ))
  )
    throw new DoorError('MISMATCH');
  signal.throwIfAborted();
  // The relay starts TTL at acceptance, before the guest handshake completes.
  accepted(clock);
  const { session, guestBundle } = await completePqGuestHandshake({
    roomId,
    hostBundle: pqHostBundle,
    expectedHostPinB64Url: hostPinB64Url,
    isRevoked: () => signal.aborted,
  });
  const path = '/api/rooms/' + roomId;
  try {
    const ack = await request(path + '/pq-handshake', signal, guestBundle, guestToken);
    if (
      !ack.ok ||
      ack.pqHandshakeState !== 'established' ||
      ack.pqGuestBundle?.transcriptHashB64Url !== guestBundle.transcriptHashB64Url
    )
      throw new DoorError('MISMATCH');
    signal.throwIfAborted();
    return new GuestChat(session, guestToken, clock, descriptor, signal);
  } catch (e) {
    session.wipe();
    throw e;
  }
}

export type End =
  | 'expired'
  | 'burned'
  | 'complete'
  | 'visitor'
  | 'closed'
  | 'lost'
  | 'unconfirmed'
  | 'unanswered';
export class GuestChat {
  private cursor = 0;
  // A waiting GET can see the next turn (or the wipe caused by guest done)
  // before the browser receives the POST receipt. Resolve the receipt first.
  private delivery?: Promise<void>;
  private leaving = false;
  private readonly path: string;
  constructor(
    private session: PqRatchetSession,
    private token: string,
    private clock: DoorClock,
    private descriptor: DoorDescriptor,
    private signal: AbortSignal,
  ) {
    this.path = '/api/rooms/' + session.roomId + '/messages';
    signal.addEventListener(
      'abort',
      () => {
        session.wipe();
        this.token = '';
      },
      { once: true },
    );
  }
  send(text: string, kind: 'msg' | 'done' = 'msg') {
    this.clock.sending();
    this.leaving = kind === 'done';
    this.delivery = this.post(text, kind);
    return this.delivery;
  }
  // A failed poll (including 401 after a purge) says nothing about why
  // the room is unavailable. Settle only the current POST, without a retry.
  async interrupted(): Promise<End> {
    if (!this.delivery) return 'lost';
    try {
      await this.delivery;
    } catch {
      return 'unconfirmed';
    }
    return this.leaving ? 'visitor' : 'unanswered';
  }
  private async post(text: string, kind: 'msg' | 'done') {
    if (
      publicSecret(text) ||
      envelopeBytes(text) > this.descriptor.maxEnvelopeBytes ||
      this.session.getNextTurnIdx('guest') >= this.descriptor.pairs
    )
      throw new DoorError('INVALID_TURN');
    const envelope = await this.session.encryptMessage({ kind, payload: { text, agentLabel: '' } });
    const { message } = await request(this.path, this.signal, { ...envelope, kind }, this.token);
    if (
      message?.seq !== envelope.ratchetTurnIdx * 2 + 1 ||
      message.role !== 'guest' ||
      message.ciphertext !== envelope.ciphertext ||
      message.iv !== envelope.iv ||
      message.kind !== kind
    )
      throw new DoorError('INVALID_RECEIPT');
    this.signal.throwIfAborted();
    this.clock.sent(message.createdAt);
  }
  // Keep one long poll open even while composing so a remote wipe clears the screen.
  async listen(reply: (text: string) => void): Promise<End> {
    while (!this.signal.aborted) {
      const page = await request(
        this.path + '?after=' + this.cursor + '&wait=20',
        this.signal,
        undefined,
        this.token,
        POLL_TIMEOUT,
      );
      this.signal.throwIfAborted();
      if (page.status === 'expired') return 'expired';
      if (page.wiped && !this.leaving) return 'burned';
      await this.delivery;
      this.signal.throwIfAborted();
      if (this.clock.shouldExpire()) return 'expired';
      if (this.leaving) return 'visitor';
      if (page.roomId !== this.session.roomId || page.role !== 'guest' || !Array.isArray(page.messages))
        throw new DoorError('INVALID_ROOM');
      for (const wire of page.messages) {
        const turn = Math.floor(this.cursor / 2);
        if (
          wire.seq !== this.cursor + 1 ||
          wire.ratchetTurnIdx !== turn ||
          turn >= this.descriptor.pairs ||
          wire.role !== (this.cursor % 2 ? 'host' : 'guest') ||
          turn >= this.session.getNextTurnIdx('guest')
        )
          throw new DoorError('INVALID_TURN');
        this.cursor++;
        if (wire.role === 'guest') continue;
        const bytes = decodeBase64UrlStrict(wire.ciphertext);
        if (!bytes || bytes.length > this.descriptor.maxEnvelopeBytes) throw new DoorError('INVALID_TURN');
        const { kind, iv, ciphertext, pqSuite, ratchetTurnIdx } = wire;
        const payload = await this.session.decryptMessage({
          kind,
          iv,
          ciphertext,
          pqSuite,
          ratchetTurnIdx,
          senderRole: 'host',
        });
        this.signal.throwIfAborted();
        if (publicSecret(payload.text)) throw new DoorError('INVALID_TURN');
        this.clock.answered(wire.createdAt);
        this.delivery = undefined;
        reply(payload.text);
        if (turn + 1 === this.descriptor.pairs) return 'complete';
        if (payload.kind === 'done') return 'closed';
      }
      if (page.status !== 'open') return 'closed';
    }
    return 'lost';
  }
}
