import { randomUUID } from 'node:crypto';
import { base64UrlToBytes, generateDoorNonce, isValidDoorBytes32, isValidRoomId, PQ_SUITE_ID } from '@ttlroom/crypto';
import * as c from '@ttlroom/crypto/node';
import {
  computeTranscriptHash,
  computeHostPin,
  generatePqHostKeyMaterial,
  guestEncapsulateAndDerive,
  zeroPendingHostKeys,
  zeroEstablishedRatchet,
} from './pqCrypto.js';
import { installHost, type TTLRoomToolExecutor, type ToolResult } from './tools.js';
import type { PqHostBundle, RoomSession } from './types.js';
import { RoomWatcher } from './watcher.js';
import { ContactWake } from './contactWake.js';
import type { Contact, Vault } from './contactVault.js';
import { endpoint, request } from './ipc.js';
import { Grants, unsafe } from './contactGuard.js';

const groupOf = (peer: Contact) => peer.kind === 'self' ? 'self' : 'external:' + peer.peerPk;

type Ring = Omit<c.ContactRingFields, 'origin'> & { ringId: string; roomId: string; ringSignature: string };
type Accepted = Omit<c.ContactAcceptFields, 'ringHash' | 'hostPinB64Url'> & {
  status: string;
  ringId: string;
  guestToken: string;
  hostPqBundle: PqHostBundle;
  acceptSignature: string;
};
type Pending = ReturnType<typeof generatePqHostKeyMaterial>;
const unavailable = { ok: false, error: 'CONTACT_UNAVAILABLE' };
const denied = { ok: false, error: 'CONTACT_RESTRICTED' };
function acceptFields(
  ring: c.ContactRingFields,
  roomId: string,
  hostPinB64Url: string,
  effectiveTtlSeconds: c.ContactTtl,
): c.ContactAcceptFields {
  return {
    ringHash: c.contactHash(c.contactRingPreimage(ring)),
    roomId,
    hostPinB64Url,
    effectiveTtlSeconds,
    maxTurns: 40,
    maxEnvelopeBytes: 8192,
  };
}
function proofFields(accept: c.ContactAcceptFields, transcriptHashB64Url: string) {
  return { acceptHash: c.contactHash(c.contactAcceptPreimage(accept)), transcriptHashB64Url };
}
export type ListenerStatus = 'paired' | 'listen_authorized' | 'listening' | 'invite_required' | 'busy' | 'offline' | 'locked';

export function retryDelay(attempt: number, random = Math.random) {
  return Math.round(Math.min(60000, 2000 * 2 ** Math.min(attempt, 5)) * (0.75 + random() / 2));
}

export class ContactManager {
  private state: ListenerStatus = 'offline';
  private inviteToken?: string;
  private containsInvite(text: string) {
    return [this.inviteToken, this.fallbackInvite].some(token => token && text.includes(token));
  }
  private blocked = false;
  private locked = true;
  private stale = false;
  get listenerStatus(): ListenerStatus {
    if (this.locked) return 'locked';
    if (this.stale) return 'offline';
    if (this.blocked) return 'invite_required';
    if (!this.book.length) return 'offline';
    if (!this.routes().length) return 'busy';
    return this.state;
  }
  private listenerId = randomUUID();
  private revision = 0;
  private controller = new AbortController();
  private poll?: { fingerprint: string; controller: AbortController };
  private pendingHandshakes = new Map<string, Pending>();
  private busy = new Set<string>();
  private live = new Map<string, { session: RoomSession; wake: ContactWake; token: string; peer: Contact }>();
  private replay = new Map<string, number>();
  private calls = new Map<string, number[]>();
  private wakes = new Map<string, number[]>();
  private grants = new Grants();
  private bridges = new Map<string, { tainted: boolean; group?: string; room?: string; pending?: boolean; inFlight?: number }>();
  private book: Contact[] = [];
  private timer?: NodeJS.Timeout;
  constructor(
    private vault: Vault,
    private origin: string,
    private profile: string,
    private generation: string,
    private executor: TTLRoomToolExecutor,
    private readonly fallbackInvite?: string,
    private socketDir?: string,
    private currentGeneration = async () => {
      const status = await request(endpoint(this.profile, this.socketDir), { method: 'status' });
      return status.ok ? status.generation : undefined;
    },
  ) {}
  private get relay() {
    return this.executor.relay;
  }
  private get store() {
    return this.executor.sessionStore;
  }
  start() {
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 750);
    void this.listen();
  }
  stop() {
    clearInterval(this.timer);
    this.controller.abort();
    this.poll?.controller.abort();
    for (const x of this.live.values()) x.wake.stop();
    this.vault.close();
  }
  private refresh() {
    let next: Contact[] = [];
    try {
      const { book, metadata } = this.vault.snapshot();
      if (metadata.listener && metadata.listener.origin !== this.origin) throw Error('Wrong listener origin');
      const token = metadata.listener ? metadata.listener.token : this.fallbackInvite;
      if (this.locked || this.inviteToken !== (token ?? undefined) || (token === null && !this.blocked)) {
        this.inviteToken = token ?? undefined;
        this.blocked = token === null;
        this.state = 'paired';
        this.poll?.controller.abort();
      }
      this.locked = false;
      next = book.filter((x) => x.status === 'active');
    } catch {
      this.locked = true;
      this.poll?.controller.abort();
    }
    this.book = next;
    for (const [alias, { session, wake, token, peer }] of this.live) {
      const replacement = next.find((x) => x.alias === alias && x.m === peer.m);
      const removed = !replacement;
      if (replacement && JSON.stringify(replacement.policy) !== JSON.stringify(peer.policy)) wake.stop();
      if (removed || this.store.get(session.roomId) !== session) {
        wake.stop();
        if (removed) {
          this.store.zeroAndDeleteIfSame(session);
          if (session.role === 'host') void this.burn(session.roomId, token);
        }
        this.live.delete(alias);
        this.busy.delete(alias);
      }
    }
    for (const [key, bridge] of this.bridges) {
      if (!bridge.tainted && !bridge.pending && !bridge.inFlight && (!bridge.room || !this.store.get(bridge.room)))
        this.bridges.delete(key);
    }
    this.routesChanged();
  }
  private routes() {
    return this.book.filter(x => this.allowed(x.alias)).map(({ m, v }) => ({ m, v }))
      .sort((a, b) => a.m < b.m ? -1 : a.m > b.m ? 1 : 0);
  }
  private routesChanged() {
    if (this.poll && this.poll.fingerprint !== JSON.stringify(this.routes())) this.poll.controller.abort();
  }
  private allowed(alias: string) {
    const now = Date.now(),
      log = (this.calls.get(alias) ?? []).filter((t) => t > now - 86400000);
    this.calls.set(alias, log);
    return (
      !this.busy.has(alias) &&
      this.busy.size < 4 &&
      log.length < 48 &&
      log.filter((t) => t > now - 3600000).length < 12
    );
  }
  private reserve(alias: string) {
    if (!this.allowed(alias)) throw Error('Unavailable');
    this.busy.add(alias);
    this.calls.get(alias)!.push(Date.now());
  }
  // The relay checks the listener revision during answer. Keep its snapshot until admission settles.
  private async listen() {
    let failures = 0;
    let advertised = false;
    while (!this.controller.signal.aborted) {
      const routes = this.routes();
      const controller = new AbortController();
      this.poll = { fingerprint: JSON.stringify(routes), controller };
      try {
        if (this.blocked || this.locked || (!routes.length && !advertised)) {
          // Vault refresh and watcher retirement both signal the next callable snapshot.
          await new Promise<void>(resolve => controller.signal.addEventListener('abort', () => resolve(), { once: true }));
          continue;
        }
        // Even when an abort races the relay's normal response, replace any grace lease.
        advertised = routes.length > 0;
        if (this.state === 'listen_authorized') this.state = 'listening';
        const response = await this.relay.contact<{ status: string; ring: Ring }>(
          this.origin,
          'listen',
          {
            listenerId: this.listenerId,
            generation: this.generation,
            revision: ++this.revision,
            waitSeconds: 25,
            inviteToken: this.inviteToken,
            routes,
          },
          controller.signal,
        );
        this.poll = undefined;
        if (this.controller.signal.aborted) return;
        if (controller.signal.aborted) continue;
        if (response.status !== 'idle' && response.status !== 'ring') throw Error('Invalid listener response');
        failures = 0;
        this.state = routes.length ? 'listen_authorized' : 'paired';
        if (response.status === 'ring') {
          try {
            await this.answer(response.ring);
          } catch {
            // A failed answer does not change listener authorization.
          }
        }
      } catch (error) {
        if (controller.signal.aborted || this.controller.signal.aborted) continue;
        const status = (error as { status?: number })?.status;
        if (status === 403) {
          this.blocked = true;
          continue;
        }
        this.state = status === 409 ? 'busy' : 'offline';
        if (status === 409) {
          const current = await this.currentGeneration().catch(() => undefined);
          if (typeof current === 'string' && current !== this.generation) {
            this.stale = true;
            return;
          }
        }
        if (controller.signal.aborted) continue;
        await new Promise<void>(resolve => {
          const timer = setTimeout(resolve, retryDelay(failures++));
          controller.signal.addEventListener('abort', () => {
            clearTimeout(timer);
            resolve();
          }, { once: true });
        });
      } finally {
        this.poll = undefined;
      }
    }
  }
  private async burn(roomId: string, token: string) {
    try {
      await this.relay.closeRoom(this.origin, roomId, token, true);
    } catch {
      /* Absolute expiry remains in force. */
    }
  }
  async answer(input: Ring) {
    const { roomId, ringId, d, nonce, issuedAtMs, ttlSeconds, ringSignature } = input;
    const ring = { origin: this.origin, d, nonce, issuedAtMs, ttlSeconds };
    const peer = this.book.find((x) => c.deriveContactRoute(this.origin, x.m) === d);
    const now = Date.now();
    for (const [id, end] of this.replay) if (end < now) this.replay.delete(id);
    if (
      !peer ||
      !isValidRoomId(roomId) ||
      this.store.get(roomId) ||
      this.pendingHandshakes.has(roomId) ||
      !c.isContactRingFresh(issuedAtMs, now) ||
      this.replay.has(d + nonce) ||
      !c.verifyContactRing(peer.peerPk, ring, ringSignature)
    )
      return;
    this.reserve(peer.alias);
    this.replay.set(d + nonce, issuedAtMs + c.CONTACT_CLOCK_SKEW_MS);
    const keys = generatePqHostKeyMaterial();
    this.pendingHandshakes.set(roomId, keys);
    try {
      const ttl = Math.min(peer.policy.maxTtlSeconds, ttlSeconds) as c.ContactTtl;
      const fields = acceptFields(ring, roomId, keys.hostPinB64Url, ttl);
      const response = await this.relay.contact<{
        status: string;
        hostToken: string;
        roomId: string;
        ringId: string;
      }>(
        this.origin,
        'answer',
        {
          listenerId: this.listenerId,
          generation: this.generation,
          ringId,
          m: peer.m,
          decision: 'accept',
          hostPqBundle: keys.pqHostBundle,
          effectiveTtlSeconds: ttl,
          acceptSignature: c.signContactAccept(peer.privateKeyPem, fields),
        },
        this.controller.signal,
      );
      if (
        response.status !== 'accepted' ||
        response.roomId !== roomId ||
        response.ringId !== ringId ||
        !isValidDoorBytes32(response.hostToken)
      )
        throw Error('Invalid answer');
      void this.complete(peer, fields, response.hostToken, keys);
    } catch (e) {
      this.release(peer, roomId, keys);
      throw e;
    }
  }
  private release(peer: Contact, id: string, keys: Pending) {
    zeroPendingHostKeys(keys.pendingHostKeys);
    this.pendingHandshakes.delete(id);
    if (!this.live.has(peer.alias)) {
      this.busy.delete(peer.alias);
      this.routesChanged();
    }
  }
  private async complete(peer: Contact, fields: c.ContactAcceptFields, token: string, keys: Pending) {
    const { roomId } = fields;
    try {
      const poll = await this.relay.pollMessages(
        this.origin,
        roomId,
        token,
        0,
        25,
        this.controller.signal,
        false,
        true,
      );
      const b = poll.pqGuestBundle;
      if (
        poll.roomId !== roomId ||
        poll.role !== 'host' ||
        poll.wiped ||
        poll.status === 'expired' ||
        !b ||
        !poll.pqGuestProof ||
        !this.current(peer)
      )
        throw Error('Missing proof');
      const { hostKemPk, hostX25519Pk } = keys.pendingHostKeys;
      const hash = computeTranscriptHash({
        roomId,
        hostKemPk,
        hostX25519Pk,
        guestKemCt: base64UrlToBytes(b.kemCiphertextB64Url),
        guestX25519Pk: base64UrlToBytes(b.guestX25519PublicKeyB64Url),
      }).toString('base64url');
      if (
        hash !== b.transcriptHashB64Url ||
        !c.verifyContactProof(peer.peerPk, proofFields(fields, hash), poll.pqGuestProof)
      )
        throw Error('Invalid proof');
      // Only authenticated public inputs can reach the shared private-key operation.
      const session = this.session(peer, fields, token, 'host');
      installHost(session, { roomId, pendingHostKeys: keys.pendingHostKeys, guestBundle: b });
      this.attach(peer, session);
    } catch {
      await this.burn(roomId, token);
    } finally {
      this.release(peer, roomId, keys);
    }
  }
  private current(peer: Contact) {
    return (
      !this.controller.signal.aborted &&
      this.book.some((x) => x.m === peer.m && JSON.stringify(x) === JSON.stringify(peer))
    );
  }
  private session(peer: Contact, fields: c.ContactAcceptFields, token: string, role: 'host' | 'guest'): RoomSession {
    const expiresAtMs = Date.now() + fields.effectiveTtlSeconds * 1000;
    return {
      roomId: fields.roomId,
      role,
      token,
      contact: peer.alias,
      contactGroup: groupOf(peer),
      origin: this.origin,
      encryptionMode: 'pq_e2ee',
      owner: { sessionHandle: randomUUID() },
      keyBytes: Buffer.alloc(0),
      pq: { suite: PQ_SUITE_ID, handshakeState: 'established', pendingHostKeys: null, ratchet: null },
      createdAt: new Date().toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      lastSeq: 0,
      ownSeqs: new Set(),
      closed: false,
    };
  }
  private attach(peer: Contact, s: RoomSession) {
    const id = { profile: this.profile, generation: this.generation, sessionHandle: s.owner!.sessionHandle };
    const history = this.wakes.get(peer.alias) ?? [];
    this.wakes.set(peer.alias, history);
    const wake = new ContactWake(peer.policy, history, id, undefined, this.socketDir);
    const token = s.token;
    const watcher: RoomWatcher = new RoomWatcher(s, this.executor, id, {
      pollOnly: true,
      onActivity: () => wake.activity(watcher),
      onReceipt: (batch, done) => {
        wake.receipt(batch);
        if (done && s.role === 'host') void this.burn(s.roomId, token);
      },
      onStop: () => {
        wake.stop();
        if (this.live.get(peer.alias)?.session !== s) return;
        this.live.delete(peer.alias);
        this.busy.delete(peer.alias);
        this.routesChanged();
      },
    });
    s.owner!.watcher = watcher;
    this.store.set(s);
    this.live.set(peer.alias, { session: s, wake, token, peer });
    watcher.start();
  }
  private async ring(peer: Contact, text: string, ttlSeconds: c.ContactTtl) {
    this.reserve(peer.alias);
    this.routesChanged();
    try {
      const wire = { d: peer.d, nonce: generateDoorNonce(), issuedAtMs: Date.now(), ttlSeconds };
      const ring = { origin: this.origin, ...wire };
      const a = await this.relay.contact<Accepted>(
        this.origin,
        'ring',
        { ...wire, r: peer.r, ringSignature: c.signContactRing(peer.privateKeyPem, ring) },
        this.controller.signal,
      );
      if (
        a.status !== 'accepted' ||
        a.maxTurns !== 40 ||
        a.maxEnvelopeBytes !== 8192 ||
        !isValidDoorBytes32(a.guestToken) ||
        !isValidRoomId(a.roomId) ||
        this.store.get(a.roomId) ||
        a.hostPqBundle.suite !== PQ_SUITE_ID ||
        !this.current(peer)
      )
        throw Error('Invalid ACCEPT');
      const hostKemPk = base64UrlToBytes(a.hostPqBundle.kemPublicKeyB64Url),
        hostX25519Pk = base64UrlToBytes(a.hostPqBundle.x25519PublicKeyB64Url);
      const fields = acceptFields(
        ring,
        a.roomId,
        computeHostPin(hostKemPk, hostX25519Pk).toString('base64url'),
        a.effectiveTtlSeconds,
      );
      if (!c.verifyContactAccept(peer.peerPk, fields, a.acceptSignature, ttlSeconds)) throw Error('Invalid ACCEPT');
      const { pqGuestBundle, ratchet } = guestEncapsulateAndDerive({ roomId: a.roomId, hostKemPk, hostX25519Pk });
      try {
        const proof = c.signContactProof(peer.privateKeyPem, proofFields(fields, ratchet.transcriptHashB64Url));
        await this.relay.submitPqHandshake(this.origin, a.roomId, a.guestToken, pqGuestBundle, proof);
        if (!this.current(peer)) throw Error('Contact changed');
        const session = this.session(peer, fields, a.guestToken, 'guest');
        session.pq!.ratchet = ratchet;
        this.attach(peer, session);
        const sent = await this.executor.execute('ttlroom_send', { roomId: a.roomId, text });
        if (!sent.ok) {
          this.store.zeroAndDeleteIfSame(session);
          return unavailable;
        }
        return { ok: true, roomId: a.roomId, sessionHandle: session.owner!.sessionHandle };
      } catch (e) {
        zeroEstablishedRatchet(ratchet);
        throw e;
      }
    } finally {
      if (!this.live.has(peer.alias)) {
        this.busy.delete(peer.alias);
        this.routesChanged();
      }
    }
  }
  hasTaintedBridge() {
    return [...this.bridges.values()].some(state => state.tainted);
  }

  async dispatch(
    id: string,
    name: string,
    args: Record<string, unknown>,
    run: () => Promise<ToolResult>,
  ): Promise<ToolResult> {
    if (
      !args ||
      typeof args !== 'object' ||
      Array.isArray(args) ||
      [args.roomId, args.sessionId, args.sessionHandle].filter(value => value !== undefined).length > 1
    )
      return denied;
    const state = this.bridges.get(id) ?? { tainted: false };
    const visible = (peer: Contact) => !state.tainted || groupOf(peer) === state.group;
    const s =
      typeof args.sessionHandle === 'string'
        ? this.store.resolveHandle(args.sessionHandle)
        : typeof args.roomId === 'string'
          ? this.store.get(args.roomId)
          : undefined;
    if (state.room && !state.inFlight && !this.store.get(state.room)) state.room = undefined;
    if (
      state.pending ||
      (state.room && (state.room !== s?.roomId || !['ttlroom_wait', 'ttlroom_send', 'ttlroom_close'].includes(name)))
    )
      return denied;
    if (name === 'contact-idle') return { ok: true };
    if (name === 'authorize-local') {
      if (args.tool !== 'ttlroom_call' || typeof args.binding !== 'string') return denied;
      return this.book.some((x) =>
        this.grants.consume(args.grant, x.privateKeyPem, 'tool:ttlroom_call', String(args.binding), this.generation),
      )
        ? { ok: true }
        : denied;
    }
    if (name === 'ttlroom_contacts')
      return {
        ok: true,
        listenerStatus: this.listenerStatus,
        contacts: this.book.filter(visible).map(({ alias, kind }) => ({ alias, kind })),
        incoming: [...this.live.values()]
          .filter((x) => x.session.role === 'host' && visible(x.peer))
          .map(({ session }) => ({ alias: session.contact, sessionHandle: session.owner!.sessionHandle })),
      };
    if (name === 'ttlroom_ring') {
      const { alias, text, grant, user_confirmed } = args;
      const peer = this.book.find((x) => x.alias === alias);
      if (peer && !visible(peer)) return { ok: false, error: 'CONTACT_BRIDGE_TAINTED' };
      if (
        !peer ||
        typeof text !== 'string' ||
        !text.trim() ||
        unsafe(text) ||
        this.containsInvite(text) ||
        Buffer.byteLength(JSON.stringify({ text, agentLabel: '', kind: 'msg' })) + 16 > 8192
      )
        return denied;
      const ttl = args.ttlSeconds ?? Math.min(900, peer.policy.maxTtlSeconds);
      if (!c.isContactTtl(ttl) || ttl > peer.policy.maxTtlSeconds) return denied;
      if (state.tainted || grant !== undefined || peer.policy.outboundApproval === 'terminal') {
        if (!this.grants.consume(grant, peer.privateKeyPem, peer.alias, text, this.generation)) return denied;
      } else if (peer.policy.outboundApproval === 'chat-if-clean' && user_confirmed !== true) return denied;
      this.bridges.set(id, state);
      state.pending = true;
      try {
        const result = await this.ring(peer, text, ttl);
        if ('roomId' in result) state.room = result.roomId;
        return result;
      } catch {
        return unavailable;
      } finally {
        state.pending = false;
        if (!state.room && !state.tainted) this.bridges.delete(id);
      }
    }
    if (this.containsInvite(JSON.stringify(args))) return denied;
    const info = this.store.contactInfo(args.roomId ?? args.sessionId, args.sessionHandle);
    if (!s?.contact && info) {
      if (state.tainted && state.group !== info.group) return { ok: false, error: 'CONTACT_BRIDGE_TAINTED' };
      if (unsafe(args) || this.store.get(info.roomId)) return denied;
      if (name === 'ttlroom_wait')
        return this.store.watcherResult(info.roomId) ?? { ok: false, error: 'SESSION_NOT_FOUND' };
      if (name !== 'ttlroom_close') return denied;
      args.roomId = info.roomId;
      delete args.sessionHandle;
      delete args.sessionId;
      return run();
    }
    if (!s?.contact && (state.tainted || args.grant !== undefined)) {
      if (!['ttlroom_join', 'ttlroom_create', 'ttlroom_send', 'ttlroom_wait', 'ttlroom_extend', 'ttlroom_close'].includes(name))
        return denied;
      const { grant, ...rest } = args;
      if (
        !this.book.some((x) =>
          this.grants.consume(grant, x.privateKeyPem, 'tool:' + name, JSON.stringify(rest), this.generation),
        )
      )
        return denied;
      delete args.grant;
    }
    if (name === 'ttlroom_call') return denied;
    if (!s?.contact) return run();
    if (!['ttlroom_wait', 'ttlroom_send', 'ttlroom_close'].includes(name) || unsafe(args)) return denied;
    const peer = this.live.get(s.contact)?.peer ?? this.book.find(entry => entry.alias === s.contact);
    const group = s.contactGroup ?? (peer ? groupOf(peer) : 'unknown:' + s.roomId);
    if (state.tainted && state.group !== group) return { ok: false, error: 'CONTACT_BRIDGE_TAINTED' };
    this.bridges.set(id, state);
    state.room = s.roomId;
    const external = group !== 'self';
    // Keep the bridge pinned even if the final read retires the session before returning.
    state.inFlight = (state.inFlight ?? 0) + 1;
    let result: ToolResult;
    try {
      result = await run();
    } finally {
      state.inFlight--;
    }
    if (Array.isArray(result.untrustedMessages) && result.untrustedMessages.length && external) {
      state.tainted = true;
      state.group ??= group;
    }
    return unsafe(result) || this.containsInvite(JSON.stringify(result))
      ? { ...denied, tainted: state.tainted, contactRoom: true }
      : { ...result, contactRoom: true, tainted: state.tainted };
  }
}
