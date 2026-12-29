import { createHash, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { WakeLease, type WakeOptions } from './wake.js';
import { zeroBuffer } from './crypto.js';
import { zeroPqSessionState } from './pqCrypto.js';
import { RELAY_REQUEST_TIMEOUT_MS, RelayHttpError, StreamUnavailable, type StreamOptions } from './relayClient.js';
import { MessageBatch, type TTLRoomToolExecutor, type ToolResult } from './tools.js';
import {
  missingSession, emptyWait, terminalFields, MCP_SERVER_VERSION, UNTRUSTED_PEER_SECURITY_NOTICE,
  type Availability, type PollMessagesApiResponse, type RoomSession, type WireE2eeMessage,
} from './types.js';

export type { Availability } from './types.js';

export interface WatchOptions extends WakeOptions {
  contactsAllowed?: () => boolean;
  enabled?: boolean;
  pollOnly?: boolean;
  onActivity?: () => void;
  onReceipt?: (id: string, done: boolean) => void;
  onStop?: () => void;
  heartbeatMs?: number;
  sseFallbackTimeoutMs?: number;
  probeMs?: number;
  log?: (entry: { event: string; profile: string; generation: string; sessionHandle?: string; code?: string }) => void;
}

type Transport = 'sse' | 'long_poll' | 'backoff' | 'stopped';
type Batch = { batchId: string; fromSeq: number; toSeq: number; bytes: Buffer };
const missing = missingSession('bridge');
const stale: ToolResult = { ok: false, error: 'WAKE_CLAIM_CHANGED', nextAction: 'Continue in the chat that claimed notifications.' };
export interface BridgeContext {
  generation?: string;
  bridgeId?: string;
  sessionHint?: string;
  waitSignal?: AbortSignal;
  importing?: boolean;
}

function validSeq(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function contiguous(poll: PollMessagesApiResponse, after: number) {
  let cursor = after;
  for (const message of poll.messages) {
    if (message.seq <= cursor) continue;
    if (message.seq !== cursor + 1) return false;
    cursor = message.seq;
  }
  return cursor === poll.lastSeq;
}

// Keep the full replay history. A relay exceeding twice the maximum room size is invalid.
const CLASSIC_REPLAY_CAP = 2400;

// Only the serialized drain may consume a receive chain. The listener records
// high-water marks, never plaintext or a claim that history was processed.
export class RoomWatcher {
  private readonly listener = new AbortController();
  private readonly lifetime = new AbortController();
  private readonly changes = new Set<() => void>();
  private readonly classic = new Set<string>();
  private transport: Transport = 'stopped';
  private seen = 0;
  private observed: number;
  private remainingTurns?: number;
  private remainingSeconds?: number;
  private readonly wake: WakeLease;
  private peer = 0;
  private acknowledged = 0;
  private lastReceipt?: string;
  private batch?: Batch;
  private activeWaits = 0;
  private revision = 0;
  private claimant?: string;
  private ready = false;
  private diagnostic?: string;
  private terminal = false;
  private task?: Promise<void>;

  constructor(
    private readonly session: RoomSession,
    private readonly executor: TTLRoomToolExecutor,
    private readonly identity: Pick<Availability, 'profile' | 'generation' | 'sessionHandle'>,
    private readonly options: WatchOptions,
  ) {
    this.observed = this.seen = this.acknowledged = session.lastSeq;
    this.wake = new WakeLease(options, () => this.availability(),
      (event, code) => options.log?.({ ...identity, event: 'wake_' + event, code }));
    options.log?.({ ...identity, event: 'session_started' });
  }

  permits(bridgeId?: string) {
    return !this.claimant || this.claimant === bridgeId;
  }

  async claim(context: BridgeContext): Promise<ToolResult> {
    const { generation, bridgeId, sessionHint } = context;
    const { sessionHandle } = this.identity;
    const revision = this.revision;
    const refused = { ok: false, error: 'WAKE_TARGET_UNKNOWN', wake: 'no_target',
      nextAction: 'Use manual waits or ask the operator to approve this chat.' };
    if (!bridgeId || this.session.contact || this.session.publicDoor) return refused;
    const target = await this.wake.approve(sessionHint);
    if (!target) return refused;
    return this.executor.sessionStore.runRoomOperation(this.session.roomId, async () => {
      if (!this.active()) return this.ended();
      if (generation !== this.identity.generation) return { ok: false, error: 'GENERATION_MISMATCH' };
      if (this.terminal || this.diagnostic || this.session.closed || this.session.finalTurnOnly)
        return { ok: false, error: this.diagnostic ?? 'ROOM_CLOSED' };
      if (revision !== this.revision || this.session.owner?.watcher !== this ||
          this.session.owner.sessionHandle !== sessionHandle) return stale;
      if (!this.wake.transfer(target)) return { ...refused, error: this.wake.status().lastErrorCode ?? 'WAKE_UNAVAILABLE' };
      this.claimant = bridgeId;
      this.revision++;
      this.activeWaits = 0;
      this.changed();
      return { ok: true, wakeClaimed: true, sessionHandle };
    });
  }

  start(initialDrain = false) {
    if (initialDrain) this.wake.beginDrain();
    if (this.options.enabled !== false) this.task ??= this.listen();
  }

  status() {
    return {
      expiresAt: this.session.expiresAt,
      sessionHandle: this.identity.sessionHandle, transport: this.transport,
      mode: this.session.encryptionMode ?? 'e2ee', role: this.session.role, wake: this.wake.status(),
      seenSeq: this.seen, observedSeq: this.observed, processedSeq: this.session.lastSeq, acknowledgedSeq: this.acknowledged,
      hasUnackedBatch: !!this.batch, terminalPending: this.terminal, diagnostic: this.diagnostic,
    };
  }

  private active() {
    return !this.lifetime.signal.aborted && this.executor.sessionStore.get(this.session.roomId) === this.session;
  }

  receiptMetadata() {
    return {
      acknowledgedSeq: this.acknowledged, remainingTurns: this.remainingTurns, remainingSeconds: this.remainingSeconds,
    };
  }

  private ended(): ToolResult {
    if (this.diagnostic) return { ok: false, error: this.diagnostic };
    return this.executor.sessionStore.watcherResult(this.session.roomId, this.identity.sessionHandle) ?? missing;
  }

  private revoke(expired = false) {
    this.executor.sessionStore.revokeIfSame(this.session, expired ? 'expired' : 'wiped');
  }

  private clearBatch() {
    this.batch?.bytes.fill(0);
    this.batch = undefined;
  }

  stop() {
    this.options.onStop?.();
    if (!this.lifetime.signal.aborted) this.options.log?.({ ...this.identity, event: 'session_stopped' });
    const stopped = this.wake.stop();
    this.transport = 'stopped';
    this.listener.abort();
    this.lifetime.abort();
    this.clearBatch();
    this.classic.clear();
    this.changed();
    return Promise.all([stopped, this.task]);
  }

  private changed() {
    for (const resolve of this.changes) resolve();
    this.changes.clear();
  }

  private availability(): Availability | undefined {
    if (!this.active() || this.diagnostic) return;
    const reason = this.batch || this.peer > this.session.lastSeq ? 'message'
      : this.ready && this.options.notifyPqReady ? 'handshake_established' : undefined;
    if (reason) return { ...this.identity, highestSeq: this.seen, reason };
  }

  private signal() {
    if (!this.active() || this.diagnostic) return;
    const waiting = this.activeWaits > 0 || this.changes.size > 0;
    if (this.peer > this.session.lastSeq || this.ready || this.terminal) this.changed();
    if (!waiting && !this.batch) {
      if (this.peer > this.session.lastSeq) this.options.onActivity?.();
      this.wake.signal();
    }
  }

  handshakeEstablished() {
    this.ready = true;
    this.signal();
  }

  private eraseKeys() {
    zeroBuffer(this.session.keyBytes);
    zeroPqSessionState(this.session.pq);
    if (this.session.owner) delete this.session.owner.guestInviteUrl;
  }

  fail(code: string) {
    if (this.diagnostic) return { ok: false, error: this.diagnostic };
    this.diagnostic = code;
    void this.wake.stop();
    this.options.log?.({ ...this.identity, event: 'session_failed', code });
    if (!this.batch) this.eraseKeys();
    this.transport = 'stopped';
    this.listener.abort();
    this.changed();
    return { ok: false, error: this.diagnostic };
  }

  // Only authoritative closed history or a receipt can retire a final turn.
  private maybeRetireClosed() {
    const s = this.session;
    if (!this.terminal || this.batch || this.diagnostic || !this.active()) return;
    while (s.ownSeqs.has(s.lastSeq + 1)) s.lastSeq++;
    this.observed = Math.max(this.observed, s.lastSeq);
    this.acknowledged = s.lastSeq;
    if (this.peer <= s.lastSeq && s.lastSeq >= this.seen) this.executor.sessionStore.retainClosedIfSame(s);
  }

  private softClose() {
    this.terminal = true;
    this.session.finalTurnOnly = true;
    this.transport = 'stopped';
    this.listener.abort();
    this.changed();
  }

  // A successful POST can verify a self turn without a second HTTP read.
  sent(seq: number) {
    this.seen = Math.max(this.seen, seq);
    if (seq === this.observed + 1) this.observed = seq;
    if (seq === this.session.lastSeq + 1) {
      this.session.lastSeq = seq;
      if (!this.batch) this.acknowledged = seq;
    }
  }

  get needsDrain() {
    return !!this.batch || this.seen > this.session.lastSeq;
  }

  get failure() {
    return this.diagnostic;
  }

  // The POST can win the race with the final SSE frame. Do not strand earlier
  // peer turns when a local done or a 409 shuts down the subscription.
  closedByPost() {
    this.session.finalTurnOnly = true;
    void this.confirmClose();
  }

  private async confirmClose() {
    const { signal } = this.listener;
    let attempts = 0;
    while (!signal.aborted && this.active()) {
      try {
        await this.reconcile();
        if (this.terminal || this.diagnostic) return;
      } catch (error) {
        if (signal.aborted || this.terminalError(error)) return;
      }
      const delay = (this.options.retryMs ?? 1000) * 2 ** Math.min(5, attempts++);
      await sleep(Math.min(delay, 30_000), undefined, { signal }).catch(() => {});
    }
  }

  private terminalError(error: unknown) {
    if (error instanceof RelayHttpError && [401, 403, 404, 410].includes(error.status)) {
      this.executor.sessionStore.revokeIfSame(this.session, error.status === 410 ? 'expired' : 'access_lost');
      return true;
    }
    return false;
  }

  private observe(messages: WireE2eeMessage[], hint = false) {
    if (messages.some(m => !validSeq(m?.seq) || !m.seq || !['host', 'guest'].includes(m.role))) {
      if (hint) throw new StreamUnavailable('INVALID_EVENT');
      this.fail('INVALID_MESSAGE_ORDER');
      return;
    }
    for (const message of [...messages].sort((a, b) => a.seq - b.seq)) {
      this.seen = Math.max(this.seen, message.seq);
      if (message.seq === this.observed + 1) this.observed = message.seq;
      if (message.role !== this.session.role) this.peer = Math.max(this.peer, message.seq);
      else if (!hint && this.session.pq) this.session.ownSeqs.add(message.seq);
    }
  }

  private async handshake(signal = this.lifetime.signal, poll?: PollMessagesApiResponse) {
    const s = this.session;
    if (this.diagnostic || !this.active() || s.role !== 'host' || s.pq?.handshakeState !== 'awaiting_guest') return;
    const outcome = await this.executor.tryCompleteHostPqHandshake(s, signal, true, poll);
    if (outcome.state === 'crypto_error') {
      this.fail(outcome.error.code);
      return;
    }
    if (!this.active()) return;
    const expired = outcome.statusRes.status === 'expired' || (outcome.state === 'terminal' && outcome.expired);
    if (outcome.statusRes.wiped || expired) {
      this.revoke(expired);
    }
  }

  private async history(after: number, wait: number, signal: AbortSignal) {
    const s = this.session;
    const pending = s.role === 'host' && s.pq?.handshakeState === 'awaiting_guest';
    const poll = await this.executor.relay.pollMessages(s.origin, s.roomId, s.token, after, wait, signal, true, pending);
    if (!this.active()) return;
    if (poll.roomId !== s.roomId || poll.role !== s.role) {
      this.fail('INVALID_API_RESPONSE');
      return;
    }
    this.executor.sessionStore.updateBudget(s, poll.remainingBytes);
    this.executor.sessionStore.updateExpiry(s, poll.expiresAt);
    if (validSeq(poll.remainingTurns)) this.remainingTurns = poll.remainingTurns;
    if (validSeq(poll.remainingSeconds)) this.remainingSeconds = poll.remainingSeconds;
    if (poll.wiped || poll.status === 'expired') {
      this.revoke(poll.status === 'expired');
      return;
    }
    if (!Array.isArray(poll.messages) || !validSeq(poll.lastSeq) ||
        (poll.status !== 'open' && poll.status !== 'closed')) {
      this.fail('INVALID_API_RESPONSE');
      return;
    }
    this.observe(poll.messages);
    if (poll.status === 'closed') {
      s.closeReason = poll.closeReason;
      this.seen = Math.max(this.seen, poll.lastSeq);
      this.softClose();
      this.maybeRetireClosed();
    }
    return poll;
  }

  private async catchUp() {
    const s = this.session;
    if (s.pq?.handshakeState === 'awaiting_guest') {
      await this.executor.sessionStore.runRoomOperation(s.roomId, () => this.handshake());
    } else {
      const status = await this.executor.relay.getStatus(s.origin, s.roomId, s.token, this.listener.signal, true);
      if (!this.active()) return;
      if (status.roomId !== s.roomId || status.role !== s.role) {
        this.fail('INVALID_API_RESPONSE');
        return;
      }
      this.executor.sessionStore.updateBudget(s, status.remainingBytes);
      this.executor.sessionStore.updateExpiry(s, status.expiresAt);
      if (status.status === 'expired' || status.wiped) {
        this.revoke(status.status === 'expired');
        return;
      }
      if (status.status === 'closed') s.finalTurnOnly = true;
    }
    if (this.active()) await this.reconcile();
  }

  private async reconcile(wait = 0) {
    const s = this.session;
    const after = wait ? Math.max(s.lastSeq, this.observed) : s.lastSeq;
    const poll = await this.history(after, wait, this.listener.signal);
    if (!poll || !this.active()) return;
    await this.executor.sessionStore.runRoomOperation(s.roomId, () => this.handshake(this.listener.signal, poll));
    this.signal();
  }

  private readonly event: StreamOptions['onEvent'] = async (type, data) => {
    if (!this.active()) return;
    if (data.roomId !== this.session.roomId && !(type === 'pq_handshake' && data.roomId === undefined)) {
      throw new StreamUnavailable('INVALID_EVENT');
    }
    if (type === 'snapshot' && (!Array.isArray(data.messages) || !validSeq(data.lastSeq))) {
      throw new StreamUnavailable('INVALID_EVENT');
    }
    this.executor.sessionStore.updateBudget(this.session, data.remainingBytes);
    if (type === 'snapshot' || type === 'extend' || type === 'status') {
      this.executor.sessionStore.updateExpiry(this.session, data.expiresAt);
    }
    const before = this.observed;
    if (type === 'message') this.observe([data.message as WireE2eeMessage], true);
    if (type === 'snapshot') this.observe(data.messages as WireE2eeMessage[], true);
    if (validSeq(data.remainingTurns)) this.remainingTurns = data.remainingTurns;
    if (validSeq(data.remainingSeconds)) this.remainingSeconds = data.remainingSeconds;
    if (data.wiped === true || data.status === 'expired') {
      this.revoke(data.status === 'expired');
      return;
    }
    if (type === 'closed' || data.status === 'closed') {
      this.session.finalTurnOnly = true;
      // A closed event can arrive without the final message or even a seq.
      await this.reconcile();
      return;
    }
    if (type === 'pq_handshake' || data.pqHandshakeState === 'established') {
      await this.executor.sessionStore.runRoomOperation(this.session.roomId, () => this.handshake());
      if (!this.active()) return;
    }
    if ((validSeq(data.lastSeq) && data.lastSeq > this.observed) ||
        (type === 'message' && this.seen > before + 1)) {
      await this.reconcile();
    }
    this.signal();
  };

  private async listen() {
    const { signal } = this.listener;
    const s = this.session;
    const base = this.options.retryMs ?? 1000;
    let failures = 0;
    let probeAt = 0;
    let sparse = false;
    while (!signal.aborted && this.active()) {
      try {
        if (failures || probeAt) {
          const delay = Math.min(30_000, base * 2 ** Math.min(6, failures)) * (0.75 + Math.random() / 2);
          await sleep(delay, undefined, { signal });
          if (!this.active()) break;
          if (failures) await this.catchUp();
          if (signal.aborted || !this.active()) break;
        }
        if (this.options.pollOnly || (!sparse && Date.now() < probeAt)) {
          this.transport = 'long_poll';
          await this.reconcile(25);
          failures = 0;
          continue;
        }
        probeAt = 0;
        this.transport = 'sse';
        await this.executor.relay.streamRoom(s.origin, s.roomId, s.token, {
          signal, heartbeatMs: this.options.heartbeatMs,
          sseFallbackTimeoutMs: this.options.sseFallbackTimeoutMs,
          onEvent: async (type, data) => {
            await this.event(type, data);
            failures = 0;
            probeAt = 0;
            sparse = false;
          },
        });
        if (!signal.aborted) throw new Error('SSE_EOF');
      } catch (error) {
        if (signal.aborted || !this.active() || this.terminalError(error)) break;
        failures++;
        sparse = error instanceof RelayHttpError && error.status === 429;
        if (!sparse && (error instanceof StreamUnavailable || failures >= 2)) {
          probeAt = Date.now() + (this.options.probeMs ?? 120_000);
        }
        this.transport = 'backoff';
      }
    }
  }

  private receipt(batchId: string, draining = false): ToolResult {
    if (typeof batchId !== 'string' || !batchId) return { ok: false, error: 'INVALID_BATCH_ID' };
    if (batchId === this.lastReceipt) return { ok: true, acknowledgedSeq: this.acknowledged };
    if (batchId !== this.batch?.batchId) return { ok: false, error: 'INVALID_BATCH_ID' };
    // Only contiguous self turns can pass a batch awaiting its receipt.
    this.acknowledged = this.session.lastSeq;
    this.lastReceipt = batchId;
    this.options.onReceipt?.(batchId, JSON.parse(this.batch.bytes.toString()).some((m: { kind: string }) => m.kind === 'done'));
    this.clearBatch();
    if (!this.activeWaits) this.wake.drained(false);
    if (this.diagnostic) this.eraseKeys();
    this.maybeRetireClosed();
    if (!draining) this.signal();
    return { ok: true, acknowledgedSeq: this.acknowledged };
  }

  ack(batchId: string) {
    const revision = this.revision;
    return this.executor.sessionStore.runRoomOperation(this.session.roomId, async () =>
      revision !== this.revision ? stale : this.active() ? this.receipt(batchId) : missing);
  }

  private consume(poll: PollMessagesApiResponse) {
    const s = this.session;
    const batch = new MessageBatch();
    const { messages } = batch;
    const fromSeq = s.lastSeq + 1;
    let failure: string | undefined;
    for (const wire of poll.messages) {
      if (wire.seq <= s.lastSeq) continue;
      if (wire.seq !== s.lastSeq + 1) {
        failure = 'INVALID_MESSAGE_ORDER';
        break;
      }
      const self = wire.role === s.role;
      if (self && (s.pq || s.ownSeqs.has(wire.seq))) {
        s.lastSeq = wire.seq;
        continue;
      }
      if ((wire.kind !== 'msg' && wire.kind !== 'done') ||
          typeof wire.iv !== 'string' || wire.iv.length > 64 ||
          typeof wire.ciphertext !== 'string' || wire.ciphertext.length > 32_768 ||
          typeof wire.createdAt !== 'string' || wire.createdAt.length > 128) {
        failure = 'INVALID_API_RESPONSE';
        break;
      }
      const fingerprint = s.pq ? undefined : createHash('sha256').update(wire.iv + ':' + wire.ciphertext).digest('hex');
      if (!fingerprint || !this.classic.has(fingerprint)) {
        if (fingerprint && this.classic.size >= CLASSIC_REPLAY_CAP) {
          failure = 'ROOM_LIMIT_REACHED';
          break;
        }
        const message = batch.take(s, wire, 'bridge');
        if (!message) break;
        if (message.decryptError) {
          failure = message.errorCode ?? 'DECRYPT_FAILED';
          break;
        }
        if (fingerprint) this.classic.add(fingerprint);
        if (!self && message.kind === 'done') this.softClose();
      }
      s.lastSeq = wire.seq;
      // A single MCP response must fit the sealed IPC frame, even with JSON escaping.
      if (batch.full) break;
    }
    if (messages.length) {
      this.batch = { batchId: randomUUID(), fromSeq, toSeq: s.lastSeq, bytes: Buffer.from(JSON.stringify(messages)) };
    } else {
      this.acknowledged = s.lastSeq;
    }
    this.observed = Math.max(this.observed, s.lastSeq);
    if (failure) this.fail(failure);
    this.maybeRetireClosed();
  }

  private async read(ackBatchId?: string, signal = this.lifetime.signal): Promise<ToolResult> {
    const s = this.session;
    if (!this.active()) return this.ended();
    if (signal.aborted) return { ok: false, error: 'WAIT_TIMEOUT' };
    if (ackBatchId !== undefined) {
      const ack = this.receipt(ackBatchId, true);
      if (!ack.ok) return ack;
      if (!this.active()) return this.ended();
    }
    if (this.diagnostic && !this.batch) return { ok: false, error: this.diagnostic };
    this.wake.beginDrain();
    let successful = false;
    try {
      await this.handshake(signal);
      if (!this.active() || (this.diagnostic && !this.batch)) return this.ended();
      const after = s.lastSeq;
      let poll = await this.history(after, 0, signal);
      if (!poll || !this.active()) return this.ended();
      const redelivered = !!this.batch;
      if (!this.batch && !this.diagnostic) {
        // A gap must be retried from the committed cursor, before touching a PQ chain.
        if (!contiguous(poll, after)) {
          poll = await this.history(after, 0, signal);
          if (!poll || !this.active()) return this.ended();
          if (!contiguous(poll, after)) return this.fail('INVALID_MESSAGE_ORDER');
        }
        // A guest may have joined and sent its first turn between the status
        // check and GET /messages. The SSE handshake handler queues behind us.
        if (s.pq?.handshakeState === 'awaiting_guest' && (poll.messages.length || poll.pqGuestBundle)) {
          await this.handshake(signal, poll);
          if (!this.active() || this.diagnostic) return this.ended();
          if (!s.pq.ratchet) return { ok: false, error: 'PQ_HANDSHAKE_REQUIRED' };
        }
        if (signal.aborted) return { ok: false, error: 'WAIT_TIMEOUT' };
        this.consume(poll);
      }
      if (this.diagnostic && !this.batch) return { ok: false, error: this.diagnostic };
      if (!this.active()) return this.ended();
      const batch = this.batch;
      this.ready = false;
      successful = true;
      return {
        ok: true, roomId: s.roomId, mode: s.encryptionMode, direction: s.direction, version: MCP_SERVER_VERSION,
        roomStatus: this.terminal ? 'closed' : poll.status, wiped: false, keyZeroed: false, terminal: this.terminal, nextSeq: s.lastSeq,
        expiresAt: s.expiresAt, remainingBytes: s.remainingBytes,
        ...(poll.lastSeq > s.lastSeq && { hasMore: true }),
        remainingTurns: poll.remainingTurns, remainingSeconds: poll.remainingSeconds,
        ...(s.pq && { pqHandshakeState: s.pq.handshakeState, sasFingerprint: s.pq.ratchet?.sasFingerprint }),
        ...(batch && { ackRequired: true, redelivered, batchId: batch.batchId, fromSeq: batch.fromSeq, toSeq: batch.toSeq }),
        ...(this.terminal && terminalFields('closed', false, s.closeReason)),
        ...(batch && { securityNotice: UNTRUSTED_PEER_SECURITY_NOTICE }),
        untrustedMessages: batch ? JSON.parse(batch.bytes.toString()) : [],
      };
    } catch (error) {
      if (this.terminalError(error) || !this.active()) return this.ended();
      return { ok: false, error: error instanceof RelayHttpError ? error.code : 'NETWORK_ERROR' };
    } finally {
      // A timed-out wait releases its own lease before the aborted read unwinds.
      if (!this.activeWaits && !signal.aborted) {
        this.wake.drained(!!this.batch, successful);
        if (!this.batch && successful) this.signal();
      }
    }
  }

  drain(ackBatchId?: string, signal = this.lifetime.signal, revision = this.revision) {
    return this.executor.sessionStore.runRoomOperation(this.session.roomId, async () => revision === this.revision ? this.read(ackBatchId, signal) : stale);
  }

  async wait(seconds: number, ackBatchId?: string): Promise<ToolResult> {
    const revision = this.revision;
    this.activeWaits++;
    this.wake.beginDrain();
    let successful = false;
    // One budget covers the room queue, both network reads and idle time.
    // Leave headroom for sealing and delivery before the 60s IPC deadline.
    const end = Date.now() + 50_000;
    const deadline = new AbortController();
    const signal = AbortSignal.any([deadline.signal, this.lifetime.signal]);
    let timer: NodeJS.Timeout;
    const timeout = new Promise<ToolResult>(resolve => {
      timer = setTimeout(() => {
        resolve({ ok: false, error: 'WAIT_TIMEOUT' });
        deadline.abort();
      }, 50_000);
    });
    try {
      const result = await Promise.race([this.waitForInput(seconds, ackBatchId, signal, end, revision), timeout]);
      if (revision !== this.revision) return stale;
      successful = result.ok === true;
      return result;
    } finally {
      clearTimeout(timer!);
      if (revision === this.revision && --this.activeWaits === 0) {
        if (successful) {
          this.wake.drained(!!this.batch);
          if (!this.batch) this.signal();
        } else {
          // Pace retries for unread turns, but preserve a pending handshake hint.
          this.wake.drained(this.needsDrain, false);
          if (!this.needsDrain && this.ready) this.signal();
        }
      }
    }
  }

  private async waitForInput(seconds: number, ackBatchId: string | undefined, signal: AbortSignal, end: number, revision: number): Promise<ToolResult> {
    const wasPending = this.session.pq?.handshakeState === 'awaiting_guest' || this.ready;
    const first = await this.drain(ackBatchId, signal, revision);
    if (revision !== this.revision) return stale;
    if (!this.active()) return this.ended();
    if (!first.ok || first.batchId || first.terminal || signal.aborted ||
        (wasPending && first.pqHandshakeState === 'established')) return first;
    if (this.diagnostic || this.peer > this.session.lastSeq || this.terminal || this.ready) return this.drain(undefined, signal, revision);
    await new Promise<void>(resolve => {
      const finish = () => {
        clearTimeout(timer);
        signal.removeEventListener('abort', finish);
        this.changes.delete(finish);
        resolve();
      };
      // A pending PQ host also checks handshake status before fetching history.
      const requests = this.session.pq?.handshakeState === 'awaiting_guest' ? 2 : 1;
      const reserve = requests * RELAY_REQUEST_TIMEOUT_MS + 5_000;
      const idleMs = Math.min(seconds * 1000, Math.max(0, end - Date.now() - reserve));
      const timer = setTimeout(finish, idleMs);
      this.changes.add(finish);
      signal.addEventListener('abort', finish, { once: true });
    });
    const result = await this.drain(undefined, signal, revision);
    if (result.ok && !result.terminal && !result.batchId && !(wasPending && result.pqHandshakeState === 'established')) {
      return { ...result, ...emptyWait };
    }
    return result;
  }
}
