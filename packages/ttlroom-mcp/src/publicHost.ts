// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { createPublicKey } from 'node:crypto';
import { lstatSync, mkdirSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  doorAcceptPreimage, doorPolicyPreimage, generateDoorHostToken, generateDoorNonce, isValidDoorBytes32,
  isValidDoorHostToken, isValidDoorDescriptor, isValidDoorOrigin, isValidRoomId, type DoorDescriptor,
} from '@ttlroom/crypto';
import {
  doorHostTokenSha256Hex, doorPolicyHashSync, extractRawEd25519PublicKey, generateDoorKeyPair, signDoor, verifyDoor,
} from '@ttlroom/crypto/node';
import {
  decryptPqRatchetPayload, encryptPqRatchetPayload, generatePqHostKeyMaterial, guestEncapsulateAndDerive,
  hostDecapsulateAndDerive, preparePqPlaintext, verifyHostBundlePin, zeroEstablishedRatchet, zeroPendingHostKeys,
} from './pqCrypto.js';
import { publicSecret } from './publicGuard.js';
import {
  acquireLedgerLock, atomicWrite, checkExecutable, checkFile, HostError, initializeLedger, privateDir, PublicLedger, readHostFile,
} from './publicLedger.js';
import { parseHostConfig, PublicResponder, selectorMode, type HostConfig } from './publicResponder.js';
import { RelayHttpError, TTLRoomRelayClient } from './relayClient.js';
import {
  DEFAULT_TTLROOM_ORIGIN, type PqEstablishedRatchetState, type PqOutboundEnvelope, type PublicKnock,
} from './types.js';

interface Identity {
  origin: string;
  config: HostConfig;
  pk: string;
  privateKeyPem: string;
  token: string;
  policyHash: string;
}

function registration(host: Identity) {
  const { origin, config: { descriptor, id }, pk, privateKeyPem, token, policyHash } = host;
  const payload = doorPolicyPreimage({ origin, id, policyHash }, { allowLoopbackHttp: true });
  return { id, pk, hostTokenSha256: doorHostTokenSha256Hex(token), disabled: false, descriptor,
    policySig: signDoor(privateKeyPem, payload) };
}

function offer(host: Identity, knock: PublicKnock) {
  const { origin, config: { id }, policyHash } = host;
  if (knock.policyHash !== policyHash || !isValidRoomId(knock.roomId) || !isValidDoorBytes32(knock.nonce)) {
    throw new HostError('CARD_MISMATCH');
  }
  const material = generatePqHostKeyMaterial();
  try {
    const payload = doorAcceptPreimage({ origin, id, policyHash, roomId: knock.roomId,
      clientNonceB64Url: knock.nonce, hostPinB64Url: material.hostPinB64Url }, { allowLoopbackHttp: true });
    return { ...material, sig: signDoor(host.privateKeyPem, payload) };
  } catch (error) {
    zeroPendingHostKeys(material.pendingHostKeys);
    throw error;
  }
}

class SimulatedRoom {
  turns = 0;
  paused = false;
  burned = false;
  deadline = 20_000;
  constructor(readonly descriptor: DoorDescriptor) {}

  admit() { return !this.paused && !this.burned; }

  post(role: 'guest' | 'host', envelope: PqOutboundEnvelope, elapsed: number) {
    if (this.burned || this.turns >= this.descriptor.pairs * 2 || elapsed >= this.deadline ||
        elapsed >= this.descriptor.ttlSeconds * 1000 || role !== (this.turns % 2 ? 'host' : 'guest') ||
        envelope.ratchetTurnIdx !== Math.floor(this.turns / 2) ||
        Buffer.byteLength(envelope.ciphertext, 'base64url') > this.descriptor.maxEnvelopeBytes) return false;
    this.turns++;
    this.deadline = elapsed + (role === 'guest' ? 45_000 : 120_000);
    if (envelope.kind === 'done') this.burned = true;
    return true;
  }
}

export async function simulateDoor(host: Identity) {
  const { origin, config, policyHash, pk } = host;
  const { id, descriptor } = config;
  const responder = new PublicResponder(config);
  for (const fact of config.facts) {
    for (const question of fact.q) {
      const answer = await responder.respond([question], 'en');
      if (answer.kind !== 'msg' || answer.text !== fact.en + ' [card:' + fact.id + ']') {
        throw new HostError('SIMULATION_FAQ_MISMATCH');
      }
    }
  }
  const room = new SimulatedRoom(descriptor);
  const roomId = 'rm_' + generateDoorNonce().slice(0, 22);
  const nonce = generateDoorNonce();
  const fields = { origin, id, policyHash };
  const options = { allowLoopbackHttp: true };
  if (!verifyDoor(pk, doorPolicyPreimage(fields, options), registration(host).policySig)) throw new HostError('BAD_POLICY');
  const material = offer(host, { knockId: 'local', roomId, nonce, policyHash });
  let sender: PqEstablishedRatchetState | undefined;
  let receiver: PqEstablishedRatchetState | undefined;
  try {
    const pin = verifyHostBundlePin(material.pqHostBundle, Buffer.from(material.hostPinB64Url, 'base64url'));
    if (!pin.ok || !verifyDoor(pk, doorAcceptPreimage({ ...fields, roomId, clientNonceB64Url: nonce,
      hostPinB64Url: material.hostPinB64Url }, options), material.sig)) throw new HostError('BAD_ACCEPT');
    const guest = guestEncapsulateAndDerive({ ...pin, roomId });
    sender = guest.ratchet;
    receiver = hostDecapsulateAndDerive({ roomId, pendingHostKeys: material.pendingHostKeys, guestBundle: guest.pqGuestBundle });
    let answer = '';
    const history: string[] = [];
    room.paused = true;
    if (room.admit()) throw new HostError('PAUSE_FAILED');
    room.paused = false;
    for (let i = 0; i < descriptor.pairs; i++) {
      const fact = config.facts[i % config.facts.length]!;
      const text = fact.q[0]!;
      const guestTurn = encryptPqRatchetPayload(sender, { roomId, senderRole: 'guest',
        payload: { text, agentLabel: '', kind: 'msg' } });
      if (room.post('host', guestTurn, 0) || room.post('guest', guestTurn, room.deadline) ||
          room.post('guest', { ...guestTurn, ciphertext: Buffer.alloc(descriptor.maxEnvelopeBytes + 1).toString('base64url') }, 0) ||
          !room.post('guest', guestTurn, 0)) throw new HostError('SIMULATION_GUARD_FAILED');
      history.push(decryptPqRatchetPayload(receiver, { ...guestTurn, roomId, senderRole: 'guest' }).text);
      const payload = await responder.respond(history, 'en');
      const reply = encryptPqRatchetPayload(receiver, { roomId, senderRole: 'host', payload });
      if (responder.failures || room.post('host', reply, room.deadline) || !room.post('host', reply, 0)) {
        throw new HostError('SIMULATION_REPLY_FAILED');
      }
      answer = decryptPqRatchetPayload(sender, { ...reply, roomId, senderRole: 'host' }).text;
      if (answer !== payload.text || answer !== fact.en + ' [card:' + fact.id + ']') throw new HostError('SIMULATION_DECRYPT_FAILED');
      if (i === descriptor.pairs - 1 && room.post('guest', { ...guestTurn, ratchetTurnIdx: i + 1 }, 0)) {
        throw new HostError('SIMULATION_LIMIT_FAILED');
      }
    }
    room.burned = true;
    if (room.admit()) throw new HostError('BURN_FAILED');
    return { turns: room.turns, answer, burned: room.burned };
  } finally {
    zeroPendingHostKeys(material.pendingHostKeys);
    zeroEstablishedRatchet(sender);
    zeroEstablishedRatchet(receiver);
  }
}

async function serveRoom(host: Identity, relay: TTLRoomRelayClient, knock: PublicKnock,
  responder: PublicResponder, signal: AbortSignal, onFailure: () => void) {
  const { origin, token, config: { id, descriptor } } = host;
  const { roomId } = knock;
  const material = offer(host, knock);
  let ratchet: PqEstablishedRatchetState | undefined;
  let roomToken: string | undefined;
  let ended = false;
  const history: string[] = [];
  try {
    const accepted = await relay.hostAcceptKnock(origin, id, token, knock.knockId, material.pqHostBundle, material.sig);
    if (accepted.roomId !== roomId || !isValidDoorBytes32(accepted.hostToken)) throw new HostError('INVALID_ACCEPT');
    roomToken = accepted.hostToken;
    const remaining = Math.min(descriptor.ttlSeconds * 1000, Date.parse(accepted.expiresAt) - Date.now());
    if (!Number.isFinite(remaining) || remaining <= 0) throw new HostError('INVALID_ACCEPT');
    signal = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
    let cursor = 0;
    while (!signal.aborted && cursor < descriptor.pairs * 2) {
      const page = await relay.pollMessages(origin, roomId, roomToken, cursor, 20, signal, false, !ratchet);
      if (page.wiped || page.status !== 'open') { ended = true; return; }
      if (signal.aborted) return;
      if (page.roomId !== roomId || page.role !== 'host') throw new HostError('INVALID_ROOM');
      if (!ratchet && page.pqGuestBundle) {
        ratchet = hostDecapsulateAndDerive({ roomId, pendingHostKeys: material.pendingHostKeys, guestBundle: page.pqGuestBundle });
      }
      if (!page.messages.length) continue;
      const wire = page.messages[0]!;
      if (!ratchet || page.messages.length !== 1 || wire.seq !== cursor + 1 || wire.role !== 'guest' ||
          wire.ratchetTurnIdx !== cursor / 2 || Buffer.byteLength(wire.ciphertext, 'base64url') > descriptor.maxEnvelopeBytes) {
        throw new HostError('INVALID_TURN');
      }
      const guest = decryptPqRatchetPayload(ratchet, {
        ...wire, roomId, senderRole: 'guest', pqSuite: wire.pqSuite, ratchetTurnIdx: wire.ratchetTurnIdx,
      });
      if (guest.kind === 'done') { ended = true; return; }
      history.push(guest.text);
      if (history.length > 3) history.shift();
      const payload = await responder.respond(history, knock.lang ?? 'en', signal);
      const pause = responder.tariffOverrun || responder.failures >= 3;
      try {
        if (signal.aborted || publicSecret(payload.text) ||
            preparePqPlaintext(payload, cursor / 2).ciphertextBytes > descriptor.maxEnvelopeBytes) return;
        const envelope = encryptPqRatchetPayload(ratchet, { roomId, senderRole: 'host', payload });
        const response = await relay.postPqE2eeMessage(origin, roomId, roomToken, envelope).catch(async () => {
          // Never rerun selection. If both receipts are lost, leave a possible
          // final reply in the bounded drain for the guest.
          ended = payload.kind === 'done' || cursor + 2 === descriptor.pairs * 2;
          const check = await relay.pollMessages(origin, roomId, roomToken!, cursor + 1, 0, signal);
          if (check.roomId !== roomId || check.role !== 'host') throw new HostError('INVALID_ROOM');
          ended = check.status !== 'open' || check.wiped;
          return { ...check, message: check.messages[0] };
        });
        const stored = response.message;
        if (stored?.seq !== cursor + 2 || stored.role !== 'host' || stored.kind !== envelope.kind ||
            stored.ratchetTurnIdx !== envelope.ratchetTurnIdx || stored.pqSuite !== envelope.pqSuite ||
            stored.iv !== envelope.iv || stored.ciphertext !== envelope.ciphertext) throw new HostError('INVALID_DELIVERY');
        if (response.status !== 'open' || response.wiped || payload.kind === 'done') { ended = true; return; }
        cursor += 2;
        ended = cursor === descriptor.pairs * 2;
      } finally { if (pause) onFailure(); }
    }
  } finally {
    zeroPendingHostKeys(material.pendingHostKeys);
    zeroEstablishedRatchet(ratchet);
    history.length = 0;
    if (roomToken && !ended) await relay.closeRoom(origin, roomId, roomToken, true).catch(() => {});
  }
}

function paused(path: string): boolean {
  const state = JSON.parse(readHostFile(path));
  if (typeof state?.paused !== 'boolean') throw new HostError('INVALID_STATE');
  return state.paused;
}

function fatalDoorError(error: unknown) {
  return error instanceof RelayHttpError && (error.status === 401 || error.status === 404 || error.code === 'CARD_MISMATCH')
    || error instanceof HostError && error.message === 'CARD_MISMATCH';
}

function backoff(ms: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    const timer = setTimeout(finish, ms * (0.75 + Math.random() / 4));
    function finish() {
      clearTimeout(timer);
      signal.removeEventListener('abort', finish);
      resolve();
    }
    signal.addEventListener('abort', finish, { once: true });
  });
}

async function run(host: Identity, dir: string, selector: string, relay: TTLRoomRelayClient, signal?: AbortSignal) {
  const { origin, token, config: { id, descriptor, api } } = host;
  const state = join(dir, 'endpoint.state.json');
  const key = api ? readHostFile(join(dir, 'provider.key')).trim() : '';
  if (api && (!key || process.env.TTLROOM_PROVIDER_HARD_CAP_CONFIRMED !== '1')) throw new HostError('PROVIDER_DISABLED');
  const ledger = new PublicLedger(dir, api ?? { maxCallMicros: 1, dailyMicros: 1, monthlyMicros: 1 });
  const stop = new AbortController();
  const shutdown = signal ? AbortSignal.any([stop.signal, signal]) : stop.signal;
  const active = new Map<string, Promise<void>>();
  let failed = false;
  try {
    const responder = new PublicResponder(host.config, selector, api ? { key, ledger, fetchFn: globalThis.fetch } : undefined);
    const remote = await relay.getPublicDescriptor(origin, id);
    if (remote.id !== id || remote.pk !== host.pk || !isValidDoorDescriptor(remote.descriptor) ||
        doorPolicyHashSync(remote.descriptor) !== host.policyHash ||
        remote.policySig !== registration(host).policySig) throw new HostError('CARD_MISMATCH');
    if (paused(state)) await relay.hostControl(origin, id, token, 'pause');
    let retryMs = 1000;
    while (!shutdown.aborted) {
      let batch;
      try {
        batch = await relay.hostNextKnock(origin, id, token, shutdown);
        if (!Array.isArray(batch?.knocks)) throw new HostError('INVALID_API_RESPONSE');
        retryMs = 1000;
      } catch (error) {
        if (shutdown.aborted) break;
        if (fatalDoorError(error)) throw error;
        await backoff(retryMs, shutdown);
        retryMs = Math.min(30_000, retryMs * 2);
        continue;
      }
      for (const knock of batch.knocks) {
        if (shutdown.aborted) break;
        const reject = batch.paused || paused(state) ? 'paused' : api && !ledger.canReserve() ? 'budget'
          : active.size >= descriptor.slots || active.has(knock.roomId) || knock.policyHash !== host.policyHash ? 'error' : null;
        if (reject) {
          try { await relay.hostDeclineKnock(origin, id, token, knock.knockId, reject); }
          catch (error) {
            if (shutdown.aborted) break;
            if (fatalDoorError(error)) throw error;
            // A lost decline expires at the relay's acknowledgement deadline.
          }
          continue;
        }
        const job = serveRoom(host, relay, knock, responder, shutdown, () => {
          failed = true;
          stop.abort();
        }).catch(() => {
          // A lost room response is ambiguous. Never repeat an admission.
        }).finally(() => active.delete(knock.roomId));
        active.set(knock.roomId, job);
      }
    }
  } catch (error) {
    if (!shutdown.aborted) throw error;
  } finally {
    stop.abort();
    try {
      await Promise.allSettled(active.values());
      if (failed) {
        atomicWrite(state, JSON.stringify({ paused: true }));
        await relay.hostControl(origin, id, token, 'pause');
      }
    } finally { ledger.close(); }
  }
  if (failed) throw new HostError('RESPONDER_PAUSED');
}

export async function publicHost(args: string[], print: (line: string) => void = console.log, signal?: AbortSignal) {
  if (args.some(arg => arg.startsWith('--wake-')) || process.getuid?.() === 0 ||
      ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX'].some(key => process.env[key] !== undefined)) {
    throw new HostError('UNSAFE_HOST_ENVIRONMENT');
  }
  const [command, ...flags] = args;
  if (command === '--help') return print([
    'ttlroom-mcp public-host <init|check|test|run|status|pause|resume|burn|rotate-key> --dir <path> [--origin <url>]',
    'init --config <file> reads a local config such as examples/endpoint.example.json.',
    'test runs the offline FAQ simulation. run defaults to --selector builtin:faq.',
    'Use --selector exec:<absolute-path> only in a separate OS sandbox. Do not connect a working agent.',
    'For builtin:api, set provider.key to mode 0600. Configure api.provider, model, inputMicrosPerMillion,',
    'outputMicrosPerMillion, maxCallMicros, dailyMicros and monthlyMicros. Verify the dedicated project hard cap',
    'and the tariff before setting TTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1. Use --selector builtin:api.',
    'burn --room <id> wipes one room. burn --all pauses and wipes all rooms. Stop the host before rotate-key.',
  ].join('\n'));
  const { values } = parseArgs({ args: flags, options: {
    dir: { type: 'string' }, config: { type: 'string' }, origin: { type: 'string' },
    selector: { type: 'string' }, room: { type: 'string' }, all: { type: 'boolean' },
  } });
  const selector = values.selector ?? 'builtin:faq';
  const mode = selectorMode(selector);
  const origin = values.origin ?? DEFAULT_TTLROOM_ORIGIN;
  if (!command || !['init', 'check', 'test', 'run', 'status', 'pause', 'resume', 'burn', 'rotate-key'].includes(command) ||
      !values.dir || !isValidDoorOrigin(origin, { allowLoopbackHttp: values.origin !== undefined }) ||
      (command === 'init') !== (values.config !== undefined) ||
      (command === 'burn' ? (values.room !== undefined) === !!values.all || (values.room !== undefined && !isValidRoomId(values.room))
        : values.room !== undefined || values.all)) throw new HostError('INVALID_ARGUMENT');
  const dir = resolve(values.dir);
  const path = (file: string) => join(dir, file);
  if (mode === 'custom') checkExecutable(selector.slice(5));
  const configPath = path('endpoint.json');
  const init = command === 'init';
  if (init) {
    const source = readHostFile(values.config!, false);
    parseHostConfig(source);
    if (!lstatSync(dir, { throwIfNoEntry: false })) mkdirSync(dir, { mode: 0o700 });
    privateDir(dir);
    if (readdirSync(dir).length) throw new HostError('DIRECTORY_NOT_EMPTY');
    atomicWrite(configPath, source);
    initializeLedger(dir);
  }
  privateDir(dir);
  for (const file of ['endpoint.key', 'endpoint.token', 'provider.key', 'endpoint.state.json', 'ledger.json', 'ledger.lock']) {
    checkFile(path(file));
  }
  const config = parseHostConfig(readHostFile(configPath, false));
  const { id, descriptor } = config;
  const policyHash = doorPolicyHashSync(descriptor);
  const state = path('endpoint.state.json');
  if (init || command === 'rotate-key') {
    let release;
    try { release = acquireLedgerLock(dir); } catch { throw new HostError('STOP_HOST_BEFORE_ROTATION'); }
    try {
      const { privateKeyPem } = generateDoorKeyPair();
      let previousTokenStopped = false;
      if (!init) {
        try {
          const previous = readHostFile(path('endpoint.token')).trim();
          if (isValidDoorHostToken(previous)) {
            await new TTLRoomRelayClient().hostControl(origin, id, previous, 'stop');
            previousTokenStopped = true;
          }
        } catch { /* Lost local credentials or an unreachable relay must not prevent rotation. */ }
      }
      atomicWrite(state, JSON.stringify({ paused: !init }));
      atomicWrite(path('endpoint.key'), privateKeyPem);
      atomicWrite(path('endpoint.token'), generateDoorHostToken() + '\n');
      if (!init) {
        print(JSON.stringify({ previousTokenStopped }));
        print('Host paused locally. Revoke the old registration and publish the replacement key before resuming.');
      }
    } finally { release(); }
  }
  const privateKeyPem = readHostFile(path('endpoint.key'));
  const token = readHostFile(path('endpoint.token')).trim();
  if (!isValidDoorHostToken(token)) throw new HostError('INVALID_TOKEN');
  const pk = extractRawEd25519PublicKey(createPublicKey(privateKeyPem)).toString('base64url');
  const host = { config, token, privateKeyPem, pk, policyHash, origin };
  if (init || command === 'rotate-key' || command === 'check') return print(JSON.stringify(registration(host)));
  if (command === 'test') {
    if (mode !== 'faq') throw new HostError('OFFLINE_FAQ_ONLY');
    print('simulated relay — not a live room, not production quotas');
    return print(JSON.stringify(await simulateDoor(host)));
  }
  const relay = new TTLRoomRelayClient();
  if (command === 'run') return run(host, dir, selector, relay, signal);
  if (command === 'status') {
    const { state: remoteState, paused: remotePaused, usage, rooms } = await relay.hostGetStatus(origin, id, token);
    const result = JSON.stringify({ state: remoteState, paused: remotePaused, usage, rooms, localPaused: paused(state) });
    if (publicSecret(result)) throw new HostError('INVALID_STATUS');
    return print(result);
  }
  const action = command === 'burn' ? values.all ? 'stop' : 'burn' : command === 'pause' ? 'pause' : 'resume';
  if (action === 'pause' || action === 'stop') atomicWrite(state, JSON.stringify({ paused: true }));
  const response = await relay.hostControl(origin, id, token, action, values.room);
  if (action === 'resume' && response.paused === false) atomicWrite(state, JSON.stringify({ paused: false }));
  print(JSON.stringify({ paused: response.paused, burned: response.burned, pausePersisted: response.pausePersisted }));
}

export function hostErrorMessage(error: unknown): string {
  return error instanceof HostError ? error.message : error instanceof RelayHttpError ? error.code : 'PUBLIC_HOST_FAILED';
}
