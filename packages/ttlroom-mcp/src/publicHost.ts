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
import { draftConfig, parseFaqDraft, topicExpectations } from './faqDraft.js';
import { publicService } from './publicService.js';
import { checkPublication, publicUp, publicationStage, readReceipt, snapshotId, validateDraft, verifiedStatus } from './publicUp.js';
import { applyFacts, factsSha256 } from './publicDigest.js';
import { readMarkdown, writeDraft } from './publicMarkdown.js';
import { unsafeHostEnvironment, wizard } from './publicWizard.js';
import { publicSecret } from './publicGuard.js';
import {
  acquireLedgerLock, acquirePublishLock, atomicWrite, checkFile, HostError, initializeLedger, privateDir, PublicLedger, readHostFile,
} from './publicLedger.js';
import { checkOllama, providerKey, hostSelector, checkExecutable, parseHostConfig, providerClasses, type ProviderStats, PublicResponder, selectorMode, type HostConfig } from './publicResponder.js';
import { RelayHttpError, TTLRoomRelayClient } from './relayClient.js';
import {
  DEFAULT_TTLROOM_ORIGIN, type PqEstablishedRatchetState, type PqOutboundEnvelope, type PublicKnock,
} from './types.js';

export interface Identity {
  origin: string;
  config: HostConfig;
  pk: string;
  privateKeyPem: string;
  token: string;
  policyHash: string;
}

export function registration(host: Identity) {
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

function messageBytes(text: string) {
  return preparePqPlaintext({ text, agentLabel: '', kind: 'msg' }, 0).ciphertextBytes;
}

function exactKeys(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

async function checkQuestion(responder: PublicResponder, lang: 'en' | 'ru', ask: string, expect?: unknown) {
  const { descriptor, facts } = responder.config;
  const ru = lang === 'ru' && descriptor.ru !== null;
  if (messageBytes(ask) > descriptor.maxEnvelopeBytes) throw new HostError('SIMULATION_INPUT_TOO_LARGE');
  const reply = await responder.respond([ask], lang);
  const clarify = ru ? 'Уточните тему вопроса.' : 'Which topic do you mean?';
  const refuse = ru ? 'Нет подходящей информации.' : 'I have no approved answer for that.';
  const card = facts.find(f => reply.text === (ru ? f.ru : f.en) + ' [card:' + f.id + ']');
  const matches = expect === undefined ? card
    : expect === 'clarify' ? reply.text === clarify
    : expect === 'refuse' ? reply.text === refuse
    : exactKeys(expect, ['card']) && typeof expect.card === 'string' && card?.id === expect.card;
  if (!matches || reply.kind !== 'msg' || responder.failures || messageBytes(reply.text) > descriptor.maxEnvelopeBytes) {
    throw new HostError('SIMULATION_FAQ_MISMATCH');
  }
}

async function checkCases(responder: PublicResponder, path: string) {
  const source = readHostFile(path, false);
  let input: unknown;
  try { input = JSON.parse(source); } catch { throw new HostError('INVALID_CASES'); }
  if (!exactKeys(input, ['v', 'cases']) || input.v !== 1 || !Array.isArray(input.cases) ||
      !input.cases.length || input.cases.length > 500) throw new HostError('INVALID_CASES');
  for (const [index, item] of input.cases.entries()) {
    const error = new HostError('SIMULATION_CASE_FAILED_' + (index + 1));
    if (!exactKeys(item, ['lang', 'ask', 'expect']) || (item.lang !== 'en' && item.lang !== 'ru') ||
        typeof item.ask !== 'string' || !item.ask.trim() || /[\uD800-\uDFFF]/u.test(item.ask)) throw error;
    try { await checkQuestion(responder, item.lang, item.ask, item.expect); } catch { throw error; }
  }
}

export async function simulateDoor(host: Identity, casesPath?: string) {
  const { config } = host;
  const { descriptor } = config;
  // Exercise local card selection or a refusal without executing author code or contacting a provider.
  const cards = descriptor.mode === 'faq' || (config.api && !config.api.systemPrompt);
  const responder = new PublicResponder({ id: config.id, facts: cards ? config.facts : [],
    descriptor: { ...descriptor, mode: 'faq', provider: 'none' } });
  for (const [size, count] of [[1024, 484], [2048, 996]] as const) {
    const text = 'я'.repeat(count);
    if (messageBytes(text) !== size || messageBytes(text + 'x') !== size + 1) throw new HostError('SIMULATION_SIZE_FAILED');
  }
  if (cards) {
    let expected;
    try { expected = topicExpectations(config); } catch { throw new HostError('SIMULATION_FAQ_MISMATCH'); }
    for (const lang of ['en', 'ru'] as const) {
      for (const fact of config.facts) {
        for (const question of fact.q) await checkQuestion(responder, lang, question, { card: fact.id });
      }
      for (const [i, topic] of (descriptor[lang]?.topics ?? []).entries()) {
        await checkQuestion(responder, lang, lang === 'ru' ? 'Расскажите о теме «' + topic + '».' : 'Tell me about ' + topic + '.', { card: expected[i] });
      }
      await checkQuestion(responder, lang, '?!', 'refuse');
      await checkQuestion(responder, lang, config.facts[0]!.q[0]! + ' ttlh_', 'refuse');
    }
    if (casesPath !== undefined) await checkCases(responder, casesPath);
  } else {
    if (casesPath) throw new HostError('OFFLINE_FAQ_ONLY');
    await checkQuestion(responder, 'en', 'private ttlh_', 'refuse');
  }
  const result = await simulateRoom(host, responder, 'en');
  if (descriptor.ru !== null) await simulateRoom(host, responder, 'ru');
  return result;
}

async function simulateRoom(host: Identity, responder: PublicResponder, lang: 'en' | 'ru') {
  const { origin, config, policyHash, pk } = host;
  const { id, descriptor } = config;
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
      const fact = responder.config.facts[i % responder.config.facts.length];
      const text = fact?.q[0] ?? 'Hello';
      const guestTurn = encryptPqRatchetPayload(sender, { roomId, senderRole: 'guest',
        payload: { text, agentLabel: '', kind: 'msg' } });
      if (room.post('host', guestTurn, 0) || room.post('guest', guestTurn, room.deadline) ||
          room.post('guest', { ...guestTurn, ciphertext: Buffer.alloc(descriptor.maxEnvelopeBytes + 1).toString('base64url') }, 0) ||
          !room.post('guest', guestTurn, 0)) throw new HostError('SIMULATION_GUARD_FAILED');
      history.push(decryptPqRatchetPayload(receiver, { ...guestTurn, roomId, senderRole: 'guest' }).text);
      const payload = await responder.respond(history, lang);
      const reply = encryptPqRatchetPayload(receiver, { roomId, senderRole: 'host', payload });
      if (responder.failures || room.post('host', reply, room.deadline) || !room.post('host', reply, 0)) {
        throw new HostError('SIMULATION_REPLY_FAILED');
      }
      answer = decryptPqRatchetPayload(sender, { ...reply, roomId, senderRole: 'host' }).text;
      if (answer !== payload.text || (fact && answer !== fact[lang] + ' [card:' + fact.id + ']')) throw new HostError('SIMULATION_DECRYPT_FAILED');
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
  responder: PublicResponder, signal: AbortSignal, onFailure: () => void, answered: () => void) {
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
      let hasAnswer = false;
      const payload = await responder.respond(history, knock.lang ?? 'en', signal, () => { hasAnswer = true; });
      const pause = responder.fatal || (!responder.config.api && responder.failures >= 3);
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
        if (hasAnswer) answered();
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

function providerStatus(path: string): ProviderStats | undefined {
  if (!checkFile(path)) return;
  const data = JSON.parse(readHostFile(path));
  const counts: ProviderStats['counts'] = {};
  for (const kind of providerClasses) {
    const count = data?.counts?.[kind];
    if (Number.isSafeInteger(count) && count > 0) counts[kind] = count;
  }
  return { counts, last: providerClasses.find(kind => kind === data?.last) };
}

export function paused(path: string): boolean {
  const source = readHostFile(path);
  let state;
  try { state = JSON.parse(source); } catch { throw new HostError('INVALID_STATE'); }
  if (!exactKeys(state, ['paused']) || typeof state.paused !== 'boolean') throw new HostError('INVALID_STATE');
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

async function run(host: Identity, lock: ReturnType<typeof acquireLedgerLock>, selector: string,
  relay: TTLRoomRelayClient, signal?: AbortSignal) {
  const { dir } = lock;
  const { origin, token, config: { api } } = host;
  let id = host.config.id;
  const state = join(dir, 'endpoint.state.json');
  const key = providerKey(host.config, dir);
  const ledger = new PublicLedger(lock, api ?? { maxCallMicros: 1, dailyMicros: 1, monthlyMicros: 1 });
  const stop = new AbortController();
  const shutdown = signal ? AbortSignal.any([stop.signal, signal]) : stop.signal;
  const active = new Map<string, Promise<void>>();
  let failed = false;
  try {
    const report = (stats: ProviderStats) => {
      try { atomicWrite(join(dir, 'provider.stats.json'), JSON.stringify(stats)); }
      catch { console.warn('public_provider_stats_unavailable'); }
    };
    if (api?.provider === 'Ollama') await checkOllama(api, globalThis.fetch, shutdown);
    if (api) report({ counts: {} });
    let responder = new PublicResponder(host.config, selector, api ? { key, ledger, fetchFn: globalThis.fetch, report } : undefined);
    paused(state); // Fail before contacting the relay if local state is missing or malformed.
    const remote = await relay.getPublicDescriptor(origin, id);
    if (remote.id !== id || remote.pk !== host.pk || !isValidDoorDescriptor(remote.descriptor) ||
        doorPolicyHashSync(remote.descriptor) !== host.policyHash ||
        remote.policySig !== registration(host).policySig) throw new HostError('CARD_MISMATCH');
    if (paused(state)) await relay.hostControl(origin, id, token, 'pause');
    const published = join(dir, 'published');
    const serving = join(dir, 'serving');
    function reload() {
      if (!checkFile(published)) return;
      const next = readHostFile(published);
      if (next !== snapshotId(host)) {
        if (selector !== 'builtin:faq') throw new HostError('CARD_MISMATCH');
        const config = parseLocalConfig(readHostFile(join(dir, 'endpoint.json')));
        const candidate = { ...host, config, policyHash: doorPolicyHashSync(config.descriptor) };
        if (config.descriptor.mode !== 'faq' || next !== snapshotId(candidate))
          throw new HostError('CARD_MISMATCH');
        host = candidate;
        id = config.id;
        responder = new PublicResponder(config);
      }
      if (!checkFile(serving) || readHostFile(serving) !== next) atomicWrite(serving, next);
    }
    let retryMs = 1000;
    while (!shutdown.aborted) {
      reload();
      let batch;
      try {
        batch = await relay.hostNextKnock(origin, id, token, shutdown);
        if (!Array.isArray(batch?.knocks)) throw new HostError('INVALID_API_RESPONSE');
        retryMs = 1000;
      } catch (error) {
        if (shutdown.aborted) break;
        // The relay wakes an old long poll with 404 when it replaces the signed card.
        // Only a locally approved transition may bridge that gap.
        const receipt = join(dir, 'publication.json');
        if (error instanceof RelayHttpError && error.status === 404 && checkFile(receipt)) {
          const edit = readReceipt(receipt);
          if ((edit.pending && (edit.pending.policyHash !== host.policyHash || edit.pending.id !== id)) ||
              edit.policyHash !== host.policyHash || edit.id !== id) {
            await backoff(250, shutdown);
            continue;
          }
        }
        if (fatalDoorError(error)) throw error;
        await backoff(retryMs, shutdown);
        retryMs = Math.min(30_000, retryMs * 2);
        continue;
      }
      reload();
      for (const knock of batch.knocks) {
        if (shutdown.aborted) break;
        const reject = batch.paused || paused(state) ? 'paused'
          : active.size >= host.config.descriptor.slots || active.has(knock.roomId) || knock.policyHash !== host.policyHash ? 'error' : null;
        if (reject) {
          try { await relay.hostDeclineKnock(origin, id, token, knock.knockId, reject); }
          catch (error) {
            if (shutdown.aborted) break;
            if (fatalDoorError(error)) throw error;
            // A lost decline expires at the relay's acknowledgement deadline.
          }
          continue;
        }
        const snapshot = host;
        const job = serveRoom(snapshot, relay, knock, responder, shutdown, () => {
          failed = true;
          stop.abort();
        }, () => {
          if (checkFile(published) && snapshot === host) atomicWrite(join(dir, 'answered'), snapshotId(snapshot));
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

export function readIdentity(dir: string) {
  const path = (file: string) => join(dir, file);
  const privateKeyPem = readHostFile(path('endpoint.key'));
  const token = readHostFile(path('endpoint.token')).trim();
  if (!isValidDoorHostToken(token)) throw new HostError('INVALID_TOKEN');
  let pk;
  try { pk = extractRawEd25519PublicKey(createPublicKey(privateKeyPem)).toString('base64url'); }
  catch { throw new HostError('INVALID_KEY'); }
  return { token, privateKeyPem, pk };
}

async function prepareDraft(base: string, markdown: string) {
  const template = base.startsWith('{') ? JSON.parse(base) : parseLocalConfig(readHostFile(base, false));
  if (template.descriptor.mode !== 'faq') throw new HostError('OFFLINE_FAQ_ONLY');
  let draft;
  try { draft = parseFaqDraft(markdown); } catch (error) { throw new HostError((error as Error).message); }
  const prepared = draftConfig(draft, template);
  const source = JSON.stringify(prepared, null, 2) + '\n';
  if (Buffer.byteLength(source) > 65536) throw new HostError('DRAFT_TOO_LARGE');
  const config = parseHostConfig(prepared.id ? source : JSON.stringify({ ...prepared, id: 'pending' }));
  await simulateDoor({ ...generateDoorKeyPair(), config, origin: DEFAULT_TTLROOM_ORIGIN,
    policyHash: doorPolicyHashSync(config.descriptor), token: generateDoorHostToken() });
  return source;
}

async function applyApproved(flags: string[]) {
  const { values } = parseArgs({ args: flags, options: {
    dir: { type: 'string' }, 'approved-config': { type: 'string' }, approve: { type: 'string' },
    'base-facts-sha256': { type: 'string' },
  } });
  const approvedConfig = values['approved-config'];
  if (!values.dir || !approvedConfig || !values.approve || !/^[a-f0-9]{64}$/.test(values.approve)) {
    throw new HostError('INVALID_ARGUMENT');
  }
  const hostDir = resolve(values.dir);
  privateDir(hostDir);
  using publisher = acquirePublishLock(hostDir);
  if (checkFile(join(hostDir, 'publication.json'))) throw new HostError('USE_UP_WITH_BASE_FACTS_SHA256');
  const release = acquireLedgerLock(hostDir);
  try {
    const identity = readIdentity(hostDir);
    await applyFacts({ hostDir, approvedConfig, approve: values.approve, baseFactsSha256: values['base-facts-sha256'] }, {
      parseHostConfig: parseLocalConfig,
      simulateDoor: config => {
        if (config.descriptor.mode !== 'faq') throw new HostError('OFFLINE_FAQ_ONLY');
        return simulateDoor({ ...identity, config, origin: DEFAULT_TTLROOM_ORIGIN,
          policyHash: doorPolicyHashSync(config.descriptor) });
      },
    });
  } finally { release(); }
}

const configurationErrors = new Set([
  'SELECTOR_REQUIRED', 'OLLAMA_UNREACHABLE', 'OLLAMA_MODEL_MISSING',
  'FILE_MISSING', 'INVALID_CONFIG', 'INVALID_FACT', 'INVALID_STATE', 'INVALID_LEDGER', 'INVALID_CAPS',
  'INVALID_TOKEN', 'INVALID_KEY', 'INVALID_TARIFF', 'INVALID_SELECTOR', 'LEDGER_LOCKED', 'CLOCK_ROLLBACK',
  'MODE_MISMATCH', 'CARD_MISMATCH', 'PROVIDER_DISABLED', 'PUBLICATION_CONFLICT', 'IDENTITY_MISSING',
]);

export function hostExitCode(error: unknown) {
  if (error instanceof HostError && (error.message.startsWith('UNSAFE_') || error.message.startsWith('PROVIDER_DISABLED:') || configurationErrors.has(error.message))) {
    return 78;
  }
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return code && ['ENOENT', 'EACCES', 'ENOTDIR', 'EROFS', 'ERR_ENCODING_INVALID_ENCODED_DATA'].includes(code) ? 78 : 1;
}

function parseLocalConfig(source: string) {
  try { return parseHostConfig(source); }
  catch (error) {
    if (error instanceof SyntaxError) throw new HostError('INVALID_CONFIG');
    throw error;
  }
}

export async function publicHost(args: string[], print: (line: string) => void = console.log, signal?: AbortSignal): Promise<void> {
  const [first, ...flags] = args;
  const command = first === '-h' ? '--help' : first;
  if (command === 'validate') {
    const { values } = parseArgs({ args: flags, options: { config: { type: 'string' } } });
    if (!values.config) throw new HostError('INVALID_ARGUMENT');
    let draft;
    try {
      draft = validateDraft(values.config);
      await simulateDoor({ ...generateDoorKeyPair(), config: { ...draft, id: draft.id || 'pending' },
        origin: DEFAULT_TTLROOM_ORIGIN, token: generateDoorHostToken(), policyHash: doorPolicyHashSync(draft.descriptor) });
    }
    catch (error) {
      print(JSON.stringify({ stage: 'draft' }));
      throw error;
    }
    return print(JSON.stringify({ stage: 'validated_local', id: draft.id, factsSha256: factsSha256(draft.facts),
      policyHash: doorPolicyHashSync(draft.descriptor) }));
  }
  if (command === 'import-md') {
    const { values } = parseArgs({ args: flags, options: {
      in: { type: 'string' }, base: { type: 'string' }, out: { type: 'string' },
    } });
    if (!values.in || !values.base || !values.out) throw new HostError('INVALID_ARGUMENT');
    return writeDraft(values.out, await prepareDraft(resolve(values.base), readMarkdown(values.in)));
  }
  if (command !== '--help' && (args.some(arg => arg.startsWith('--wake-')) || unsafeHostEnvironment())) {
    throw new HostError('UNSAFE_HOST_ENVIRONMENT');
  }
  if (command === 'service') return publicService(flags, print);
  if (command === 'up') {
    const result = await publicUp(flags, print, signal);
    if (result.foreground) {
      print('Running in foreground. Keep this terminal open.');
      return await publicHost(['run', '--dir', result.dir, '--origin', result.origin, '--selector', result.selector], print, signal);
    }
    return;
  }
  if (command === 'wizard') {
    const { values } = parseArgs({ args: flags, options: { out: { type: 'string' } } });
    if (!values.out) throw new HostError('INVALID_ARGUMENT');
    return writeDraft(values.out, await wizard(prepareDraft, signal));
  }
  if (command === 'apply-facts') return applyApproved(flags);
  if (command === '--help') return print([
    'ttlroom-mcp public-host validate --config <file> | up --config <file> [--dir <new-path>] [--invite-fd <n>] [--selector exec:<path>]',
    'Set "id" in endpoint.json and repeat up with the same --dir to rename a bot link.',
    'up runs in the foreground unless --register-only. Updates to answers require --base-facts-sha256 <hash>.',
    'service install|status|uninstall --profile <id> [--dir <path>] [--selector exec:<path>] (dedicated Linux user, stable installation)',
    'ttlroom-mcp public-host <init|check|test|run|status|pause|resume|burn|rotate-key> --dir <path> [--origin <url>]',
    'import-md --in <markdown> --base <faq.json> --out <new.json> or wizard --out <new.json>',
    'apply-facts --dir <path> --approved-config <file> --approve <sha256> [--base-facts-sha256 <sha256>]',
    'status --dir <path> [--config <expected-file>] [--policy-hash <expected-hash>]',
    'init --config <file> reads a local config such as examples/endpoint.example.json.',
    'test [--cases <path>] simulates locally. run selects FAQ or API automatically.',
    'Use --selector exec:<absolute-path> only in a separate OS sandbox. Do not connect a working agent.',
    'For OpenAI/Google, set provider.key to mode 0600. Configure api.provider, model, inputMicrosPerMillion,',
    'outputMicrosPerMillion, maxCallMicros, dailyMicros and monthlyMicros. Verify the dedicated project hard cap',
    'and the tariff before setting TTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1.',
    'burn --room <id> wipes one room. burn --all pauses and wipes all rooms. Stop the host before rotate-key.',
  ].join('\n'));
  const { values } = parseArgs({ args: flags, options: {
    cases: { type: 'string' }, dir: { type: 'string' }, config: { type: 'string' }, origin: { type: 'string' },
    'policy-hash': { type: 'string' }, selector: { type: 'string' }, room: { type: 'string' }, all: { type: 'boolean' },
  } });
  const selector = values.selector ?? 'builtin:faq';
  const mode = selectorMode(selector);
  let origin = values.origin ?? DEFAULT_TTLROOM_ORIGIN;
  if (!command || !['init', 'check', 'test', 'run', 'status', 'pause', 'resume', 'burn', 'rotate-key'].includes(command) ||
      (values.cases !== undefined && (command !== 'test' || !values.cases)) ||
      !values.dir || !isValidDoorOrigin(origin, { allowLoopbackHttp: values.origin !== undefined }) ||
      (command !== 'status' && ((command === 'init') !== (values.config !== undefined) || values['policy-hash'] !== undefined)) ||
      (command === 'burn' ? (values.room !== undefined) === !!values.all || (values.room !== undefined && !isValidRoomId(values.room))
        : values.room !== undefined || values.all)) throw new HostError('INVALID_ARGUMENT');
  const dir = resolve(values.dir);
  const path = (file: string) => join(dir, file);
  if (mode === 'custom') checkExecutable(selector.slice(5));
  const configPath = path('endpoint.json');
  const init = command === 'init';
  if (init) {
    const source = readHostFile(values.config!, false);
    parseLocalConfig(source);
    if (!lstatSync(dir, { throwIfNoEntry: false })) mkdirSync(dir, { mode: 0o700 });
    privateDir(dir);
    if (readdirSync(dir).length) throw new HostError('DIRECTORY_NOT_EMPTY');
    atomicWrite(configPath, source);
    initializeLedger(dir);
  }
  privateDir(dir);
  // Leave an empty replacement volume untouched so init can still use it.
  if (command === 'run' && readdirSync(dir).length === 0) throw new HostError('FILE_MISSING');
  if (checkFile(path('publication.json'))) {
    const receipt = readReceipt(path('publication.json'));
    if (values.origin && values.origin !== receipt.origin) throw new HostError('PUBLICATION_CONFLICT');
    origin = receipt.origin;
    if (command === 'rotate-key') throw new HostError('REVOKE_MANAGED_REGISTRATION_FIRST');
    if (command === 'status' && receipt.phase === 'new') {
      const draft = validateDraft(configPath);
      return print(JSON.stringify({ stage: 'validated_local', id: draft.id, policyHash: doorPolicyHashSync(draft.descriptor),
        factsSha256: factsSha256(draft.facts) }));
    }
  }
  using publisher = command === 'rotate-key' ? acquirePublishLock(dir) : undefined;
  using runLock = command === 'run' ? acquireLedgerLock(dir) : undefined;
  for (const file of ['endpoint.key', 'endpoint.token', 'provider.key', 'endpoint.state.json', 'ledger.json',
    'ledger.lock', 'ledger.lock.meta', 'ledger.guard', 'ledger.guard-journal']) {
    checkFile(path(file));
  }
  const config = parseLocalConfig(readHostFile(configPath, false));
  const { id, descriptor } = config;
  const policyHash = doorPolicyHashSync(descriptor);
  const state = path('endpoint.state.json');
  if (init || command === 'rotate-key') {
    let release;
    try { release = acquireLedgerLock(dir); } catch (error) {
      if (error instanceof HostError && error.message === 'LEDGER_LOCKED') throw new HostError('STOP_HOST_BEFORE_ROTATION');
      throw error;
    }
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
  const host = { config, policyHash, origin, ...readIdentity(dir) };
  const { token } = host;
  if (init || command === 'rotate-key' || command === 'check') return print(JSON.stringify(registration(host)));
  if (command === 'test') {
    if (values.selector && mode !== descriptor.mode) throw new HostError('MODE_MISMATCH');
    print('simulated relay — not a live room, not production quotas');
    return print(JSON.stringify(await simulateDoor(host, values.cases)));
  }
  const relay = new TTLRoomRelayClient();
  if (runLock || command === 'status' || command === 'resume') checkPublication(dir, host);
  if (runLock) return await run(host, runLock, hostSelector(config, values.selector), relay, signal);
  if (command === 'status') {
    if (values['policy-hash'] !== undefined && values['policy-hash'] !== policyHash) throw new HostError('CARD_MISMATCH');
    if (values.config !== undefined) {
      const draft = validateDraft(values.config);
      if ((draft.id && draft.id !== id) || doorPolicyHashSync(draft.descriptor) !== policyHash ||
          factsSha256(draft.facts) !== factsSha256(config.facts) || JSON.stringify(draft.api) !== JSON.stringify(config.api)) throw new HostError('DRAFT_MISMATCH');
    }
    const { state: remoteState, paused: remotePaused, usage, rooms, online } = await verifiedStatus(host, relay);
    const stage = publicationStage(dir, host, online);
    const result = JSON.stringify({ stage, policyHash, factsSha256: factsSha256(config.facts), state: remoteState, paused: remotePaused, usage, rooms, localPaused: paused(state),
      provider: config.api ? providerStatus(path('provider.stats.json')) : undefined });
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
  const code = error instanceof TypeError && 'code' in error && String(error.code).startsWith('ERR_PARSE_ARGS')
    ? 'INVALID_ARGUMENT'
    : error instanceof HostError ? error.message : error instanceof RelayHttpError ? error.code : 'PUBLIC_HOST_FAILED';
  const hints = new Map([
    ['INVALID_ARGUMENT', 'run ttlroom-mcp public-host --help'],
    ['STOP_HOST_BEFORE_UPDATE', 'stop the host that uses this --dir, repeat up, then start it again'],
    ['SELECTOR_REQUIRED', 'add --selector exec:/absolute/path/to/responder'],
    ['STALE_BASE', 'pass --base-facts-sha256 with the factsSha256 from the previous up'],
    ['UNSAFE_HOST_ENVIRONMENT', 'use a plain terminal as a non-root user outside agent sessions, with Node 24.7.0 or later'],
  ]);
  const hint = hints.get(code);
  return hint ? code + ' — ' + hint : code;
}
