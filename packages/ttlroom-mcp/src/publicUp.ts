// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync } from 'node:fs';
import { publicDir, publicOriginId } from './localPaths.js';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { generateDoorHostToken, isValidDoorSlug, isValidDoorDescriptor, isValidDoorOrigin } from '@ttlroom/crypto';
import { doorHostTokenSha256Hex, doorPolicyHashSync, generateDoorKeyPair } from '@ttlroom/crypto/node';
import { draftConfig, parseFaqDraft, validateFaqDraft } from './faqDraft.js';
import { factsSha256 } from './publicDigest.js';
import { paused, readIdentity, registration, simulateDoor, type Identity } from './publicHost.js';
import { acquireLedgerLock, acquirePublishLock, atomicWrite, checkFile, HostError, initializeLedger, privateDir, readHostFile, readLedgerTotals } from './publicLedger.js';
import { readMarkdown } from './publicMarkdown.js';
import { parseHostConfig, hostSelector } from './publicResponder.js';
import { confirmHost, readInvite, unsafeHostEnvironment } from './publicWizard.js';
import { RelayHttpError, TTLRoomRelayClient } from './relayClient.js';
import { DEFAULT_TTLROOM_ORIGIN } from './types.js';

export function validateDraft(path: string) {
  try {
    const source = readMarkdown(path);
    let raw;
    if (path.endsWith('.md')) {
      const md = parseFaqDraft(source);
      const topics = md.cards.slice(0, 2).map(c => c.q[0]!);
      const en = { title: md.title ?? 'Public FAQ', who: 'Automated FAQ', about: 'Automatic replies from approved answers.', topics };
      raw = draftConfig(md, { id: '', facts: [], descriptor: {
        ttlSeconds: 300, pairs: 4, maxEnvelopeBytes: 2048, slots: 2, hourlyCap: 6, dailyCap: 24,
        mode: 'faq', provider: 'none', operatorName: en.title, relayOperated: false, links: [], en,
        ru: md.titleRu || md.cards.some(c => c.chipRu) ? { ...en, title: md.titleRu ?? en.title } : null,
      } });
    } else raw = JSON.parse(source);
    const id = raw.id ?? '';
    const config = parseHostConfig(JSON.stringify({ ...raw, id: id === '' ? 'pending' : id }));
    config.id = id;
    if (config.descriptor.relayOperated) throw new HostError('INVALID_CONFIG');
    if (config.descriptor.mode === 'faq' || (config.api && !config.api.systemPrompt))
      validateFaqDraft({ ...config, descriptor: { ...config.descriptor, mode: 'faq', provider: 'none' } });
    return config;
  } catch (error) {
    if (error instanceof HostError) throw error;
    throw new HostError(error instanceof Error && error.message === 'SIMULATION_FAQ_MISMATCH'
      ? error.message : 'INVALID_CONFIG');
  }
}

export async function verifiedStatus(host: Identity, relay: TTLRoomRelayClient) {
  const { origin, config: { id }, token, pk, policyHash } = host;
  try {
    const card = await relay.getPublicDescriptor(origin, id);
    if (card.id !== id || card.pk !== pk || !isValidDoorDescriptor(card.descriptor) ||
        doorPolicyHashSync(card.descriptor) !== policyHash || card.policySig !== registration(host).policySig)
      throw new HostError('CARD_MISMATCH');
    const status = await relay.hostGetStatus(origin, id, token);
    if (!['online', 'offline', 'paused', 'capped', 'busy'].includes(status.state) ||
        typeof status.paused !== 'boolean' || (status.policyHash !== undefined && status.policyHash !== policyHash))
      throw new HostError('INVALID_STATUS');
    return { ...status, online: card.state === 'online' && status.state === 'online' && !status.paused };
  } catch (error) {
    if (error instanceof HostError) throw error;
    throw new HostError(error instanceof RelayHttpError && error.status === 404
      ? 'REGISTRATION_UNCONFIRMED' : 'REGISTRATION_CHECK_FAILED');
  }
}

interface Receipt {
  origin: string; id: string; pk: string; tokenHash: string; policyHash: string; facts: string;
  phase: 'new' | 'redeeming' | 'registered';
  pending?: { id?: string; policyHash: string; facts: string; revision: number };
}

export function readReceipt(path: string): Receipt {
  try {
    const value = JSON.parse(readHostFile(path));
    if (!value || !isValidDoorOrigin(value.origin) || !['new', 'redeeming', 'registered'].includes(value.phase) ||
        ![value.id, value.pk, value.tokenHash, value.policyHash, value.facts].every(v => typeof v === 'string') ||
        (value.pending !== undefined && (!value.pending || value.phase !== 'registered' ||
          !Number.isSafeInteger(value.pending.revision) || value.pending.revision < 0))) throw new Error();
    return value;
  } catch { throw new HostError('INVALID_STATE'); }
}

export function checkPublication(dir: string, host: Identity) {
  const path = join(dir, 'publication.json');
  if (!checkFile(path)) return;
  const receipt = readReceipt(path);
  if (receipt.origin !== host.origin || receipt.id !== host.config.id || receipt.pk !== host.pk ||
      receipt.tokenHash !== doorHostTokenSha256Hex(host.token) || receipt.phase !== 'registered' ||
      receipt.policyHash !== host.policyHash || receipt.facts !== factsSha256(host.config.facts))
    throw new HostError('PUBLICATION_CONFLICT');
}

export function snapshotId(host: Identity) {
  const fields = [host.config.id, host.pk, host.policyHash, factsSha256(host.config.facts)];
  if (host.config.api) fields.push(createHash('sha256').update(JSON.stringify(host.config.api)).digest('hex'));
  return fields.join('.');
}

export function publicationStage(dir: string, host: Identity, online: boolean) {
  const matches = (name: string) => checkFile(join(dir, name)) && readHostFile(join(dir, name)) === snapshotId(host);
  if (!online || !matches('published') || !matches('serving')) return 'registered';
  return matches('answered') ? 'answered' : 'online';
}

function hostRunning(dir: string) {
  // Probe the kernel lock. A stale PID file alone does not prove a live host.
  try { acquireLedgerLock(dir)(); return false; }
  catch (error) {
    if (error instanceof HostError && error.message === 'LEDGER_LOCKED') return true;
    throw error;
  }
}

export async function publicUp(flags: string[], print: (line: string) => void, signal?: AbortSignal,
  { confirm = confirmHost, invite = readInvite, relay = new TTLRoomRelayClient() } = {}) {
  const { values } = parseArgs({ args: flags, options: {
    selector: { type: 'string' }, config: { type: 'string' }, dir: { type: 'string' }, origin: { type: 'string' },
    'invite-fd': { type: 'string' }, 'base-facts-sha256': { type: 'string' }, 'register-only': { type: 'boolean' },
  } });
  const origin = values.origin ?? DEFAULT_TTLROOM_ORIGIN;
  const fd = values['invite-fd'];
  if (!values.config || !isValidDoorOrigin(origin) || (fd !== undefined && (!/^[1-9]\d*$/.test(fd) ||
      Number(fd) < 3 || !Number.isSafeInteger(Number(fd))))) throw new HostError('INVALID_ARGUMENT');
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (unsafeHostEnvironment() || !process.getuid || major! < 24 || (major === 24 && minor! < 7) ||
      !process.getBuiltinModule('node:sqlite') || !globalThis.fetch) throw new HostError('UNSAFE_HOST_ENVIRONMENT');
  const config = validateDraft(values.config);
  const selector = hostSelector(config, values.selector);
  let invitation: string | undefined;
  if (!config.id) {
    if (values.dir && lstatSync(values.dir, { throwIfNoEntry: false })) {
      privateDir(resolve(values.dir));
      config.id = readReceipt(join(resolve(values.dir), 'publication.json')).id;
    } else {
      if (signal?.aborted || !await confirm('Request a public name from the relay with your invitation?', signal) || signal?.aborted)
        throw new HostError('CANCELLED');
      invitation = await invite(fd === undefined ? undefined : Number(fd), signal);
      signal?.throwIfAborted();
      config.id = (await relay.suggestPublicSlug(origin, invitation)).id;
    }
    if (!isValidDoorSlug(config.id)) throw new HostError('INVALID_CONFIG');
  }
  const { id, descriptor } = config;
  const originId = publicOriginId(origin);
  const dir = resolve(values.dir ?? publicDir(originId, id));
  if (/ttli_/i.test(dir + origin)) throw new HostError('INVALID_ARGUMENT');
  const path = (file: string) => join(dir, file);
  const policyHash = doorPolicyHashSync(descriptor);
  const facts = factsSha256(config.facts);
  const ask = async (question: string) => {
    if (signal?.aborted || !await confirm(question, signal) || signal?.aborted) throw new HostError('CANCELLED');
  };
  const fresh = !lstatSync(dir, { throwIfNoEntry: false });
  if (fresh) {
    if (values['base-facts-sha256']) throw new HostError('STALE_BASE');
    await ask('Create a NEW identity at ' + JSON.stringify(dir) + '? Never replace an existing service volume.');
    if (values.dir) mkdirSync(dir, { mode: 0o700 });
    else publicDir(originId, id, true);
  }
  privateDir(dir);
  const receiptPath = path('publication.json');
  const endpoint = path('endpoint.json');
  if (!fresh && !checkFile(receiptPath)) throw new HostError('IDENTITY_MISSING');
  using writer = acquirePublishLock(dir);
  if (fresh) {
    if (checkFile(endpoint) || checkFile(receiptPath)) throw new HostError('PUBLICATION_CONFLICT');
    initializeLedger(dir);
    atomicWrite(endpoint, JSON.stringify(config));
    atomicWrite(path('endpoint.state.json'), '{"paused":false}');
    const keys = generateDoorKeyPair();
    atomicWrite(path('endpoint.key'), keys.privateKeyPem);
    const token = generateDoorHostToken();
    atomicWrite(path('endpoint.token'), token);
    atomicWrite(receiptPath, JSON.stringify({ origin, id, pk: keys.pk, tokenHash: doorHostTokenSha256Hex(token),
      policyHash, facts, phase: 'new' }));
  }
  paused(path('endpoint.state.json'));
  if (readLedgerTotals(path('ledger.json')).time > Date.now()) throw new HostError('CLOCK_ROLLBACK');
  const identity = readIdentity(dir);
  const host = { ...identity, origin, config, policyHash };
  const receipt = readReceipt(receiptPath);
  const save = () => atomicWrite(receiptPath, JSON.stringify(receipt));
  const previous = readHostFile(endpoint);
  const current = parseHostConfig(previous);
  const oldHash = doorPolicyHashSync(current.descriptor);
  const oldFacts = factsSha256(current.facts);
  if (receipt.tokenHash !== doorHostTokenSha256Hex(host.token) || receipt.origin !== origin ||
      receipt.pk !== host.pk) throw new HostError('PUBLICATION_CONFLICT');
  let pending = receipt.pending;
  if (pending && id === receipt.id && policyHash === receipt.policyHash && facts === receipt.facts &&
      current.id === id && oldHash === policyHash && oldFacts === facts) {
    const prior = await verifiedStatus(host, relay);
    if (prior.revision !== pending.revision) throw new HostError('REVISION_MISMATCH');
    if (typeof prior.updateLocked !== 'boolean') throw new HostError('PUBLICATION_CONFLICT');
    await ask('Cancel the pending update and keep the current card?');
    if (prior.updateLocked) await relay.hostConfirmCard(origin, id, host.token, policyHash, pending.revision);
    const cancelled = await verifiedStatus(host, relay);
    if (cancelled.updateLocked !== false || cancelled.revision !== pending.revision)
      throw new HostError('UPDATE_UNCONFIRMED');
    delete receipt.pending;
    pending = undefined;
    save();
  }
  if ((current.id !== receipt.id && !(pending && current.id === id)) ||
      (pending && ((pending.id ?? receipt.id) !== id || pending.policyHash !== policyHash || pending.facts !== facts)) ||
      ((receipt.policyHash !== oldHash || receipt.facts !== oldFacts) &&
        !(pending && oldHash === policyHash && oldFacts === facts))) throw new HostError('PUBLICATION_CONFLICT');
  const apiChanged = JSON.stringify(config.api) !== JSON.stringify(current.api);
  const changing = apiChanged || receipt.id !== id || receipt.policyHash !== policyHash || receipt.facts !== facts;
  if (changing && (current.descriptor.mode !== 'faq' || descriptor.mode !== 'faq') && hostRunning(dir))
    throw new HostError('STOP_HOST_BEFORE_UPDATE');
  if (changing && receipt.phase !== 'registered') throw new HostError('PUBLICATION_CONFLICT');
  if (changing && (receipt.facts !== facts || values['base-facts-sha256'] !== undefined) &&
      values['base-facts-sha256'] !== receipt.facts)
    throw new HostError('STALE_BASE');
  await simulateDoor(host);
  const { disabled, ...signed } = registration(host);
  print(JSON.stringify({ stage: 'validated_local', dir, origin, public: { id, pk: host.pk, descriptor,
    policySig: signed.policySig }, policyHash, factsSha256: facts }));
  if (receipt.phase === 'new') {
    await ask('Publish these public fields and redeem one invitation?');
    const token = invitation ?? await invite(fd === undefined ? undefined : Number(fd), signal);
    if (signal?.aborted) throw new HostError('CANCELLED');
    receipt.phase = 'redeeming';
    save();
    try { await relay.redeemPublicInvite(origin, token, signed); }
    catch (error) {
      if (error instanceof RelayHttpError && [400, 429].includes(error.status)) {
        receipt.phase = 'new';
        save();
        if (error.status === 429) {
          print(JSON.stringify({ stage: 'rate_limited', retryAfterSeconds: error.retryAfter }));
          throw new HostError('RATE_LIMITED');
        }
        throw new HostError('INVITE_REJECTED');
      }
      // A lost response may mean the invitation was already consumed. Only reconcile below.
    }
  }
  if (changing && !pending) {
    const status = await verifiedStatus({ ...host, config: current, policyHash: oldHash }, relay);
    print(JSON.stringify({ previousPolicyHash: oldHash, baseFactsSha256: oldFacts, localFacts: config.facts }));
    await ask('Apply this update to the same identity?');
    if ((receipt.id !== id || oldHash !== policyHash) && (!Number.isSafeInteger(status.revision) || status.revision! < 1))
      throw new HostError('REVISION_REQUIRED');
    receipt.pending = { id, policyHash, facts, revision: status.revision ?? 0 };
    save();
  }
  const edit = receipt.pending && (receipt.id !== id || receipt.policyHash !== policyHash) ? receipt.pending : undefined;
  if (edit) {
    for (;;) {
      signal?.throwIfAborted();
      try {
        await relay.hostUpdateCard(origin, host.token, signed, receipt.policyHash, edit.revision, receipt.id);
        break;
      } catch (error) {
        if (!(error instanceof RelayHttpError)) throw error;
        if (error.status === 409 && error.code === 'CARD_DRAINING') {
          await delay(Math.max(1, error.retryAfter) * 1000, undefined, { signal });
          continue;
        }
        if (error.code === 'CARD_CONFLICT') {
          const latest = await verifiedStatus({ ...host, config: current, policyHash: oldHash }, relay);
          if (latest.updateLocked || latest.revision !== edit.revision) throw error;
        } else if (error.code !== 'INVALID_CARD') throw error;
        delete receipt.pending;
        save();
        throw error;
      }
    }
  }
  let status = await verifiedStatus(host, relay);
  if (edit && (status.revision !== edit.revision + 1 || status.policyHash !== policyHash ||
      typeof status.updateLocked !== 'boolean')) throw new HostError('REVISION_MISMATCH');
  if (readHostFile(endpoint) !== previous) throw new HostError('STALE_BASE');
  if (apiChanged || current.id !== id || oldHash !== policyHash || oldFacts !== facts) {
    atomicWrite(endpoint + '.prev', previous);
    atomicWrite(endpoint, JSON.stringify(config));
  }
  const installed = parseHostConfig(readHostFile(endpoint));
  if (installed.id !== id || JSON.stringify(installed.api) !== JSON.stringify(config.api) || doorPolicyHashSync(installed.descriptor) !== policyHash || factsSha256(installed.facts) !== facts)
    throw new HostError('STALE_BASE');
  atomicWrite(path('published'), snapshotId(host));
  if (edit && status.updateLocked) {
    // A pending long poll can take 25 seconds. Keep admission locked until the running handler acknowledges.
    const deadline = Date.now() + 30_000;
    let waiting = false;
    while (hostRunning(dir) && (!checkFile(path('serving')) || readHostFile(path('serving')) !== snapshotId(host))) {
      if (!waiting) console.error('Waiting for running host to apply updated card...');
      waiting = true;
      if (Date.now() >= deadline) throw new HostError('RELOAD_UNCONFIRMED');
      await delay(200, undefined, { signal });
    }
    signal?.throwIfAborted();
    await relay.hostConfirmCard(origin, id, host.token, policyHash, edit.revision + 1);
    status = await verifiedStatus(host, relay);
    if (status.revision !== edit.revision + 1 || status.policyHash !== policyHash || status.updateLocked !== false)
      throw new HostError('UPDATE_UNCONFIRMED');
  }
  receipt.id = id;
  receipt.phase = 'registered';
  receipt.policyHash = policyHash;
  receipt.facts = facts;
  delete receipt.pending;
  save();
  print(JSON.stringify({ stage: publicationStage(dir, host, status.online), state: status.state,
    shareUrl: origin + '/a/' + id + '#pk=' + host.pk, studioAudience: 'author only',
    studioUrl: origin + '/connect#door=' + id + '&pk=' + host.pk }));
  return { dir, origin, selector, foreground: !values['register-only'] && !hostRunning(dir) };
}
