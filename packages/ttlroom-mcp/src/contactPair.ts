import * as c from '@ttlroom/crypto/node';
import { isValidDoorPublicKey } from '@ttlroom/crypto';
import { buildPqGuestInviteUrl, resolveOriginPolicy } from './origin.js';
import { TTLRoomToolExecutor } from './tools.js';
import { type Contact, type Vault, policy, tty } from './contactVault.js';

export async function pair(
  vault: Vault,
  alias: string,
  kind: Contact['kind'],
  join: boolean,
  io = tty,
  executor = new TTLRoomToolExecutor(),
) {
  vault.assertAvailable(alias);
  const origin = resolveOriginPolicy().configuredOrigin;
  const input = join ? c.parseContactPairingCode(io('Pair code: ')) : undefined;
  const start = input
    ? await executor.execute('ttlroom_join', {
        inviteUrl: buildPqGuestInviteUrl(origin, input.roomId, input.guestToken, input.hostPin),
        fetchExisting: false,
      })
    : await executor.execute('ttlroom_create', { mode: 'pq_e2ee', ttlSeconds: 300 });
  if (!start.ok || typeof start.roomId !== 'string') throw Error('Pair unavailable');
  const roomId = start.roomId;
  const session = executor.sessionStore.get(roomId)!;
  const burnToken = session.token;
  const deadline = Date.now() + 300000;
  async function send(obj: object) {
    const result = await executor.execute('ttlroom_send', { roomId, text: JSON.stringify(obj) });
    if (!result.ok) throw Error('Pair send failed');
  }
  const queue: string[] = [];
  async function receive(handshake = false): Promise<Record<string, string>> {
    while (!queue.length && Date.now() < deadline) {
      const result = await executor.execute('ttlroom_wait', { roomId, waitSeconds: 10 });
      if (!result.ok || result.terminal) throw Error('Pair incomplete');
      for (const msg of Array.isArray(result.untrustedMessages) ? result.untrustedMessages : []) {
        if (msg.decryptError || msg.kind !== 'msg') throw Error('Invalid pairing message');
        queue.push(msg.text);
      }
      if (handshake && session.pq?.ratchet) return {};
    }
    return JSON.parse(queue.shift()!);
  }
  try {
    if (!join) {
      const params = new URLSearchParams(new URL(String(start.guestInviteUrl)).hash.slice(1));
      io(
        c.formatContactPairingCode({ roomId, guestToken: params.get('g')!, hostPin: params.get('p')! }) + '\n',
        true,
      );
      await receive(true);
    }
    const ratchet = session.pq!.ratchet!;
    const sas = ratchet.sasFingerprint.replaceAll(' ', '');
    if (join) io('SAS: ' + sas.match(/.{4}/g)!.join(' ') + '\n', true);
    else if (!c.verifyContactSas(sas, io('Enter all 16 characters (0–9, a–f) from the peer outside this chat: ').replace(/[ -]/g, ''))) throw Error('SAS mismatch');
    else io('SAS verified; waiting for peer commit...\n', true);
    const { pk, privateKeyPem } = c.generateDoorKeyPair();
    const m = c.generateContactRouteToken(),
      r = c.generateContactRingToken(),
      localD = c.deriveContactRoute(origin, m);
    async function exchange(value: object) {
      if (!join) await send(value);
      const peer = await receive();
      if (join) await send(value);
      return peer;
    }
    const { pk: peerPk, d } = await exchange({ pk, d: localD });
    if (!isValidDoorPublicKey(peerPk) || !d || peerPk === pk) throw Error('Invalid peer');
    const remoteV = c.deriveContactRingVerifier(origin, d, r);
    const { v } = await exchange({ v: remoteV });
    if (!v) throw Error('Missing verifier');
    const fields: c.ContactPairFields = {
      origin,
      transcriptHash: ratchet.transcriptHashB64Url,
      initiatorPk: join ? peerPk : pk,
      joinerPk: join ? pk : peerPk,
      toInitiatorD: join ? d : localD,
      toInitiatorV: join ? remoteV : v,
      toJoinerD: join ? localD : d,
      toJoinerV: join ? v : remoteV,
      role: join ? 'joiner' : 'initiator',
    };
    const peer = await exchange({ sig: c.signContactPair(privateKeyPem, fields) });
    if (!c.verifyContactPair(peerPk, { ...fields, role: join ? 'initiator' : 'joiner' }, peer.sig!))
      throw Error('Bad PAIR');
    vault.stage({ alias, kind, status: 'staged', privateKeyPem, peerPk, m, d, r, v, policy: policy(kind) });
    if ((await exchange({ ready: 'yes' })).ready !== 'yes') throw Error('Missing receipt');
    if (join) {
      if ((await receive()).commit !== 'yes') throw Error('Missing commit');
      let confirmed = false;
      try {
        confirmed = io('Confirm outside this chat that the initiator accepted the matching 16-hex SAS (yes/no): ').trim() === 'yes';
      } catch { /* Tell the peer the prompt was interrupted. */ }
      if (!confirmed) {
        await send({ receipt: 'declined' }).catch(() => {});
        throw Error('pairing not confirmed; entry left disabled');
      }
      await send({ receipt: 'yes' });
    } else {
      await send({ commit: 'yes' });
      if ((await receive()).receipt !== 'yes') throw Error('Missing commit');
    }
    vault.update((book) => {
      const entry = book.find((x) => x.alias === alias && x.m === m && x.status === 'staged');
      if (!entry) throw Error('Pair changed');
      entry.status = 'active';
    });
  } finally {
    executor.sessionStore.zeroAll();
    if (!join) await executor.relay.closeRoom(origin, roomId, burnToken, true);
  }
}
