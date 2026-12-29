import { createHash, randomUUID, sign, verify, createPublicKey } from 'node:crypto';
import { credential } from './credentialPatterns.js';
import { scanOutboundDlp } from './dlp.js';

export function unsafe(value: unknown) {
  const text = JSON.stringify(value) ?? '';
  return credential(text) || /[#&][ghkps]=[\w-]{43}/.test(text) || scanOutboundDlp(text).blocked;
}
// Grants bind JSON values. Preserve array order while sorting every object.
function canonicalArguments(text: string) {
  return JSON.stringify(JSON.parse(text), (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
      : value,
  );
}

function binding(alias: string, text: string, generation: string, expiry: number, id: string) {
  return Buffer.from(
    JSON.stringify([
      'ttlroom-grant-v1',
      alias,
      createHash('sha256').update(alias.startsWith('tool:') ? canonicalArguments(text) : text).digest('hex'),
      generation,
      expiry,
      id,
    ]),
  );
}
export function grant(key: string, alias: string, text: string, generation: string) {
  const expiry = Date.now() + 60000,
    id = randomUUID();
  return [
    'ttlroom-grant-v1',
    expiry,
    id,
    sign(null, binding(alias, text, generation, expiry, id), key).toString('base64url'),
  ].join('.');
}
export class Grants {
  private used = new Map<string, number>();
  consume(token: unknown, key: string, alias: string, text: string, generation: string) {
    if (typeof token !== 'string') return false;
    const [prefix, time, id, sig, ...rest] = token.split('.');
    const now = Date.now();
    for (const [k, t] of this.used) if (t <= now) this.used.delete(k);
    if (
      rest.length ||
      prefix !== 'ttlroom-grant-v1' ||
      !id ||
      !sig ||
      !(Number(time) > now && Number(time) <= now + 60000) ||
      this.used.has(id)
    )
      return false;
    if (
      !verify(
        null,
        binding(alias, text, generation, Number(time), id),
        createPublicKey(key),
        Buffer.from(sig, 'base64url'),
      )
    )
      return false;
    this.used.set(id, Number(time));
    return true;
  }
}
