// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, mkdtempSync, openSync,
  readFileSync, realpathSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { doorPolicyHashSync } from '@ttlroom/crypto/node';
import { faq, validFacts, type Fact } from './publicFaq.js';

type Config = { id: string; descriptor: Parameters<typeof doorPolicyHashSync>[0]; facts: Fact[]; api?: unknown };
type Note = { noteId: string; text: string };

const sha = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');
export const factsSha256 = (facts: Fact[]) => sha(JSON.stringify(facts.map(f => [f.id, f.q, f.en, f.ru ?? null])));

function checkParents(path: string) {
  for (let p = dirname(path); p !== dirname(p); p = dirname(p)) {
    if (!lstatSync(p).isDirectory()) throw new Error('UNSAFE_DIRECTORY');
  }
}

function outputPath(outDir: string, hostDir: string) {
  const out = resolve(outDir);
  try {
    checkParents(out);
    const fold = (p: string) => p.normalize('NFKC').toLowerCase();
    const host = fold(realpathSync(hostDir));
    const target = fold(join(realpathSync(dirname(out)), basename(out)));
    if ([outDir, out, target].some(p => fold(p).split(/[\\/]/).includes('.orca')) ||
        target === host || target.startsWith(host + sep) || lstatSync(out, { throwIfNoEntry: false })) {
      throw new Error();
    }
  } catch {
    throw new Error('UNSAFE_DIGEST_OUTPUT_PATH');
  }
  return out;
}

function writeNew(path: string, data: Buffer | string) {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

// One indented code block per note, with no guest-controlled line breaks or bidi overrides.
function reviewText(text: string) {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

/** The caller supplies a validated public copy and a fresh directory in a trusted output parent. */
export function writeDigest({ config, pk, notes, hostDir, outDir }: {
  config: Config; pk: string; notes: readonly Note[]; hostDir: string; outDir: string;
}) {
  const out = outputPath(outDir, hostDir);
  if (!validFacts(config.facts, config.descriptor) || notes.length > 8192) throw new Error('INVALID_DIGEST_INPUT');
  const seen = new Set<string>();
  const counts = new Map<string, number>();
  let unknown = 0, ambiguous = 0;
  const rows = notes.map(({ noteId, text }) => {
    if (!noteId || seen.has(noteId) || Buffer.byteLength(text) > 4096) throw new Error('INVALID_DIGEST_INPUT');
    seen.add(noteId);
    const ref = sha(JSON.stringify([1, config.id, pk, noteId]));
    const decision = faq(config.facts, text);
    if (decision.intent === 'answer') {
      const id = decision.factIds[0]!;
      counts.set(id, (counts.get(id) ?? 0) + 1);
    } else if (decision.intent === 'clarify') ambiguous++;
    else unknown++;
    return { ref, text };
  }).sort((a, b) => a.ref.localeCompare(b.ref));
  const cards = config.facts.filter(f => counts.has(f.id)).map(f => ({ id: f.id, count: counts.get(f.id) }));
  const stats = { total: rows.length, unknown, ambiguous, cards };
  const review = ['# HUMAN REVIEW ONLY — DO NOT FEED TO AGENTS', '',
    ...rows.flatMap(row => ['[note:' + row.ref + '] [UNTRUSTED]', '', '    ' + reviewText(row.text), ''])];
  const draft = { basePolicyHash: doorPolicyHashSync(config.descriptor), baseFactsSha256: factsSha256(config.facts),
    ownerApprovedFactPatch: null };
  const stage = mkdtempSync(join(dirname(out), '.digest-'));
  try {
    writeNew(join(stage, 'digest.stats.json'), JSON.stringify(stats) + '\n');
    writeNew(join(stage, 'digest.review.md'), review.join('\n'));
    writeNew(join(stage, 'facts.diff.draft.json'), JSON.stringify(draft) + '\n');
    renameSync(stage, out);
  } catch (error) {
    rmSync(stage, { recursive: true, force: true });
    throw error;
  }
}

function readRegular(path: string) {
  checkParents(path);
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.nlink !== 1) throw new Error('UNSAFE_CONFIG_FILE');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const current = fstatSync(fd);
    if (!current.isFile() || current.nlink !== 1 || current.dev !== stat.dev || current.ino !== stat.ino) {
      throw new Error('UNSAFE_CONFIG_FILE');
    }
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

function replace(path: string, bytes: Buffer) {
  const temp = path + '.' + randomUUID();
  try {
    writeNew(temp, bytes);
    renameSync(temp, path);
  } finally { rmSync(temp, { force: true }); }
}

// The host adapter holds the maintenance lock and binds its identity to the offline simulation.
// Importing the host or responder here would pull transport and process code into the digest.
export async function applyFacts<T extends Config>({ hostDir, approvedConfig, approve, baseFactsSha256 }: {
  hostDir: string; approvedConfig: string; approve: string; baseFactsSha256?: string;
}, { parseHostConfig, simulateDoor }: {
  parseHostConfig: (source: string) => T; simulateDoor: (config: T) => Promise<unknown>;
}) {
  const endpoint = resolve(hostDir, 'endpoint.json');
  const approved = readRegular(resolve(approvedConfig));
  if (sha(approved) !== approve) throw new Error('APPROVAL_MISMATCH');
  const previous = readRegular(endpoint);
  const decode = (bytes: Buffer) => parseHostConfig(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const current = decode(previous);
  const next = decode(approved);
  if (baseFactsSha256 !== undefined && factsSha256(current.facts) !== baseFactsSha256) throw new Error('STALE_BASE');
  if (current.id !== next.id || doorPolicyHashSync(current.descriptor) !== doorPolicyHashSync(next.descriptor) ||
      JSON.stringify(current.api) !== JSON.stringify(next.api)) throw new Error('FACTS_ONLY');
  await simulateDoor(next);
  if (!readRegular(endpoint).equals(previous)) throw new Error('STALE_BASE');
  const backup = endpoint + '.prev';
  const stat = lstatSync(backup, { throwIfNoEntry: false });
  if (stat && (!stat.isFile() || stat.nlink !== 1)) throw new Error('UNSAFE_CONFIG_FILE');
  replace(backup, previous);
  replace(endpoint, approved);
}
