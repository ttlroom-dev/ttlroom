// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { afterEach, beforeEach, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import {
  existsSync, linkSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateDoorHostToken } from '@ttlroom/crypto';
import { doorPolicyHashSync, generateDoorKeyPair } from '@ttlroom/crypto/node';
import { applyFacts, factsSha256 } from '../src/publicDigest.js';
import { simulateDoor } from '../src/publicHost.js';
import { parseHostConfig, type HostConfig } from '../src/publicResponder.js';

const original = readFileSync(new URL('../examples/endpoint.example.json', import.meta.url), 'utf8');
const base = parseHostConfig(original);
const policyHash = doorPolicyHashSync(base.descriptor);
const checks = {
  parseHostConfig,
  simulateDoor: (config: HostConfig) => simulateDoor({
    ...generateDoorKeyPair(), origin: 'https://ttlroom.dev', config, policyHash, token: generateDoorHostToken(),
  }),
};
let hostDir: string, endpoint: string, approvedConfig: string, next: HostConfig;
beforeEach(() => {
  hostDir = realpathSync(mkdtempSync(join(tmpdir(), 'apply-')));
  endpoint = join(hostDir, 'endpoint.json');
  approvedConfig = join(hostDir, 'approved.json');
  writeFileSync(endpoint, original);
  next = structuredClone(base);
  next.facts[0]!.en = 'The library opens at ten.';
});
afterEach(() => rmSync(hostDir, { recursive: true, force: true }));

function prepare() {
  const bytes = JSON.stringify(next) + '\n';
  writeFileSync(approvedConfig, bytes);
  return { hostDir, approvedConfig, approve: createHash('sha256').update(bytes).digest('hex'),
    baseFactsSha256: factsSha256(base.facts) };
}
function unchanged() {
  expect(readFileSync(endpoint, 'utf8')).toBe(original);
  expect(existsSync(endpoint + '.prev')).toBe(false);
}

it('simulates, swaps the exact approved bytes and retains a private rollback copy', async () => {
  const options = prepare();
  const ino = statSync(endpoint).ino;
  await applyFacts(options, { ...checks, async simulateDoor(config) {
    writeFileSync(approvedConfig, 'changed after approval');
    return checks.simulateDoor(config);
  } });
  expect(statSync(endpoint).ino).not.toBe(ino);
  for (const path of [endpoint, endpoint + '.prev']) expect(statSync(path).mode & 0o777).toBe(0o600);
  expect(readFileSync(endpoint + '.prev', 'utf8')).toBe(original);
  expect(readFileSync(endpoint, 'utf8')).toBe(JSON.stringify(next) + '\n');
});

it('rejects changed bytes, stale facts, identity drift, policy drift and invalid cards', async () => {
  const options = prepare();
  writeFileSync(approvedConfig, JSON.stringify(next));
  await expect(applyFacts(options, checks)).rejects.toThrow('APPROVAL_MISMATCH');
  await expect(applyFacts({ ...prepare(), baseFactsSha256: 'stale' }, checks)).rejects.toThrow('STALE_BASE');
  next.id = 'another-guide';
  await expect(applyFacts(prepare(), checks)).rejects.toThrow('FACTS_ONLY');
  next.id = base.id;
  next.descriptor.operatorName = 'Another Library';
  await expect(applyFacts(prepare(), checks)).rejects.toThrow('FACTS_ONLY');
  next.descriptor = base.descriptor;
  next.facts = [];
  await expect(applyFacts(prepare(), checks)).rejects.toThrow('INVALID_CONFIG');
  unchanged();
});

it('leaves the endpoint untouched if a valid card fails offline simulation', async () => {
  next.facts[0]!.q.push('Tell me about books.');
  await expect(applyFacts(prepare(), checks)).rejects.toThrow('SIMULATION_FAQ_MISMATCH');
  unchanged();
});

it('rejects linked input and rollback targets', async () => {
  const options = prepare();
  const alias = join(hostDir, 'alias');
  symlinkSync(approvedConfig, alias);
  await expect(applyFacts({ ...options, approvedConfig: alias }, checks)).rejects.toThrow('UNSAFE_CONFIG_FILE');
  linkSync(endpoint, endpoint + '.prev');
  await expect(applyFacts(options, checks)).rejects.toThrow('UNSAFE_CONFIG_FILE');
  expect(readFileSync(endpoint, 'utf8')).toBe(original);
});
