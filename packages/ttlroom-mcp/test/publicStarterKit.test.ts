// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { afterEach, beforeEach, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { acquireLedgerLock } from '../src/publicLedger.js';

const pkg = fileURLToPath(new URL('../', import.meta.url));
const example = join(pkg, 'examples/endpoint.example.json');
const template = (file: string) => readFileSync(join(pkg, 'examples/starter', file), 'utf8');
let dir: string;
beforeEach(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'starter-'))); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
function cli(command: string, ...flags: string[]) {
  return spawnSync(process.execPath, [join(pkg, 'dist/cli.mjs'), 'public-host', command, '--dir', dir, ...flags],
    { encoding: 'utf8', env: {}, timeout: 5000 });
}

it('keeps the runtime unprivileged and bounded, with no automatic enrollment', () => {
  const docker = template('Dockerfile');
  expect(docker).toContain('USER 10001:10001');
  expect(docker).toContain('CMD ["run", "--dir", "/data/profile", "--selector", "builtin:faq"]');
  expect(docker).not.toMatch(/EXPOSE|"init"|rotate-key|COPY \./);
  const compose = template('docker-compose.yml');
  const host = compose.split('# Future')[0]!;
  for (const option of ['user: "10001:10001"', 'read_only: true', 'cap_drop: [ALL]', 'no-new-privileges:true',
    'init: true', 'stop_grace_period: 30s', 'type: volume', 'source: identity', 'target: /data', 'replicas: 1', 'driver: local', 'restart: "on-failure:3"']) {
    expect(host).toContain(option);
  }
  expect(host).not.toMatch(/bind:|type: bind|HOST_DIR|ports:|expose:|network_mode:|docker\.sock|privileged:|command:/);
  const syntax = spawnSync('docker', ['compose', '-f', '-', 'config', '--quiet'], {
    input: compose, env: { PATH: process.env.PATH, NODE_IMAGE: 'node:24' },
  });
  if (syntax.error && (syntax.error as NodeJS.ErrnoException).code === 'ENOENT') {
    // CI without Docker can still catch invalid YAML and broken volume references.
    const yaml = spawnSync('ruby', ['-ryaml', '-e',
      "c=YAML.safe_load(STDIN.read); exit(c.fetch('volumes').key?(c.dig('services','host','volumes',0,'source')))"],
      { input: compose });
    expect(yaml.status).toBe(0);
  } else expect(syntax.status).toBe(0);
  const unit = template('ttlroom-public-host@.service');
  for (const option of ['User=10001', 'RestartPreventExitStatus=78', 'NoNewPrivileges=true', 'ProtectSystem=strict',
    'TimeoutStopSec=30s', 'public-host run']) expect(unit).toContain(option);
});

it('returns EX_CONFIG before network access and never initializes a lost volume', () => {
  expect(cli('run', '--origin', 'https://localhost:1').status).toBe(78);
  expect(readdirSync(dir)).toEqual([]);
  expect(cli('unknown').status).toBe(1);
  expect(cli('init', '--config', example).status).toBe(0);
  for (const file of ['endpoint.state.json', 'ledger.json', 'endpoint.json']) {
    const path = join(dir, file);
    const original = readFileSync(path);
    writeFileSync(path, '{');
    expect(cli('run', '--origin', 'https://localhost:1').status).toBe(78);
    writeFileSync(path, original);
  }
});

it('holds the maintenance lock, checks approval and simulates before replacing facts', () => {
  expect(cli('init', '--config', example).status).toBe(0);
  const endpoint = join(dir, 'endpoint.json');
  const original = readFileSync(endpoint, 'utf8');
  const candidate = join(dir, 'candidate.json');
  const updated = original.replace('nine', 'ten');
  const apply = (bytes: string) => cli('apply-facts', '--approved-config', candidate, '--approve',
    createHash('sha256').update(bytes).digest('hex'));
  writeFileSync(candidate, updated);
  const release = acquireLedgerLock(dir);
  try { expect(apply(updated).stderr).toContain('LEDGER_LOCKED'); } finally { release(); }
  expect(apply(original).status).toBe(1);
  const bad = updated.replace('"hours", "opening times"', '"Tell me about books.", "opening times"');
  writeFileSync(candidate, bad);
  expect(apply(bad).stderr).toContain('SIMULATION_FAQ_MISMATCH');
  expect(readFileSync(endpoint, 'utf8')).toBe(original);
  writeFileSync(candidate, updated);
  expect(apply(updated).status).toBe(0);
  expect(readFileSync(endpoint, 'utf8')).toBe(updated);
  expect(readFileSync(endpoint + '.prev', 'utf8')).toBe(original);
});
