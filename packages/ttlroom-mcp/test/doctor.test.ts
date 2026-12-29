import { expect, it, afterEach } from 'vitest';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { doctor, ownerSummary, statusSummary } from '../src/doctor';
import { atomicWrite, contactMigration, safeDirectory } from '../src/localPaths';
import { installSkill } from '../src/installSkill';

const homes: string[] = [];
function fixture() {
  const home = fs.mkdtempSync(join(tmpdir(), 'a2-'));
  homes.push(home);
  return home;
}
afterEach(() => { for (const home of homes.splice(0)) fs.rmSync(home, { recursive: true }); });

it('shows only safe status fields and skill states', async () => {
  const home = fixture();
  const probe = async () => ({ ok: true, version: '0.7.0', sessions: 2, rooms: [{ token: 'PRIVATE' }], handle: 'PRIVATE' });
  installSkill({ clients: ['codex'], homeDir: home, cwdDir: home, dryRun: false, force: false });
  const edited = join(home, '.cursor/rules');
  fs.mkdirSync(edited, { recursive: true });
  fs.writeFileSync(join(edited, 'ttlroom.mdc'), 'PRIVATE');
  const lines = await doctor('default', probe, home, home, join(home, '.config'));
  expect(lines.join(' ')).toMatch(/OWNER_RUNNING version 0.7.0.*claude missing.*codex official.*cursor modified/);
  expect(JSON.stringify([lines, ownerSummary(await probe())])).not.toContain('PRIVATE');
});

it('reads legacy profiles in place and refuses conflicts', () => {
  const home = fixture();
  const paths = () => contactMigration('default', home, join(home, 'xdg'));
  const { from, to, root } = paths();
  safeDirectory(from, true);
  expect(paths().legacy).toBe(true);
  expect(fs.existsSync(to)).toBe(false);
  safeDirectory(to, true, root);
  expect(paths).toThrow('CONTACT_PATH_CONFLICT');
  expect(fs.existsSync(from)).toBe(true);
});

it('rejects unsafe modes, directory links and file substitutions', () => {
  const home = fixture();
  const dir = join(home, 'private');
  const file = join(dir, 'file');
  atomicWrite(file, 'first');
  expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
  fs.symlinkSync(file, join(dir, 'link'));
  expect(() => atomicWrite(join(dir, 'link'), 'second')).toThrow('UNSAFE_FILE');
  fs.symlinkSync(dir, join(home, 'linked'));
  expect(() => safeDirectory(join(home, 'linked/nested'), true)).toThrow('UNSAFE_DIRECTORY');
  fs.chmodSync(dir, 0o755);
  expect(() => safeDirectory(dir)).toThrow('UNSAFE_DIRECTORY');
  expect(fs.readFileSync(file, 'utf8')).toBe('first');
});

it('reports unsafe vault permissions without reading vault contents', async () => {
  const home = fixture();
  const xdg = join(home, 'config');
  const { to, root } = contactMigration('default', home, xdg);
  safeDirectory(to, true, root);
  const file = join(to, 'vault.key');
  fs.writeFileSync(file, 'private key bytes');
  fs.chmodSync(file, 0o644);
  const output = (await doctor('default', async () => ({}), home, home, xdg)).join(' ');
  expect(output).toContain('UNSAFE_FILE');
  expect(output).not.toContain('private key bytes');
});

it('preserves ISO room and wake timestamps without reflecting invalid fields', () => {
  const at = '2026-12-28T01:02:03.456Z';
  const result = statusSummary({ rooms: [{ expiresAt: at, wake: { lastWakeAt: at } },
    { expiresAt: 'private', wake: { lastWakeAt: 'private' } }] }, 'demo');
  expect(result.rooms[0]).toMatchObject({ expiresAt: at, wake: { lastWakeAt: at } });
  expect(JSON.stringify(result)).not.toContain('private');
});
