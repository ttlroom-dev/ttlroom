import { afterEach, expect, it, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { installSkill, parseInstallSkillArgs, priorOfficial } from '../src/installSkill';
import { CANONICAL_SKILL_MD, CURSOR_SKILL_MDC_FRONTMATTER } from '../src/skill';

const homes: string[] = [];
function fixture() {
  const home = fs.mkdtempSync(join(tmpdir(), 'skill-test-'));
  homes.push(home);
  const parent = join(home, '.codex/skills/ttlroom');
  fs.mkdirSync(parent, { recursive: true });
  const file = join(parent, 'SKILL.md');
  const install = () => installSkill({ clients: ['codex'], homeDir: home, cwdDir: home, dryRun: false, force: false });
  return { home, parent, file, install };
}
afterEach(() => {
  vi.restoreAllMocks();
  for (const home of homes.splice(0)) fs.rmSync(home, { recursive: true });
});

it('requires one explicit client and rejects bulk or forced changes', () => {
  const defaults = { homeDir: '/', cwdDir: '/' };
  for (const args of [[], ['--client', 'all'], ['--client', 'codex', '--force'], ['--path', '/'],
    ['--client', 'claude', '--client', 'codex']]) {
    expect(() => parseInstallSkillArgs(args, defaults)).toThrow();
  }
});

it('preserves edited files and rejects symlink targets', () => {
  const { parent, file, install } = fixture();
  fs.writeFileSync(file, 'local changes');
  expect(install).toThrow(/different content/);
  expect(fs.readFileSync(file, 'utf8')).toBe('local changes');
  fs.renameSync(file, join(parent, 'local'));
  fs.symlinkSync(join(parent, 'local'), file);
  expect(install).toThrow(/symlink/);
});

// Use original published bytes when repository history is available (shallow exports can omit it).
function previousRelease() {
  try {
    return execFileSync('git', ['show', '69ae93ed7fdc74d0bda067cd4b3616f2ab77f3ae:packages/ttlroom-mcp/SKILL.md'],
      { stdio: ['ignore', 'pipe', 'ignore'] });
  } catch { return undefined; }
}
const previous = previousRelease();
it.skipIf(!previous)('upgrades verified prior bytes including an exact Cursor wrapper', () => {
  const { file, install } = fixture();
  fs.writeFileSync(file, previous!);
  expect(priorOfficial(Buffer.concat([Buffer.from(CURSOR_SKILL_MDC_FRONTMATTER), previous!]), true)).toBe(true);
  expect(install().results[0]?.action).toBe('overwrite');
  expect(fs.readFileSync(file, 'utf8')).toBe(CANONICAL_SKILL_MD);
  expect(install().results[0]?.action).toBe('unchanged');
});

it.skipIf(!previous)('rechecks official bytes after staging the replacement', () => {
  const { file, install } = fixture();
  fs.writeFileSync(file, previous!);
  const sync = fs.fsyncSync;
  vi.spyOn(fs, 'fsyncSync').mockImplementationOnce(fd => {
    sync(fd);
    fs.writeFileSync(file, 'edited while installing');
  });
  expect(install).toThrow(/changed during installation/);
  expect(fs.readFileSync(file, 'utf8')).toBe('edited while installing');
});
