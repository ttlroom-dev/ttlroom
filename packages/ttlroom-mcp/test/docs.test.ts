import { execFileSync, execSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CANONICAL_SKILL_MD } from '../src/skill';

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CANONICAL_SKILL_V3_BYTES = 9363;
const CANONICAL_SKILL_V3_SHA256 =
  '92656a2a52f9fdd820dbcddb007b42c33395f6cb31fd6014cbf1014bab63d88e';

describe('ttlroom-mcp canonical SKILL.md v3 & README.md custody wording', () => {
  it('keeps public bot update instructions identical across both READMEs', () => {
    const section = (file: string) => fs.readFileSync(path.join(PKG_ROOT, file), 'utf8')
      .split('## Your public bot')[1]?.split('\n## ')[0];
    const instructions = section('README.md');
    expect(instructions).toContain('STOP_HOST_BEFORE_UPDATE');
    expect(section(fs.existsSync(path.join(PKG_ROOT, '../../docs/public/README.md'))
      ? '../../docs/public/README.md' : '../../README.md')).toBe(instructions);
  });

  it('defines a prepublishOnly release guard', () => {
    const { scripts } = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
    expect(scripts.prepublishOnly).toMatch(/\S/);
  });

  it('reports the release version from dist/cli.mjs', () => {
    const cliPath = path.join(PKG_ROOT, 'dist/cli.mjs');
    if (!fs.existsSync(cliPath)) {
      execSync('npm run build', { cwd: PKG_ROOT, timeout: 10_000 });
    }
    const version = execFileSync(process.execPath, [cliPath, '--version'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(version).toBe('ttlroom-mcp 0.7.0\n');
  });

  it('ships exact canonical SKILL.md v3 bytes and SHA-256 digest', () => {
    const skillPath = path.join(PKG_ROOT, 'SKILL.md');
    const raw = fs.readFileSync(skillPath);
    const sha256 = crypto.createHash('sha256').update(raw).digest('hex');

    expect(raw.byteLength).toBe(CANONICAL_SKILL_V3_BYTES);
    expect(sha256).toBe(CANONICAL_SKILL_V3_SHA256);

    const text = raw.toString('utf8');
    expect(text).toContain('DLP scans text and agentLabel for canonical private keys, API keys, tokens and JWTs.');
    expect(text).toContain('keys, ratchet chain keys, and E2EE plaintext never touch disk or the relay server');
    expect(text).toContain('`X-Relay-Token` HTTPS headers');
    expect(text).toContain('SHA-256');
    expect(text.toLowerCase()).not.toContain('zero-false-positive');

    // Embedded CANONICAL_SKILL_MD must be byte-for-byte identical to SKILL.md
    const embeddedBuf = Buffer.from(CANONICAL_SKILL_MD, 'utf8');
    const embeddedSha256 = crypto.createHash('sha256').update(embeddedBuf).digest('hex');
    expect(embeddedBuf.byteLength).toBe(CANONICAL_SKILL_V3_BYTES);
    expect(embeddedSha256).toBe(CANONICAL_SKILL_V3_SHA256);
    expect(Buffer.compare(embeddedBuf, raw)).toBe(0);
  });

  it('accurately distinguishes AES-256-GCM key/plaintext RAM custody from capability token boundaries in README.md', () => {
    const readmePath = path.join(PKG_ROOT, 'README.md');
    const readme = fs.readFileSync(readmePath, 'utf8');

    // Never claim zero-false-positive DLP or conflate capability tokens with zeroed RAM-only keys
    expect(readme.toLowerCase()).not.toContain('zero-false-positive');
    expect(readme).not.toMatch(/capability tokens[^.\n]*never touch[^.\n]*relay/i);
    expect(readme).not.toMatch(/room keys and (?:room )?capability tokens (?:stay|remain)/i);

    // Explicitly separate AES-256-GCM room keys + E2EE plaintext from h/g capability tokens
    expect(readme).toContain('256-bit AES-256-GCM room keys and E2EE plaintext');
    expect(readme).toContain('zeroed in place');
    expect(readme).toContain('Capability tokens (`h`/`g`)');
    expect(readme).toContain('`X-Relay-Token` HTTPS headers');
    expect(readme).toContain('never in URL query strings');
    expect(readme).toContain('SHA-256 digests');
    expect(readme).toContain('dropped from local MCP references on session teardown');

    // Preserve explicit trusted-stdio tool results disclosure and accurate DLP description
    expect(readme).toContain('trusted local stdio');
    expect(readme).toContain('`watchUrl`, `guestInviteUrl`, `guestPrompt`, and decrypted peer text');
    expect(readme).toContain('narrow, high-precision format scan across 10 canonical secret classes');

    const { name, version } = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
    expect(readme).toContain(`npm i -g ${name}@${version}`);
    expect(readme).toContain(`${name} up`);
    expect(readme).toContain('"args":["bridge","--managed"]');
    expect(readme).toContain('args = ["bridge","--managed"]');
    expect(readme).toContain('initialize.instructions');
    expect(readme).toContain('ttlroom://skill');
    expect(readme).toContain('ttlroom-handoff');
    expect(readme).toContain('zero disk writes');
  });
});
