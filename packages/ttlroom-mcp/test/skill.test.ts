import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { dispatchCliArgs } from '../src/installSkill';
import { MCP_SERVER_NAME, MCP_SERVER_VERSION, TTLRoomMcpServer } from '../src/mcp';
import {
  CANONICAL_SKILL_MD,
  CURSOR_SKILL_MDC,
  MCP_HANDOFF_PROMPT_NAME,
  MCP_SERVER_INSTRUCTIONS,
  MCP_SKILL_RESOURCE_URI,
} from '../src/skill';

const CANONICAL_SKILL_BYTES = 11688;
const CANONICAL_SKILL_SHA256 =
  '7b5529adff339da30f431784bd6e0ab5746fd8eea921e728c2ea3261ff19dec5';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function runDispatch(
  argv: string[],
  defaults?: { homeDir?: string; cwdDir?: string },
): { exitCode: number | null; stdout: string[]; stderr: string[] } {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const exitCode = dispatchCliArgs(argv, {
    stdout: (line) => stdout.push(line),
    stderr: (line) => stderr.push(line),
    defaultHomeDir: defaults?.homeDir ? () => defaults.homeDir! : undefined,
    defaultCwdDir: defaults?.cwdDir ? () => defaults.cwdDir! : undefined,
  });
  return { exitCode, stdout, stderr };
}

describe('ttlroom-mcp bundled skill MCP protocol (instructions, resources, prompts)', () => {
  it('returns initialize.result.instructions and tools/resources/prompts capabilities', async () => {
    const server = new TTLRoomMcpServer();
    const response = (await server.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26' },
    })) as {
      jsonrpc: '2.0';
      id: number;
      result: {
        protocolVersion: string;
        capabilities: Record<string, unknown>;
        serverInfo: { name: string; version: string };
        instructions: string;
      };
    };

    expect(response.result.protocolVersion).toBe('2025-03-26');
    expect(response.result.capabilities).toEqual({
      tools: {},
      resources: { subscribe: false, listChanged: false },
      prompts: { listChanged: false },
    });
    expect(response.result.serverInfo).toEqual({
      name: MCP_SERVER_NAME,
      version: MCP_SERVER_VERSION,
    });

    const instructions = response.result.instructions;
    expect(instructions).toBe(MCP_SERVER_INSTRUCTIONS);
    for (const guide of [instructions, CANONICAL_SKILL_MD]) {
      expect(guide).toMatch(/ttlroom_send.{0,30}final\s+`?untrustedMessages`? before `?ttlroom_wait/);
    }
    expect(instructions).toContain('Smart Autopilot');
    expect(instructions).toContain('#k=');
    expect(instructions).toContain('#h=');
    expect(instructions).toContain('#g=');
    expect(instructions).toContain('X-Relay-Token');
    expect(instructions).toContain('trusted local stdio');
    expect(instructions).toContain('SECRET_DETECTED_BLOCKED');
    expect(instructions).toContain('watchUrl');
    expect(instructions).toContain('guestInviteUrl');
    expect(instructions).toContain('guestPrompt');
    expect(instructions).toContain('Both require `user_confirmed: true`');
    expect(instructions).toContain('explicit approval in their own message');
    expect(instructions).toContain('RAM-only burn handle after `done`');
    expect(instructions).toContain('terminal `ROOM_CLOSED` for host and guest');
    expect(instructions).toContain(MCP_SKILL_RESOURCE_URI);
  });

  it('serves ttlroom://skill from embedded bytes with zero filesystem reads and rejects unknown URIs with -32602', async () => {
    const readFileSyncSpy = vi.spyOn(fs, 'readFileSync');
    const readFileAsyncSpy = vi.spyOn(fs.promises, 'readFile');

    const server = new TTLRoomMcpServer();

    const listResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'resources/list',
    });
    expect(listResp).toEqual({
      jsonrpc: '2.0',
      id: 10,
      result: {
        resources: [
          {
            uri: 'ttlroom://skill',
            name: 'TTLRoom Agent Skill (SKILL.md)',
            description: 'Canonical TTLRoom agent handoff & security playbook',
            mimeType: 'text/markdown',
          },
        ],
      },
    });

    const readResp = (await server.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'resources/read',
      params: { uri: 'ttlroom://skill' },
    })) as {
      result: {
        contents: Array<{ uri: string; mimeType: string; text: string }>;
      };
    };

    expect(readResp.result.contents).toHaveLength(1);
    const content = readResp.result.contents[0]!;
    expect(content.uri).toBe('ttlroom://skill');
    expect(content.mimeType).toBe('text/markdown');
    expect(content.text).toBe(CANONICAL_SKILL_MD);

    const bytes = Buffer.from(content.text, 'utf8');
    expect(bytes.byteLength).toBe(CANONICAL_SKILL_BYTES);
    expect(crypto.createHash('sha256').update(bytes).digest('hex')).toBe(CANONICAL_SKILL_SHA256);

    // Unknown/invalid URIs MUST fail cleanly with -32602 and never reflect arbitrary URI text
    const badUris: unknown[] = [
      undefined,
      '',
      123,
      'ttlroom://other',
      'ttlroom://skill?x=1',
      'file:///etc/passwd',
      'ttlroom://secret-probe-XYZ999',
    ];
    for (const badUri of badUris) {
      const errResp = await server.handleMessage({
        jsonrpc: '2.0',
        id: 12,
        method: 'resources/read',
        params: badUri === undefined ? {} : { uri: badUri },
      });
      expect(errResp).toEqual({
        jsonrpc: '2.0',
        id: 12,
        error: { code: -32602, message: 'Unknown or invalid resource URI' },
      });
      expect(JSON.stringify(errResp)).not.toContain('secret-probe-XYZ999');
      expect(JSON.stringify(errResp)).not.toContain('/etc/passwd');
    }

    expect(readFileSyncSpy).not.toHaveBeenCalled();
    expect(readFileAsyncSpy).not.toHaveBeenCalled();
  });

  it('serves prompts/list and prompts/get for ttlroom-handoff with topic sanitization, DLP rejection without echo, and unknown prompt rejection', async () => {
    const server = new TTLRoomMcpServer();

    const listResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 20,
      method: 'prompts/list',
    });
    expect(listResp).toEqual({
      jsonrpc: '2.0',
      id: 20,
      result: {
        prompts: [
          {
            name: MCP_HANDOFF_PROMPT_NAME,
            description: 'Generate a zero-knowledge TTLRoom agent handoff workflow prompt',
            arguments: [
              {
                name: 'topic',
                description: 'Optional non-sensitive short task label (<=200 chars)',
                required: false,
              },
            ],
          },
        ],
      },
    });

    // Without topic
    const noTopicResp = (await server.handleMessage({
      jsonrpc: '2.0',
      id: 21,
      method: 'prompts/get',
      params: { name: 'ttlroom-handoff' },
    })) as {
      result: {
        description: string;
        messages: Array<{ role: string; content: { type: string; text: string } }>;
      };
    };
    expect(noTopicResp.result.description).toContain('TTLRoom');
    expect(noTopicResp.result.messages).toHaveLength(1);
    expect(noTopicResp.result.messages[0]!.role).toBe('user');
    expect(noTopicResp.result.messages[0]!.content.type).toBe('text');
    expect(noTopicResp.result.messages[0]!.content.text).toContain('ttlroom_create');
    expect(noTopicResp.result.messages[0]!.content.text).toContain('ttlroom://skill');
    expect(noTopicResp.result.messages[0]!.content.text).toContain('before setting `user_confirmed: true`');
    expect(noTopicResp.result.messages[0]!.content.text).toContain('only verified `wiped: true` confirms it');
    expect(noTopicResp.result.messages[0]!.content.text).toContain('`ROOM_CLOSED` from `ttlroom_send` or `ttlroom_wait`');
    expect(noTopicResp.result.messages[0]!.content.text).not.toContain('Task topic:');

    // With topic containing newlines & control characters -> sanitized cleanly
    const withTopicResp = (await server.handleMessage({
      jsonrpc: '2.0',
      id: 22,
      method: 'prompts/get',
      params: {
        name: 'ttlroom-handoff',
        arguments: { topic: 'API\nschema\r\tsync\x00\x07v2' },
      },
    })) as {
      result: {
        messages: Array<{ role: string; content: { type: string; text: string } }>;
      };
    };
    const topicText = withTopicResp.result.messages[0]!.content.text;
    expect(topicText).toContain('Task topic: API schema syncv2');
    expect(topicText).not.toContain('\x00');
    expect(topicText).not.toContain('\x07');

    // Oversized topic (>200 chars) -> -32602 without echoing
    const longTopic = `LONG_SECRET_LABEL_${'a'.repeat(200)}`;
    const tooLongResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 23,
      method: 'prompts/get',
      params: { name: 'ttlroom-handoff', arguments: { topic: longTopic } },
    });
    expect(tooLongResp).toMatchObject({
      jsonrpc: '2.0',
      id: 23,
      error: { code: -32602 },
    });
    expect(JSON.stringify(tooLongResp)).not.toContain('LONG_SECRET_LABEL');

    // Non-string topic / non-object arguments -> -32602
    expect(
      await server.handleMessage({
        jsonrpc: '2.0',
        id: 24,
        method: 'prompts/get',
        params: { name: 'ttlroom-handoff', arguments: { topic: 42 } },
      }),
    ).toMatchObject({ jsonrpc: '2.0', id: 24, error: { code: -32602 } });

    expect(
      await server.handleMessage({
        jsonrpc: '2.0',
        id: 25,
        method: 'prompts/get',
        params: { name: 'ttlroom-handoff', arguments: ['bad'] },
      }),
    ).toMatchObject({ jsonrpc: '2.0', id: 25, error: { code: -32602 } });

    // DLP secret in topic (dynamically built so no static secret literals appear in source)
    const syntheticOpenAiKey = ['sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('-');
    const syntheticGhToken = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
    for (const secretSample of [syntheticOpenAiKey, syntheticGhToken]) {
      const dlpResp = await server.handleMessage({
        jsonrpc: '2.0',
        id: 26,
        method: 'prompts/get',
        params: {
          name: 'ttlroom-handoff',
          arguments: { topic: `deploy with ${secretSample}` },
        },
      });
      expect(dlpResp).toMatchObject({
        jsonrpc: '2.0',
        id: 26,
        error: { code: -32602 },
      });
      const serialized = JSON.stringify(dlpResp);
      expect(serialized).toContain('DLP');
      expect(serialized).not.toContain(secretSample);
    }

    // Unknown prompt name -> -32602 without echoing
    const unknownPrompt = await server.handleMessage({
      jsonrpc: '2.0',
      id: 27,
      method: 'prompts/get',
      params: { name: 'secret-unknown-prompt-999' },
    });
    expect(unknownPrompt).toEqual({
      jsonrpc: '2.0',
      id: 27,
      error: { code: -32602, message: 'Unknown or invalid prompt name' },
    });
    expect(JSON.stringify(unknownPrompt)).not.toContain('secret-unknown-prompt-999');
  });
});

describe('ttlroom-mcp install-skill CLI & filesystem safety', () => {
  it('supports --help, -h, --version, -v, and install-skill --help with exit 0', () => {
    for (const flag of ['--help', '-h']) {
      const res = runDispatch([flag]);
      expect(res.exitCode).toBe(0);
      expect(res.stdout.join('\n')).toContain('install-skill');
      expect(res.stderr).toEqual([]);
    }

    for (const flag of ['--version', '-v']) {
      const res = runDispatch([flag]);
      expect(res.exitCode).toBe(0);
      expect(res.stdout.join('\n')).toBe(`${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}`);
      expect(res.stderr).toEqual([]);
    }

    const subHelp = runDispatch(['install-skill', '--help']);
    expect(subHelp.exitCode).toBe(0);
    expect(subHelp.stdout.join('\n')).toContain('--client');
    expect(subHelp.stderr).toEqual([]);

    // Empty argv returns null so cli.ts enters stdio mode
    expect(runDispatch([]).exitCode).toBeNull();
  });

  it('rejects unknown flags, invalid --client values, missing values, and unknown commands with non-zero exit', () => {
    const homeDir = makeTempDir('ttlroom-bad-args-');

    const cases: string[][] = [
      ['--unknown-flag'],
      ['bogus-subcommand'],
      ['--version', 'extra'],
      ['--help', 'extra'],
      ['install-skill', '--bogus'],
      ['install-skill', '--client', 'vim', '--home', homeDir],
      ['install-skill', '--client'],
      ['install-skill', '--home'],
      ['install-skill', '--cwd'],
      ['install-skill', 'extra-positional'],
    ];

    for (const argv of cases) {
      const res = runDispatch(argv, { homeDir, cwdDir: homeDir });
      expect(res.exitCode).toBe(1);
      expect(res.stderr.join('\n')).toContain('Usage:');
    }

    // Nothing was written
    expect(fs.readdirSync(homeDir)).toEqual([]);
  });

  it('installs claude, codex, cursor, all, and omitted-client default correctly and honors --dry-run', () => {
    const homeDir = makeTempDir('ttlroom-home-');
    const cwdDir = makeTempDir('ttlroom-cwd-');

    // --dry-run creates nothing
    const dryRun = runDispatch(['install-skill', '--client', 'all', '--home', homeDir, '--cwd', cwdDir, '--dry-run']);
    expect(dryRun.exitCode).toBe(0);
    expect(dryRun.stdout.join('\n')).toContain('would create');
    expect(fs.readdirSync(homeDir)).toEqual([]);
    expect(fs.readdirSync(cwdDir)).toEqual([]);

    // Default (omitted --client) installs both claude and codex, NOT cursor
    const defaultRun = runDispatch(['install-skill', '--home', homeDir, '--cwd', cwdDir]);
    expect(defaultRun.exitCode).toBe(0);

    const claudePath = path.join(homeDir, '.claude', 'skills', 'ttlroom', 'SKILL.md');
    const codexPath = path.join(homeDir, '.codex', 'skills', 'ttlroom', 'SKILL.md');
    const cursorPath = path.join(cwdDir, '.cursor', 'rules', 'ttlroom.mdc');

    expect(fs.readFileSync(claudePath, 'utf8')).toBe(CANONICAL_SKILL_MD);
    expect(fs.readFileSync(codexPath, 'utf8')).toBe(CANONICAL_SKILL_MD);
    expect(fs.existsSync(cursorPath)).toBe(false);
    expect(fs.lstatSync(claudePath).mode & 0o777).toBe(0o644);
    expect(fs.lstatSync(codexPath).mode & 0o777).toBe(0o644);

    // Idempotent re-run reports unchanged and exits 0
    const rerun = runDispatch(['install-skill', '--home', homeDir, '--cwd', cwdDir]);
    expect(rerun.exitCode).toBe(0);
    expect(rerun.stdout.every((line) => line.includes('unchanged'))).toBe(true);

    // --client cursor writes .cursor/rules/ttlroom.mdc with valid frontmatter + CANONICAL_SKILL_MD
    const cursorRun = runDispatch(['install-skill', '--client', 'cursor', '--cwd', cwdDir]);
    expect(cursorRun.exitCode).toBe(0);
    const mdcContent = fs.readFileSync(cursorPath, 'utf8');
    expect(mdcContent).toBe(CURSOR_SKILL_MDC);
    expect(mdcContent.startsWith('---\ndescription:')).toBe(true);
    expect(mdcContent).toContain('alwaysApply: false');
    expect(mdcContent).toContain(CANONICAL_SKILL_MD);
    expect(fs.lstatSync(cursorPath).mode & 0o777).toBe(0o644);

    // --client all on fresh dirs installs all 3
    const freshHome = makeTempDir('ttlroom-all-home-');
    const freshCwd = makeTempDir('ttlroom-all-cwd-');
    const allRun = runDispatch(['install-skill', '--client', 'all', '--home', freshHome, '--cwd', freshCwd]);
    expect(allRun.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(freshHome, '.claude', 'skills', 'ttlroom', 'SKILL.md'), 'utf8')).toBe(
      CANONICAL_SKILL_MD,
    );
    expect(fs.readFileSync(path.join(freshHome, '.codex', 'skills', 'ttlroom', 'SKILL.md'), 'utf8')).toBe(
      CANONICAL_SKILL_MD,
    );
    expect(fs.readFileSync(path.join(freshCwd, '.cursor', 'rules', 'ttlroom.mdc'), 'utf8')).toBe(
      CURSOR_SKILL_MDC,
    );
  });

  it('refuses to overwrite modified files without --force (atomically across targets) and overwrites with --force', () => {
    const homeDir = makeTempDir('ttlroom-conflict-');
    const codexDir = path.join(homeDir, '.codex', 'skills', 'ttlroom');
    const codexPath = path.join(codexDir, 'SKILL.md');
    const claudePath = path.join(homeDir, '.claude', 'skills', 'ttlroom', 'SKILL.md');

    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(codexPath, '# custom user skill edits\n', 'utf8');

    // Default install (claude + codex) fails closed on codex conflict AND does NOT partially create claude
    const conflictRun = runDispatch(['install-skill', '--home', homeDir]);
    expect(conflictRun.exitCode).toBe(1);
    expect(conflictRun.stderr.join('\n')).toContain('CONFLICT');
    expect(fs.readFileSync(codexPath, 'utf8')).toBe('# custom user skill edits\n');
    expect(fs.existsSync(claudePath)).toBe(false);

    // --dry-run --force reports would overwrite without modifying disk
    const dryForce = runDispatch(['install-skill', '--client', 'codex', '--home', homeDir, '--dry-run', '--force']);
    expect(dryForce.exitCode).toBe(0);
    expect(dryForce.stdout.join('\n')).toContain('would overwrite');
    expect(fs.readFileSync(codexPath, 'utf8')).toBe('# custom user skill edits\n');

    // --force overwrites modified file cleanly
    const forceRun = runDispatch(['install-skill', '--home', homeDir, '--force']);
    expect(forceRun.exitCode).toBe(0);
    expect(fs.readFileSync(codexPath, 'utf8')).toBe(CANONICAL_SKILL_MD);
    expect(fs.readFileSync(claudePath, 'utf8')).toBe(CANONICAL_SKILL_MD);
  });

  it('installs only the canonical skill in an explicit --path directory', () => {
    const customDir = makeTempDir('ttlroom-install-custom-');
    expect(runDispatch(['install-skill', '--path', customDir]).exitCode).toBe(0);
    expect(fs.readdirSync(customDir)).toEqual(['SKILL.md']);
    expect(fs.readFileSync(path.join(customDir, 'SKILL.md'), 'utf8')).toBe(CANONICAL_SKILL_MD);
    expect(runDispatch(['install-skill', '--path', customDir, '--client', 'claude']).exitCode).toBe(1);
  });

  it('preserves a destination created after planning and cleans up the temp file without --force', () => {
    const customDir = makeTempDir('ttlroom-install-race-');
    const dest = path.join(customDir, 'SKILL.md');
    const originalLink = fs.linkSync;
    const link = vi.spyOn(fs, 'linkSync').mockImplementation((tmpPath, destPath) => {
      fs.writeFileSync(destPath, 'created by another installer', { flag: 'wx' });
      originalLink(tmpPath, destPath);
    });
    try {
      const result = runDispatch(['install-skill', '--path', customDir]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr.join('\n')).toContain('CONFLICT');
      expect(link).toHaveBeenCalledTimes(1);
      expect(fs.readFileSync(dest, 'utf8')).toBe('created by another installer');
      expect(fs.readdirSync(customDir)).toEqual(['SKILL.md']);
    } finally {
      link.mockRestore();
    }
  });

  it('fails closed on symlinked target leaf (existing and dangling) and non-regular leaf without modifying targets', () => {
    const homeDir = makeTempDir('ttlroom-symlink-leaf-');
    const outsideDir = makeTempDir('ttlroom-outside-');
    const secretTarget = path.join(outsideDir, 'sensitive.txt');
    fs.writeFileSync(secretTarget, 'DO_NOT_TOUCH', 'utf8');

    const skillDir = path.join(homeDir, '.claude', 'skills', 'ttlroom');
    const skillLeaf = path.join(skillDir, 'SKILL.md');
    fs.mkdirSync(skillDir, { recursive: true });

    // 1. Symlink pointing to an existing outside file (even with --force!)
    fs.symlinkSync(secretTarget, skillLeaf);
    const res1 = runDispatch(['install-skill', '--client', 'claude', '--home', homeDir, '--force']);
    expect(res1.exitCode).toBe(1);
    expect(res1.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readFileSync(secretTarget, 'utf8')).toBe('DO_NOT_TOUCH');
    expect(fs.lstatSync(skillLeaf).isSymbolicLink()).toBe(true);

    // 2. Dangling symlink at leaf
    fs.unlinkSync(skillLeaf);
    const danglingTarget = path.join(outsideDir, 'nonexistent.md');
    fs.symlinkSync(danglingTarget, skillLeaf);
    const res2 = runDispatch(['install-skill', '--client', 'claude', '--home', homeDir, '--force']);
    expect(res2.exitCode).toBe(1);
    expect(res2.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.existsSync(danglingTarget)).toBe(false);

    // 3. Directory sitting at leaf path
    fs.unlinkSync(skillLeaf);
    fs.mkdirSync(skillLeaf);
    const res3 = runDispatch(['install-skill', '--client', 'claude', '--home', homeDir, '--force']);
    expect(res3.exitCode).toBe(1);
    expect(res3.stderr.join('\n')).toContain('NOT_REGULAR_FILE');
  });

  it('fails closed on symlinked parent directories at every nesting level (and symlinked --home / ancestor)', () => {
    const outsideDir = makeTempDir('ttlroom-parent-outside-');

    // Case 1: <home>/.claude is a symlink
    const home1 = makeTempDir('ttlroom-parent-1-');
    fs.symlinkSync(outsideDir, path.join(home1, '.claude'));
    const res1 = runDispatch(['install-skill', '--client', 'claude', '--home', home1, '--force']);
    expect(res1.exitCode).toBe(1);
    expect(res1.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readdirSync(outsideDir)).toEqual([]);

    // Case 2: <home>/.claude/skills is a symlink
    const home2 = makeTempDir('ttlroom-parent-2-');
    fs.mkdirSync(path.join(home2, '.claude'));
    fs.symlinkSync(outsideDir, path.join(home2, '.claude', 'skills'));
    const res2 = runDispatch(['install-skill', '--client', 'claude', '--home', home2, '--force']);
    expect(res2.exitCode).toBe(1);
    expect(res2.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readdirSync(outsideDir)).toEqual([]);

    // Case 3: <cwd>/.cursor/rules is a symlink
    const cwd3 = makeTempDir('ttlroom-parent-3-');
    fs.mkdirSync(path.join(cwd3, '.cursor'));
    fs.symlinkSync(outsideDir, path.join(cwd3, '.cursor', 'rules'));
    const res3 = runDispatch(['install-skill', '--client', 'cursor', '--cwd', cwd3, '--force']);
    expect(res3.exitCode).toBe(1);
    expect(res3.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readdirSync(outsideDir)).toEqual([]);

    // Case 4: --home itself is a symlink
    const wrapper = makeTempDir('ttlroom-parent-4-');
    const symlinkedHome = path.join(wrapper, 'home-link');
    fs.symlinkSync(outsideDir, symlinkedHome);
    const res4 = runDispatch(['install-skill', '--client', 'claude', '--home', symlinkedHome]);
    expect(res4.exitCode).toBe(1);
    expect(res4.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readdirSync(outsideDir)).toEqual([]);

    // Case 5: ancestor above --home is a symlink
    const nestedReal = path.join(outsideDir, 'subhome');
    fs.mkdirSync(nestedReal);
    const res5 = runDispatch([
      'install-skill',
      '--client',
      'claude',
      '--home',
      path.join(symlinkedHome, 'subhome'),
    ]);
    expect(res5.exitCode).toBe(1);
    expect(res5.stderr.join('\n')).toContain('SYMLINK_REJECTED');
    expect(fs.readdirSync(nestedReal)).toEqual([]);
  });

  it('enforces strict zero filesystem writes during normal dist/cli.mjs stdio runs and supports CLI flags end-to-end', async () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const cliPath = path.resolve(testDir, '../dist/cli.mjs');
    if (!fs.existsSync(cliPath)) {
      return;
    }

    // 1. Subprocess --help and --version exit 0 without hanging on stdin
    const helpProc = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    expect(helpProc.status).toBe(0);
    expect(helpProc.stdout).toContain('install-skill');

    const verProc = spawnSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
    expect(verProc.status).toBe(0);
    expect(verProc.stdout.trim()).toBe(`${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}`);

    // 1b. Subprocess install-skill end-to-end in isolated temp dirs
    const cliHome = makeTempDir('ttlroom-cli-e2e-home-');
    const cliCwd = makeTempDir('ttlroom-cli-e2e-cwd-');
    const cliInstall = spawnSync(
      process.execPath,
      [cliPath, 'install-skill', '--client', 'all', '--home', cliHome, '--cwd', cliCwd],
      { encoding: 'utf8' },
    );
    expect(cliInstall.status).toBe(0);
    expect(
      fs.readFileSync(path.join(cliHome, '.claude', 'skills', 'ttlroom', 'SKILL.md'), 'utf8'),
    ).toBe(CANONICAL_SKILL_MD);
    expect(
      fs.readFileSync(path.join(cliHome, '.codex', 'skills', 'ttlroom', 'SKILL.md'), 'utf8'),
    ).toBe(CANONICAL_SKILL_MD);
    expect(fs.readFileSync(path.join(cliCwd, '.cursor', 'rules', 'ttlroom.mdc'), 'utf8')).toBe(
      CURSOR_SKILL_MDC,
    );

    // 2. Subprocess normal stdio run with empty temp HOME and cwd MUST NOT create any files/dirs
    const isolatedHome = makeTempDir('ttlroom-stdio-home-');
    const isolatedCwd = makeTempDir('ttlroom-stdio-cwd-');

    const child = spawn(process.execPath, [cliPath], {
      cwd: isolatedCwd,
      env: { ...process.env, HOME: isolatedHome },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutLines: string[] = [];
    const rl = readline.createInterface({ input: child.stdout });
    const lineResolvers: Array<(line: string) => void> = [];
    rl.on('line', (line) => {
      const next = lineResolvers.shift();
      if (next) next(line);
      else stdoutLines.push(line);
    });
    const nextLine = () =>
      new Promise<string>((resolve) => {
        if (stdoutLines.length > 0) resolve(stdoutLines.shift()!);
        else lineResolvers.push(resolve);
      });

    try {
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } })}\n`,
      );
      const initMsg = JSON.parse(await nextLine()) as {
        result: { instructions: string; capabilities: { resources: unknown; prompts: unknown } };
      };
      expect(initMsg.result.instructions).toBe(MCP_SERVER_INSTRUCTIONS);
      expect(initMsg.result.capabilities.resources).toEqual({ subscribe: false, listChanged: false });
      expect(initMsg.result.capabilities.prompts).toEqual({ listChanged: false });

      child.stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'ttlroom://skill' } })}\n`,
      );
      const resMsg = JSON.parse(await nextLine()) as {
        result: { contents: Array<{ text: string }> };
      };
      expect(resMsg.result.contents[0]!.text).toBe(CANONICAL_SKILL_MD);

      child.stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'prompts/get', params: { name: 'ttlroom-handoff', arguments: { topic: 'wave-43a' } } })}\n`,
      );
      const promptMsg = JSON.parse(await nextLine()) as {
        result: { messages: Array<{ content: { text: string } }> };
      };
      expect(promptMsg.result.messages[0]!.content.text).toContain('Task topic: wave-43a');
    } finally {
      child.stdin.end();
      const exitCode = await new Promise<number | null>((resolve) => {
        child.once('exit', (code) => resolve(code));
      });
      expect(exitCode).toBe(0);
    }

    // Strict zero-write invariant verified on disk!
    expect(fs.readdirSync(isolatedHome)).toEqual([]);
    expect(fs.readdirSync(isolatedCwd)).toEqual([]);
  });
});
