import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import metadata from '../package.json';
import { CANONICAL_SKILL_MD, CURSOR_SKILL_MDC, CURSOR_SKILL_MDC_FRONTMATTER } from './skill.js';

const { name: MCP_SERVER_NAME, version: MCP_SERVER_VERSION } = metadata;

export type InstallSkillClient = 'claude' | 'codex' | 'cursor';
export type InstallSkillClientOption = InstallSkillClient;

export interface InstallSkillOptions {
  clients: readonly InstallSkillClient[];
  homeDir: string;
  cwdDir: string;
  customDir?: string;
  dryRun: boolean;
  force: boolean;
}

export type InstallSkillAction = 'create' | 'overwrite' | 'unchanged';

export interface InstallSkillTargetResult {
  client: InstallSkillClient;
  targetPath: string;
  action: InstallSkillAction;
  written: boolean;
}

export interface InstallSkillRunResult {
  dryRun: boolean;
  results: InstallSkillTargetResult[];
}

export type InstallSkillErrorCode =
  | 'INVALID_ARGS'
  | 'INVALID_PATH'
  | 'SYMLINK_REJECTED'
  | 'NOT_DIRECTORY'
  | 'NOT_REGULAR_FILE'
  | 'CONFLICT'
  | 'IO_ERROR';

export class InstallSkillError extends Error {
  readonly code: InstallSkillErrorCode;

  constructor(code: InstallSkillErrorCode, message: string) {
    super(message);
    this.name = 'InstallSkillError';
    this.code = code;
  }
}

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
  defaultHomeDir?: () => string;
  defaultCwdDir?: () => string;
}

const VALID_CLIENT_OPTIONS = new Set<InstallSkillClientOption>([
  'claude',
  'codex',
  'cursor',
]);

const UNSAFE_PATH_CHARS_RE = /[\x00-\x1f\x7f]/;

const DARWIN_CANONICAL_ROOT_LINKS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  '/var': Object.freeze(['private/var', '/private/var']),
  '/tmp': Object.freeze(['private/tmp', '/private/tmp']),
  '/etc': Object.freeze(['private/etc', '/private/etc']),
});

interface TargetSpec {
  readonly client: InstallSkillClient;
  readonly baseKind: 'home' | 'cwd';
  readonly relDirs: readonly string[];
  readonly leafName: string;
  readonly content: string;
}

const TARGET_SPECS: Readonly<Record<InstallSkillClient, TargetSpec>> = Object.freeze({
  claude: Object.freeze({
    client: 'claude',
    baseKind: 'home',
    relDirs: Object.freeze(['.claude', 'skills', 'ttlroom']),
    leafName: 'SKILL.md',
    content: CANONICAL_SKILL_MD,
  }),
  codex: Object.freeze({
    client: 'codex',
    baseKind: 'home',
    relDirs: Object.freeze(['.codex', 'skills', 'ttlroom']),
    leafName: 'SKILL.md',
    content: CANONICAL_SKILL_MD,
  }),
  cursor: Object.freeze({
    client: 'cursor',
    baseKind: 'cwd',
    relDirs: Object.freeze(['.cursor', 'rules']),
    leafName: 'ttlroom.mdc',
    content: CURSOR_SKILL_MDC,
  }),
});

export function getMainHelpText(): string {
  return [
    `${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}`,
    '',
    'Zero-knowledge ephemeral E2EE MCP stdio server for TTLRoom (https://ttlroom.dev).',
    '',
    'Usage:',
    '  ttlroom-mcp                                Start MCP stdio server (zero disk writes)',
    '  ttlroom-mcp up | status | doctor [--profile default]',
    '  ttlroom-mcp service install|status|uninstall [--profile default]',
    '  ttlroom-mcp service uninstall --stop       Stop the service and discard its in-memory rooms',
    '  ttlroom-mcp bridge --managed [--profile default]',
    '  ttlroom-mcp public-host --help',
    '  ttlroom-mcp contacts --help',
    '  ttlroom-mcp watch | contacts | public-host | import-invite | export-invite',
    '  ttlroom-mcp install-skill [options]        Install the canonical TTLRoom Agent Skill',
    '  ttlroom-mcp --help | -h                    Show this help message',
    '  ttlroom-mcp --version | -v                 Show package version',
    '',
    'install-skill options:',
    '  --client <claude|codex|cursor>             Target client (required)',
    '  --home <dir>                               Override user home directory',
    '  --cwd <dir>                                Override workspace directory (for cursor)',
    '  --dry-run                                  Preview planned paths/actions without writing',
    'Use only directory trees you exclusively control; parent paths must remain stable during installation.',
  ].join('\n');
}

export function getInstallSkillUsageText(): string {
  return [
    'Usage: ttlroom-mcp install-skill --client claude|codex|cursor [--home <dir>] [--cwd <dir>] [--dry-run]',
    '',
    'Options:',
    '  --client <claude|codex|cursor>  Target client (required)',
    '  --home <dir>                        Base directory for claude/codex user skills',
    '  --cwd <dir>                         Base directory for cursor workspace rule (.cursor/rules/ttlroom.mdc)',
    '  --dry-run                           Show planned actions without creating or writing files',
    '  -h, --help                          Show this help message',
    'Use only directory trees you exclusively control; parent paths must remain stable during installation.',
  ].join('\n');
}

export function getVersionText(): string {
  return `${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}`;
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

function assertCleanPathString(rawPath: string, label: string): string {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new InstallSkillError('INVALID_PATH', `${label} directory must be a non-empty path.`);
  }
  if (UNSAFE_PATH_CHARS_RE.test(rawPath)) {
    throw new InstallSkillError(
      'INVALID_PATH',
      `${label} directory contains invalid control characters.`,
    );
  }
  return path.resolve(rawPath);
}

export function isAllowedDarwinSystemSymlink(candidatePath: string, resolvedBase: string): boolean {
  if (process.platform !== 'darwin' || candidatePath === resolvedBase) {
    return false;
  }
  const allowedTargets = DARWIN_CANONICAL_ROOT_LINKS[candidatePath];
  if (!allowedTargets) {
    return false;
  }
  try {
    const linkTarget = fs.readlinkSync(candidatePath);
    return allowedTargets.includes(linkTarget);
  } catch {
    return false;
  }
}

/**
 * Walks every path component from filesystem root down to `resolvedBase` using `lstatSync`.
 * Rejects any symlink (except macOS's own `/var`, `/tmp`, `/etc` root aliases when they are
 * strict ancestors, never the target base itself) and verifies every component is a directory.
 */
function validateBaseDirectory(rawBaseDir: string, label: string): string {
  const resolvedBase = assertCleanPathString(rawBaseDir, label);
  const parsed = path.parse(resolvedBase);
  const root = parsed.root;
  const relFromRoot = resolvedBase.slice(root.length);
  const segments = relFromRoot.split(path.sep).filter((segment) => segment.length > 0);

  let current = root;
  const rootStat = lstatOrNull(current);
  if (!rootStat || !rootStat.isDirectory()) {
    throw new InstallSkillError('NOT_DIRECTORY', `Filesystem root is not accessible: ${current}`);
  }

  for (const segment of segments) {
    current = path.join(current, segment);
    const stat = lstatOrNull(current);
    if (!stat) {
      throw new InstallSkillError(
        'INVALID_PATH',
        `${label} directory does not exist: ${resolvedBase}`,
      );
    }
    if (stat.isSymbolicLink()) {
      if (isAllowedDarwinSystemSymlink(current, resolvedBase)) {
        continue;
      }
      throw new InstallSkillError(
        'SYMLINK_REJECTED',
        `Refusing to traverse symlink in ${label} path: ${current}`,
      );
    }
    if (!stat.isDirectory()) {
      throw new InstallSkillError(
        'NOT_DIRECTORY',
        `Path component in ${label} is not a directory: ${current}`,
      );
    }
  }

  return resolvedBase;
}

function lstatOrNull(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function noFollowFlag(): number {
  const flag = fs.constants.O_NOFOLLOW;
  if (!flag && process.platform !== 'win32') {
    throw new InstallSkillError('IO_ERROR', 'Skill installation requires O_NOFOLLOW on POSIX.');
  }
  return flag ?? 0;
}

function readExistingRegularFileExact(targetPath: string): Buffer | null {
  const openFlags = fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | noFollowFlag();
  let fd: number;
  try {
    fd = fs.openSync(targetPath, openFlags);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === 'ELOOP') {
      throw new InstallSkillError(
        'SYMLINK_REJECTED',
        `Refusing to follow symlink at target file: ${targetPath}`,
      );
    }
    throw new InstallSkillError('IO_ERROR', `Failed to open existing file: ${targetPath}`);
  }

  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile() || fstat.nlink !== 1 || fstat.uid !== process.getuid?.()) {
      throw new InstallSkillError(
        'NOT_REGULAR_FILE',
        `Target path is not a regular file: ${targetPath}`,
      );
    }
    if (fstat.size > 65536) {
      return null;
    }
    const buf = Buffer.allocUnsafe(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const bytesRead = fs.readSync(fd, buf, offset, fstat.size - offset, offset);
      if (bytesRead === 0) {
        break;
      }
      offset += bytesRead;
    }
    return offset === fstat.size ? buf : null;
  } finally {
    fs.closeSync(fd);
  }
}

const official = new Set([
  '5f97465e38631a99dfd53f38e1af50a7c51b2cc6917ed254804ba7e01f2c88b0', // 0.4.0
  '7b5529adff339da30f431784bd6e0ab5746fd8eea921e728c2ea3261ff19dec5', // 0.5.0
  'b09d6efa0a94e9a5867bf5ceb360cc609f0fb9072a8dc60e3112084f4a47c882', // 0.6.0 dogfood
  'cc2f883733e6d79debdc5f91b5f562cd7617eb456a92c0186908c1b256cb93ab', // 0.6.0 g1
]);

export function priorOfficial(bytes: Buffer, cursor = false) {
  const prefix = Buffer.from(CURSOR_SKILL_MDC_FRONTMATTER);
  if (cursor && !bytes.subarray(0, prefix.length).equals(prefix)) return false;
  return official.has(crypto.createHash('sha256').update(cursor ? bytes.subarray(prefix.length) : bytes).digest('hex'));
}

interface PlannedTarget {
  readonly previous?: Buffer;
  readonly parentDir: string;
  readonly targetPath: string;
  readonly expectedBuf: Buffer;
  readonly action: InstallSkillAction;
}

function planSingleTarget(
  spec: TargetSpec,
  validatedBaseDir: string,
): PlannedTarget {
  const expectedBuf = Buffer.from(spec.content, 'utf8');
  let current = validatedBaseDir;
  let allParentsExist = true;

  for (const segment of spec.relDirs) {
    current = path.join(current, segment);
    const stat = lstatOrNull(current);
    if (!stat) {
      allParentsExist = false;
      break;
    }
    if (stat.isSymbolicLink()) {
      throw new InstallSkillError(
        'SYMLINK_REJECTED',
        `Refusing to traverse symlinked parent directory: ${current}`,
      );
    }
    if (!stat.isDirectory()) {
      throw new InstallSkillError(
        'NOT_DIRECTORY',
        `Expected directory at parent path: ${current}`,
      );
    }
  }

  const parentDir = path.join(validatedBaseDir, ...spec.relDirs);
  const targetPath = path.join(parentDir, spec.leafName);

  if (!allParentsExist) {
    return {
      parentDir,
      targetPath,
      expectedBuf,
      action: 'create',
    };
  }

  const leafStat = lstatOrNull(targetPath);
  if (!leafStat) {
    return {
      parentDir,
      targetPath,
      expectedBuf,
      action: 'create',
    };
  }

  if (leafStat.isSymbolicLink()) {
    throw new InstallSkillError(
      'SYMLINK_REJECTED',
      `Refusing to follow symlink at target file: ${targetPath}`,
    );
  }
  if (!leafStat.isFile()) {
    throw new InstallSkillError(
      'NOT_REGULAR_FILE',
      `Target path exists and is not a regular file: ${targetPath}`,
    );
  }

  const existingBuf = readExistingRegularFileExact(targetPath);
  if (existingBuf !== null && Buffer.compare(existingBuf, expectedBuf) === 0) {
    return {
      parentDir,
      targetPath,
      expectedBuf,
      action: 'unchanged',
    };
  }

  if (!existingBuf || !priorOfficial(existingBuf, spec.client === 'cursor')) {
    throw new InstallSkillError(
      'CONFLICT',
      `Target file already exists with different content: ${targetPath}`,
    );
  }

  return {
    parentDir,
    targetPath,
    expectedBuf,
    action: 'overwrite',
    previous: existingBuf,
  };
}

function ensureSafeParentDirectories(validatedBaseDir: string, relDirs: readonly string[]): void {
  const baseStat = lstatOrNull(validatedBaseDir);
  if (!baseStat || baseStat.isSymbolicLink() || !baseStat.isDirectory()) {
    throw new InstallSkillError(
      'SYMLINK_REJECTED',
      `Base directory validation failed before write: ${validatedBaseDir}`,
    );
  }

  let current = validatedBaseDir;
  for (const segment of relDirs) {
    current = path.join(current, segment);
    let stat = lstatOrNull(current);
    if (!stat) {
      try {
        fs.mkdirSync(current, { mode: 0o700 });
      } catch (err) {
        if (getErrnoCode(err) !== 'EEXIST') {
          throw new InstallSkillError('IO_ERROR', `Failed to create directory: ${current}`);
        }
      }
      stat = lstatOrNull(current);
    }

    if (!stat) {
      throw new InstallSkillError('IO_ERROR', `Directory vanished after creation: ${current}`);
    }
    if (stat.isSymbolicLink()) {
      throw new InstallSkillError(
        'SYMLINK_REJECTED',
        `Refusing to traverse symlinked parent directory: ${current}`,
      );
    }
    if (!stat.isDirectory()) {
      throw new InstallSkillError(
        'NOT_DIRECTORY',
        `Expected directory at parent path: ${current}`,
      );
    }
  }
}

function atomicWriteRegularFile(
  parentDir: string,
  targetPath: string,
  contentBuf: Buffer,
  previous?: Buffer,
): void {
  const leafName = path.basename(targetPath);
  const tmpName = `.${leafName}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`;
  const tmpPath = path.join(parentDir, tmpName);
  const createFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    noFollowFlag();

  let fd: number | null = null;
  let tmpCreated = false;
  try {
    fd = fs.openSync(tmpPath, createFlags, 0o600);
    tmpCreated = true;

    let written = 0;
    while (written < contentBuf.byteLength) {
      const n = fs.writeSync(fd, contentBuf, written, contentBuf.byteLength - written);
      if (n <= 0) {
        throw new InstallSkillError('IO_ERROR', `Short write while writing temp file: ${tmpPath}`);
      }
      written += n;
    }

    fs.fchmodSync(fd, 0o600);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    validateBaseDirectory(parentDir, 'skill');
    if (!previous) {
      try {
        fs.linkSync(tmpPath, targetPath);
      } catch (err) {
        if (getErrnoCode(err) === 'EEXIST') {
          throw new InstallSkillError('CONFLICT', `Target appeared during installation: ${targetPath}`);
        }
        throw err;
      }
      fs.unlinkSync(tmpPath);
      tmpCreated = false;
      return;
    }

    // Re-verify target leaf before the explicitly authorized atomic replacement.
    const leafStat = lstatOrNull(targetPath);
    if (leafStat) {
      if (leafStat.isSymbolicLink()) {
        throw new InstallSkillError(
          'SYMLINK_REJECTED',
          `Refusing to replace symlink at target file: ${targetPath}`,
        );
      }
      if (!leafStat.isFile()) {
        throw new InstallSkillError(
          'NOT_REGULAR_FILE',
          `Target path is not a regular file: ${targetPath}`,
        );
      }
    }

    if (!leafStat || !readExistingRegularFileExact(targetPath)?.equals(previous)) {
      throw new InstallSkillError('CONFLICT', 'Skill changed during installation. Original preserved.');
    }
    fs.renameSync(tmpPath, targetPath);
    tmpCreated = false;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error on failure path
      }
    }
    if (tmpCreated) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error on failure path
      }
    }
  }
}

/**
 * Only use directory trees the invoking user exclusively controls. Path-based
 * checks do not pin ancestors against concurrent directory changes.
 */
export function installSkill(options: InstallSkillOptions): InstallSkillRunResult {
  noFollowFlag();
  const client = options.clients[0];
  if (options.clients.length !== 1 || !client || !VALID_CLIENT_OPTIONS.has(client) || options.customDir !== undefined || options.force) {
    throw new InstallSkillError('INVALID_ARGS', 'Choose one client with --client claude, codex or cursor.');
  }
  const spec = TARGET_SPECS[client];
  const base = spec.baseKind === 'home' ? validateBaseDirectory(options.homeDir, '--home')
    : validateBaseDirectory(options.cwdDir, '--cwd');
  const item = planSingleTarget(spec, base);
  const written = !options.dryRun && item.action !== 'unchanged';
  if (written) {
    validateBaseDirectory(base, 'skill');
    ensureSafeParentDirectories(base, spec.relDirs);
    atomicWriteRegularFile(item.parentDir, item.targetPath, item.expectedBuf, item.previous);
  }
  return { dryRun: options.dryRun, results: [{ client, targetPath: item.targetPath, action: item.action, written }] };
}

export function resolveClientsFromOption(
  clientOption: InstallSkillClientOption | undefined,
): readonly InstallSkillClient[] {
  if (!clientOption || !VALID_CLIENT_OPTIONS.has(clientOption)) {
    throw new InstallSkillError('INVALID_ARGS', 'Choose one client with --client claude, codex or cursor.');
  }
  return Object.freeze([clientOption]);
}

export type ParsedInstallSkillArgs =
  | { kind: 'help' }
  | { kind: 'run'; options: InstallSkillOptions };

export function parseInstallSkillArgs(
  args: readonly string[],
  defaults: { homeDir: string; cwdDir: string },
): ParsedInstallSkillArgs {
  let clientOpt: InstallSkillClientOption | undefined;
  let homeDir = defaults.homeDir;
  let cwdDir = defaults.cwdDir;
  let dryRun = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;

    if (arg === '--help' || arg === '-h') {
      return { kind: 'help' };
    }
    if (arg === '--dry-run') {
      dryRun = true;
      continue;
    }
    if (arg === '--client' || arg.startsWith('--client=')) {
      const value =
        arg === '--client'
          ? (i + 1 < args.length ? args[++i] : undefined)
          : arg.slice('--client='.length);
      if (clientOpt || !value || !VALID_CLIENT_OPTIONS.has(value as InstallSkillClientOption)) {
        throw new InstallSkillError(
          'INVALID_ARGS',
          `Invalid --client value "${value ?? ''}". Expected one of: claude, codex, cursor.`,
        );
      }
      clientOpt = value as InstallSkillClientOption;
      continue;
    }

    if (arg === '--home' || arg.startsWith('--home=')) {
      const value =
        arg === '--home'
          ? i + 1 < args.length && !args[i + 1]!.startsWith('-')
            ? args[++i]
            : undefined
          : arg.slice('--home='.length);
      if (!value) {
        throw new InstallSkillError('INVALID_ARGS', 'Flag --home requires a directory path.');
      }
      homeDir = value;
      continue;
    }

    if (arg === '--cwd' || arg.startsWith('--cwd=')) {
      const value =
        arg === '--cwd'
          ? i + 1 < args.length && !args[i + 1]!.startsWith('-')
            ? args[++i]
            : undefined
          : arg.slice('--cwd='.length);
      if (!value) {
        throw new InstallSkillError('INVALID_ARGS', 'Flag --cwd requires a directory path.');
      }
      cwdDir = value;
      continue;
    }

    throw new InstallSkillError('INVALID_ARGS', `Unknown flag or argument: ${arg}`);
  }

  return {
    kind: 'run',
    options: {
      clients: resolveClientsFromOption(clientOpt),
      homeDir,
      cwdDir,
      dryRun,
      force: false,
    },
  };
}

/**
 * Dispatches non-stdio CLI arguments (`--help`, `--version`, `install-skill`, or invalid args).
 * Returns `null` when `argv` is empty so `cli.ts` proceeds to start the zero-write stdio server.
 * Otherwise returns a process exit code (`0` on success, `1` on error).
 */
export function dispatchCliArgs(argv: readonly string[], io: CliIo): number | null {
  if (argv.length === 0) {
    return null;
  }

  const [first, ...rest] = argv;

  if (first === '--help' || first === '-h') {
    if (rest.length > 0) {
      io.stderr(`Unexpected arguments after ${first}: ${rest.join(' ')}`);
      io.stderr('');
      io.stderr(getMainHelpText());
      return 1;
    }
    io.stdout(getMainHelpText());
    return 0;
  }

  if (first === '--version' || first === '-v') {
    if (rest.length > 0) {
      io.stderr(`Unexpected arguments after ${first}: ${rest.join(' ')}`);
      io.stderr('');
      io.stderr(getMainHelpText());
      return 1;
    }
    io.stdout(getVersionText());
    return 0;
  }

  if (first === 'install-skill') {
    try {
      const parsed = parseInstallSkillArgs(rest, {
        homeDir: (io.defaultHomeDir ?? os.homedir)(),
        cwdDir: (io.defaultCwdDir ?? process.cwd)(),
      });

      if (parsed.kind === 'help') {
        io.stdout(getInstallSkillUsageText());
        return 0;
      }

      const run = installSkill(parsed.options);
      for (const item of run.results) {
        const verb = run.dryRun
          ? item.action === 'unchanged'
            ? 'unchanged (dry-run)'
            : `would ${item.action}`
          : item.action === 'create'
            ? 'installed'
            : item.action === 'overwrite'
              ? 'overwritten'
              : 'unchanged';
        io.stdout(`[ttlroom-mcp] ${item.client}: ${verb} -> ${item.targetPath}`);
      }
      return 0;
    } catch (err) {
      if (err instanceof InstallSkillError) {
        io.stderr(`[ttlroom-mcp] error (${err.code}): ${err.message}`);
        if (err.code === 'INVALID_ARGS') {
          io.stderr('');
          io.stderr(getInstallSkillUsageText());
        }
        return 1;
      }
      io.stderr('[ttlroom-mcp] error: Unexpected filesystem error during install-skill.');
      return 1;
    }
  }

  io.stderr(`[ttlroom-mcp] error: Unknown command or flag "${first}".`);
  io.stderr('');
  io.stderr(getMainHelpText());
  return 1;
}
