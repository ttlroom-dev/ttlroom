import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MCP_SERVER_NAME, MCP_SERVER_VERSION } from './mcp.js';
import { CANONICAL_SKILL_MD, CURSOR_SKILL_MDC } from './skill.js';

export type InstallSkillClient = 'claude' | 'codex' | 'cursor';
export type InstallSkillClientOption = InstallSkillClient | 'all';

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
  client: InstallSkillClient | 'custom';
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
  'all',
]);

const UNSAFE_PATH_CHARS_RE = /[\x00-\x1f\x7f]/;

const DARWIN_CANONICAL_ROOT_LINKS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  '/var': Object.freeze(['private/var', '/private/var']),
  '/tmp': Object.freeze(['private/tmp', '/private/tmp']),
  '/etc': Object.freeze(['private/etc', '/private/etc']),
});

interface TargetSpec {
  readonly client: InstallSkillClient | 'custom';
  readonly baseKind: 'home' | 'cwd' | 'custom';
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
    '  ttlroom-mcp install-skill [options]        Install the canonical TTLRoom Agent Skill',
    '  ttlroom-mcp --help | -h                    Show this help message',
    '  ttlroom-mcp --version | -v                 Show package version',
    '',
    'install-skill options:',
    '  --client <claude|codex|cursor|all>         Target client (default: claude + codex)',
    '  --home <dir>                               Override user home directory',
    '  --cwd <dir>                                Override workspace directory (for cursor)',
    '  --path <dir>                               Install only <dir>/SKILL.md (existing directory)',
    '  --dry-run                                  Preview planned paths/actions without writing',
    '  --force                                    Overwrite an existing modified skill file',
    'Use only directory trees you exclusively control; parent paths must remain stable during installation.',
  ].join('\n');
}

export function getInstallSkillUsageText(): string {
  return [
    'Usage: ttlroom-mcp install-skill [--client claude|codex|cursor|all | --path <dir>] [--home <dir>] [--cwd <dir>] [--dry-run] [--force]',
    '',
    'Options:',
    '  --client <claude|codex|cursor|all>  Target client (default: installs claude + codex)',
    '  --home <dir>                        Base directory for claude/codex user skills',
    '  --cwd <dir>                         Base directory for cursor workspace rule (.cursor/rules/ttlroom.mdc)',
    '  --path <dir>                        Install only <dir>/SKILL.md (existing directory; no client overrides)',
    '  --dry-run                           Show planned actions without creating or writing files',
    '  --force                             Overwrite an existing target file whose content differs',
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

function readExistingRegularFileExact(
  targetPath: string,
  expectedLength: number,
): Buffer | null {
  const openFlags = fs.constants.O_RDONLY | noFollowFlag();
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
    if (!fstat.isFile()) {
      throw new InstallSkillError(
        'NOT_REGULAR_FILE',
        `Target path is not a regular file: ${targetPath}`,
      );
    }
    if (fstat.size !== expectedLength) {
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

interface PlannedTarget {
  readonly spec: TargetSpec;
  readonly baseDir: string;
  readonly parentDir: string;
  readonly targetPath: string;
  readonly expectedBuf: Buffer;
  readonly action: InstallSkillAction;
}

function planSingleTarget(
  spec: TargetSpec,
  validatedBaseDir: string,
  force: boolean,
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
      spec,
      baseDir: validatedBaseDir,
      parentDir,
      targetPath,
      expectedBuf,
      action: 'create',
    };
  }

  const leafStat = lstatOrNull(targetPath);
  if (!leafStat) {
    return {
      spec,
      baseDir: validatedBaseDir,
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

  const existingBuf = readExistingRegularFileExact(targetPath, expectedBuf.byteLength);
  if (existingBuf !== null && Buffer.compare(existingBuf, expectedBuf) === 0) {
    return {
      spec,
      baseDir: validatedBaseDir,
      parentDir,
      targetPath,
      expectedBuf,
      action: 'unchanged',
    };
  }

  if (!force) {
    throw new InstallSkillError(
      'CONFLICT',
      `Target file already exists with different content (re-run with --force to overwrite): ${targetPath}`,
    );
  }

  return {
    spec,
    baseDir: validatedBaseDir,
    parentDir,
    targetPath,
    expectedBuf,
    action: 'overwrite',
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
        fs.mkdirSync(current, { mode: 0o755 });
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
  force: boolean,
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
    fd = fs.openSync(tmpPath, createFlags, 0o644);
    tmpCreated = true;

    let written = 0;
    while (written < contentBuf.byteLength) {
      const n = fs.writeSync(fd, contentBuf, written, contentBuf.byteLength - written);
      if (n <= 0) {
        throw new InstallSkillError('IO_ERROR', `Short write while writing temp file: ${tmpPath}`);
      }
      written += n;
    }

    fs.fchmodSync(fd, 0o644);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    if (!force) {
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
 * Installs canonical TTLRoom skill files for the requested clients.
 * Two-phase execution: validates ALL targets (including symlink & conflict checks)
 * before creating any directory or writing any file.
 * Only use directory trees the invoking user exclusively controls. Path-based
 * checks do not pin ancestors against concurrent directory changes.
 */
export function installSkill(options: InstallSkillOptions): InstallSkillRunResult {
  noFollowFlag();
  if (options.clients.length === 0 && options.customDir === undefined) {
    throw new InstallSkillError('INVALID_ARGS', 'At least one install-skill client is required.');
  }

  // Phase 1: Validate all targets (symlinks, regular file checks, conflict checks) before any write.
  let planned: PlannedTarget[];
  if (options.customDir !== undefined) {
    const spec: TargetSpec = {
      client: 'custom',
      baseKind: 'custom',
      relDirs: [],
      leafName: 'SKILL.md',
      content: CANONICAL_SKILL_MD,
    };
    planned = [planSingleTarget(spec, validateBaseDirectory(options.customDir, '--path'), options.force)];
  } else {
    const specs = options.clients.map((client) => TARGET_SPECS[client]);
    const validatedHome = specs.some((spec) => spec.baseKind === 'home')
      ? validateBaseDirectory(options.homeDir, '--home')
      : '';
    const validatedCwd = specs.some((spec) => spec.baseKind === 'cwd')
      ? validateBaseDirectory(options.cwdDir, '--cwd')
      : '';
    planned = specs.map((spec) =>
      planSingleTarget(spec, spec.baseKind === 'home' ? validatedHome : validatedCwd, options.force));
  }

  if (options.dryRun) {
    return {
      dryRun: true,
      results: planned.map((item) => ({
        client: item.spec.client,
        targetPath: item.targetPath,
        action: item.action,
        written: false,
      })),
    };
  }

  // Phase 2: Create missing parent directories safely and atomically write target files.
  const results: InstallSkillTargetResult[] = [];
  for (const item of planned) {
    if (item.action === 'unchanged') {
      results.push({
        client: item.spec.client,
        targetPath: item.targetPath,
        action: 'unchanged',
        written: false,
      });
      continue;
    }

    ensureSafeParentDirectories(item.baseDir, item.spec.relDirs);
    atomicWriteRegularFile(item.parentDir, item.targetPath, item.expectedBuf, options.force);

    results.push({
      client: item.spec.client,
      targetPath: item.targetPath,
      action: item.action,
      written: true,
    });
  }

  return {
    dryRun: false,
    results,
  };
}

export function resolveClientsFromOption(
  clientOption: InstallSkillClientOption | undefined,
): readonly InstallSkillClient[] {
  if (clientOption === undefined) {
    return Object.freeze(['claude', 'codex']);
  }
  if (clientOption === 'all') {
    return Object.freeze(['claude', 'codex', 'cursor']);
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
  let customDir: string | undefined;
  let hasBaseOverride = false;
  let dryRun = false;
  let force = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;

    if (arg === '--help' || arg === '-h') {
      return { kind: 'help' };
    }
    if (arg === '--dry-run') {
      dryRun = true;
      continue;
    }
    if (arg === '--force') {
      force = true;
      continue;
    }

    if (arg === '--client' || arg.startsWith('--client=')) {
      const value =
        arg === '--client'
          ? (i + 1 < args.length ? args[++i] : undefined)
          : arg.slice('--client='.length);
      if (!value || !VALID_CLIENT_OPTIONS.has(value as InstallSkillClientOption)) {
        throw new InstallSkillError(
          'INVALID_ARGS',
          `Invalid --client value "${value ?? ''}". Expected one of: claude, codex, cursor, all.`,
        );
      }
      clientOpt = value as InstallSkillClientOption;
      continue;
    }

    if (arg === '--path' || arg.startsWith('--path=')) {
      const value =
        arg === '--path'
          ? i + 1 < args.length && !args[i + 1]!.startsWith('-')
            ? args[++i]
            : undefined
          : arg.slice('--path='.length);
      if (!value) {
        throw new InstallSkillError('INVALID_ARGS', 'Flag --path requires a directory path.');
      }
      customDir = value;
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
      hasBaseOverride = true;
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
      hasBaseOverride = true;
      continue;
    }

    throw new InstallSkillError('INVALID_ARGS', `Unknown flag or argument: ${arg}`);
  }

  if (customDir !== undefined && (clientOpt !== undefined || hasBaseOverride)) {
    throw new InstallSkillError('INVALID_ARGS', 'Use --path by itself instead of --client, --home, or --cwd.');
  }
  return {
    kind: 'run',
    options: {
      clients: resolveClientsFromOption(clientOpt),
      homeDir,
      cwdDir,
      ...(customDir !== undefined ? { customDir } : {}),
      dryRun,
      force,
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
