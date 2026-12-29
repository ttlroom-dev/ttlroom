import fs from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

export class PathError extends Error {}

export function profileName(value = 'default') {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(value)) throw new PathError('INVALID_PROFILE');
  return value;
}

export function socketDir(profile: string, explicit?: string) {
  profileName(profile);
  const name = 'ttlroom-mcp-' + process.getuid!();
  const dir = path.resolve(explicit ?? path.join(process.env.XDG_RUNTIME_DIR || tmpdir(), name));
  if (Buffer.byteLength(path.join(dir, profile, 'ipc')) < 100) return dir;
  if (explicit !== undefined) throw new PathError('SOCKET_PATH_TOO_LONG');
  return path.join('/tmp', name);
}

export function configHome(home = homedir(), xdg = process.env.XDG_CONFIG_HOME) {
  return xdg && path.isAbsolute(xdg) ? path.resolve(xdg) : path.join(home, '.config');
}

// Existing shared ancestors may be root-owned. Private state starts at privateRoot.
export function safeDirectory(dir: string, create = false, privateRoot = dir) {
  if (!path.isAbsolute(dir) || path.resolve(dir) !== dir) throw new PathError('UNSAFE_DIRECTORY');
  let current = '/';
  const uid = process.getuid!();
  for (const part of dir.split('/').filter(Boolean)) {
    current = path.join(current, part);
    let stat = fs.lstatSync(current, { throwIfNoEntry: false });
    if (!stat && create) {
      try { fs.mkdirSync(current, { mode: 0o700 }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
      stat = fs.lstatSync(current);
    }
    if (!stat) return false;
    if (process.platform === 'darwin' && stat.uid === 0 && stat.isSymbolicLink() &&
        ['/tmp', '/var'].includes(current) && current !== dir && fs.realpathSync(current) === '/private' + current) continue;
    const privateDir = privateRoot !== '' && (current === privateRoot || current.startsWith(privateRoot + '/'));
    if (!stat.isDirectory() || (stat.uid !== uid && stat.uid !== 0) ||
        ((stat.mode & 0o022) && !(stat.mode & 0o1000)) ||
        (privateDir && (stat.uid !== uid || (stat.mode & 0o7777) !== 0o700)) ||
        (current === dir && stat.uid !== uid)) throw new PathError('UNSAFE_DIRECTORY');
  }
  return true;
}

export function contactMigration(profile = 'default', home = homedir(), xdg = process.env.XDG_CONFIG_HOME) {
  const root = path.join(configHome(home, xdg), 'ttlroom');
  const legacyRoot = path.join(home, '.ttlroom-contacts');
  const from = path.join(legacyRoot, profileName(profile));
  const to = path.join(root, 'profiles', profile, 'contacts');
  const legacy = safeDirectory(from, false, legacyRoot);
  const unified = safeDirectory(to, false, root);
  if (legacy && unified) throw new PathError('CONTACT_PATH_CONFLICT');
  return { from, to, root, legacy, unified };
}

export function contactsDir(profile = 'default', create = false) {
  const paths = contactMigration(profile);
  if (paths.legacy) return paths.from;
  if (create) safeDirectory(paths.to, true, paths.root);
  return paths.to;
}

export function publicOriginId(origin: string) {
  return createHash('sha256').update(origin).digest('hex');
}

export function publicDir(originId: string, slug: string, create = false) {
  const root = path.join(configHome(), 'ttlroom');
  const dir = path.join(root, 'public', profileName(originId), profileName(slug));
  safeDirectory(dir, create, root);
  return dir;
}

export function privateFile(file: string) {
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat) return false;
  if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== process.getuid!() ||
      (stat.mode & 0o7777) !== 0o600) throw new PathError('UNSAFE_FILE');
  return true;
}

export function atomicWrite(file: string, data: string | Buffer, exclusive = false, sharedParent = false) {
  const parent = path.dirname(file);
  safeDirectory(parent, true, sharedParent ? '' : parent);
  const temp = path.join(parent, '.' + randomUUID());
  const fd = fs.openSync(temp, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    privateFile(file);
    if (exclusive) fs.linkSync(temp, file);
    else fs.renameSync(temp, file);
  } finally {
    fs.closeSync(fd);
    fs.rmSync(temp, { force: true });
  }
}
