import { expect, it, vi } from 'vitest';
import { definition, service } from '../src/service';

function fixture(platform: string) {
  const options = { platform, home: '/home/me', config: '/home/me/.config', uid: 501,
    node: '/opt/My Node/bin/node', cli: '/apps/a&b/cli.mjs', profile: 'default', runtime: '/tmp/ttlroom-mcp-501' };
  const files = new Map([['/data/contacts', 'preserve']]);
  const io = {
    read: (file: string) => files.get(file),
    create: (file: string, data: string) => { files.set(file, data); },
    remove: (file: string) => { files.delete(file); },
    exec: vi.fn((_bin: string, args: string[]) => args[0] === 'print' && files.size > 1 ? 1 : 0),
  };
  return { options, io, files };
}

it.each(['darwin', 'linux'])('uses absolute programs and protects active owners on %s', platform => {
  const { options, io, files } = fixture(platform);
  vi.stubEnv('PATH', '');
  vi.stubEnv('ORCA_TERMINAL_HANDLE', 'private-value');
  try {
    expect(() => service('install', options, true, io)).toThrow('OWNER_RUNNING');
    expect(io.exec).not.toHaveBeenCalled();
    service('install', options, false, io);
    const { data } = definition(options);
    expect(data).toContain(options.node);
    expect(data).toContain(platform === 'darwin' ? '/apps/a&amp;b/cli.mjs' : options.cli);
    expect(data).not.toMatch(/private-value|ORCA|TOKEN|PASSPHRASE/);
    expect(service('status', options, true, io)).toEqual({ installed: true, matches: true, running: true });
    expect(() => service('uninstall', options, true, io)).toThrow('OWNER_RUNNING');
    io.exec.mockReturnValue(0);
    service('uninstall', options, true, io, true);
    expect(io.exec.mock.calls.every(([bin]) => bin.startsWith('/'))).toBe(true);
    expect(io.exec.mock.calls.flat(2)).toContain(platform === 'darwin' ? 'bootout' : 'disable');
    expect([...files.keys()]).toEqual(['/data/contacts']);
  } finally { vi.unstubAllEnvs(); }
});

it('leaves edited service files intact', () => {
  const { options, io, files } = fixture('linux');
  files.set(definition(options).file, 'local');
  expect(() => service('uninstall', options, false, io)).toThrow('SERVICE_FILE_CONFLICT');
  expect(io.exec).not.toHaveBeenCalled();
});

it('rejects a linked service directory before calling the service manager', async () => {
  const fs = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const config = fs.mkdtempSync(join(tmpdir(), 'a2-unit-'));
  try {
    fs.symlinkSync(config, join(config, 'systemd'));
    expect(() => service('status', { ...fixture('linux').options, config }, false)).toThrow('UNSAFE_DIRECTORY');
  } finally { fs.rmSync(config, { recursive: true }); }
});
