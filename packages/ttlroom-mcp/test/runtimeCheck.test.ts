import { expect, it, vi } from 'vitest';
import { checkRuntime, launch } from '../src/runtimeCheck';
import { profileName, socketDir } from '../src/localPaths';
import { join } from 'node:path';

it.each(['18.20.8', '22.14.0', '24.6.0'])('rejects %s before loading the application', async version => {
  const original = process.versions.node;
  const exit = process.exitCode;
  const log = vi.spyOn(console, 'error').mockImplementation(() => {});
  const run = vi.fn();
  try {
    Object.defineProperty(process.versions, 'node', { value: version, configurable: true });
    await launch(['import-invite'], run);
    expect(run).not.toHaveBeenCalled();
    expect(log).toHaveBeenCalledWith(expect.stringContaining('NODE_TOO_OLD'));
    expect(process.exitCode).toBe(1);
  } finally {
    Object.defineProperty(process.versions, 'node', { value: original, configurable: true });
    process.exitCode = exit;
    log.mockRestore();
  }
});

it('checks native capabilities at the minimum and current versions', () => {
  expect(checkRuntime('24.7.0')).toBeUndefined();
  expect(checkRuntime(process.versions.node, true)).toBeUndefined();
});

it('uses default only when omitted and keeps sockets below 100 bytes', () => {
  expect(profileName()).toBe('default');
  for (const bad of ['', '..', '../work', 'a b', '-help']) expect(() => profileName(bad)).toThrow('INVALID_PROFILE');
  const profile = 'x'.repeat(64);
  expect(Buffer.byteLength(join(socketDir(profile), profile, 'ipc'))).toBeLessThan(100);
  expect(() => socketDir(profile, '/tmp/' + 'ø'.repeat(50))).toThrow('SOCKET_PATH_TOO_LONG');
});
