// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { execFileSync } from 'node:child_process';
import { realpathSync, unlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { isValidDoorSlug } from '@ttlroom/crypto';
import { checkFile, HostError, privateDir, readHostFile } from './publicLedger.js';
import { providerKey, parseHostConfig, hostSelector } from './publicResponder.js';
import { atomicWrite, configHome, safeDirectory, publicDir, publicOriginId } from './localPaths.js';
import { DEFAULT_TTLROOM_ORIGIN } from './types.js';
import { unsafeHostEnvironment } from './publicWizard.js';

const system = {
  realpath: (path: string) => realpathSync(path), home: homedir(), platform: process.platform, node: process.execPath, cli: process.argv[1]!,
  control(...args: string[]) {
    return execFileSync('/usr/bin/systemctl', ['--user', ...args], { encoding: 'utf8',
      env: { HOME: homedir(), PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: '/run/user/' + process.getuid!() } });
  },
};

export function publicService([action, ...flags]: string[], print: (line: string) => void, os = system) {
  const { values } = parseArgs({ args: flags, options: { selector: { type: 'string' }, dir: { type: 'string' }, profile: { type: 'string' } } });
  if (os.platform !== 'linux' || unsafeHostEnvironment()) throw new HostError('UNSAFE_HOST_ENVIRONMENT');
  if (!action || !['install', 'status', 'uninstall'].includes(action) || !isValidDoorSlug(values.profile))
    throw new HostError('INVALID_ARGUMENT');
  const unit = 'ttlroom-public-' + values.profile + '.service';
  const folder = join(configHome(os.home), 'systemd/user');
  safeDirectory(folder, action === 'install', '');
  const file = join(folder, unit);
  const marker = '# Managed TTLRoom FAQ service\n';
  if (action === 'status') return print(os.control('show', unit, '--property=LoadState,ActiveState,SubState'));
  const exists = checkFile(file);
  if (exists && !readHostFile(file).startsWith(marker)) throw new HostError('SERVICE_CONFLICT');
  if (action === 'uninstall') {
    if (!exists) return;
    os.control('disable', '--now', unit);
    if (!readHostFile(file).startsWith(marker)) throw new HostError('SERVICE_CONFLICT');
    unlinkSync(file);
    os.control('daemon-reload');
    return;
  }
  const dir = resolve(values.dir ?? publicDir(publicOriginId(DEFAULT_TTLROOM_ORIGIN), values.profile));
  privateDir(dir);
  const config = parseHostConfig(readHostFile(join(dir, 'endpoint.json'), false));
  if (config.id !== values.profile || config.descriptor.relayOperated) throw new HostError('INVALID_CONFIG');
  const selector = hostSelector(config, values.selector);
  if (!/^[a-zA-Z0-9_:./+-]+$/.test(selector)) throw new HostError('INVALID_SELECTOR');
  const paid = !!providerKey(config, dir);
  const node = os.realpath(os.node), cli = os.realpath(os.cli);
  if ([node, cli, dir].some(s => !/^\/[a-zA-Z0-9_./+-]+$/.test(s)) ||
      [node, cli].some(s => /\/(?:_npx|tmp|var\/tmp)\//.test(s)))
    throw new HostError('STABLE_INSTALL_REQUIRED');
  if (exists && !readHostFile(file).startsWith(marker)) throw new HostError('SERVICE_CONFLICT');
  atomicWrite(file, marker + [
    '[Service]', 'UMask=0077', 'NoNewPrivileges=true', 'Restart=on-failure', 'RestartPreventExitStatus=78',
    'ExecStart=/usr/bin/env -i PATH=/usr/bin:/bin ' + (paid ? 'TTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1 ' : '') + node + ' ' + cli + ' public-host run --dir ' + dir + (config.descriptor.mode === 'faq' ? '' : ' --selector ' + selector),
    '[Install]', 'WantedBy=default.target', '',
  ].join('\n'), !exists, true);
  os.control('daemon-reload');
  os.control('enable', '--now', unit);
}
