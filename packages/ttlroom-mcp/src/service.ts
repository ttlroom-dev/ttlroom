import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { atomicWrite, configHome, privateFile, profileName, safeDirectory, socketDir } from './localPaths.js';

export class ServiceError extends Error {}
export interface ServiceOptions {
  platform: string;
  home: string;
  config: string;
  uid: number;
  node: string;
  cli: string;
  profile: string;
  runtime: string;
}

export function serviceOptions(profile: string): ServiceOptions {
  return { platform: process.platform, home: homedir(), config: configHome(), uid: process.getuid!(),
    node: process.execPath, cli: fs.realpathSync(process.argv[1]!), profile, runtime: socketDir(profile) };
}

export function definition(o: ServiceOptions) {
  const label = 'dev.ttlroom.' + profileName(o.profile);
  const args = [o.node, o.cli, 'watch', '--profile', o.profile, '--socket-dir', o.runtime];
  for (const value of [o.node, o.cli, o.runtime, o.home, o.config]) {
    if (!path.isAbsolute(value) || /[\x00-\x1f\x7f]/.test(value)) throw new ServiceError('INVALID_SERVICE_PATH');
  }
  if (o.platform === 'darwin') {
    const xml = (s: string) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    const file = path.join(o.home, 'Library', 'LaunchAgents', label + '.plist');
    const data = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<plist version="1.0"><dict>',
      '<key>Label</key><string>' + label + '</string>',
      '<key>ProgramArguments</key><array>',
      ...args.map(arg => '<string>' + xml(arg) + '</string>'),
      '</array><key>RunAtLoad</key><true/>',
      '</dict></plist>', '',
    ].join('\n');
    return { file, data, label };
  }
  if (o.platform !== 'linux') throw new ServiceError('UNSUPPORTED_SERVICE_PLATFORM');
  const unit = label + '.service';
  const quote = (arg: string) => '"' + arg.replace(/["\\]/g, '\\$&').replaceAll('%', '%%').replaceAll('$', '$$$$') + '"';
  const data = ['[Unit]', 'Description=TTLRoom local owner', '[Service]', 'Type=simple',
    'ExecStart=' + args.map(quote).join(' '), '[Install]', 'WantedBy=default.target', ''].join('\n');
  return { file: path.join(o.config, 'systemd/user', unit), data, label: unit };
}

const host = {
  read(file: string) {
    if (!safeDirectory(path.dirname(file), false, '') || !privateFile(file)) return undefined;
    return fs.readFileSync(file, 'utf8');
  },
  create(file: string, data: string) { atomicWrite(file, data, true, true); },
  remove(file: string) { fs.unlinkSync(file); },
  exec(bin: string, args: string[]) {
    const result = spawnSync(bin, args, { stdio: 'ignore', timeout: 15000 });
    if (result.error || result.status === null) throw new ServiceError('SERVICE_MANAGER_FAILED');
    return result.status;
  },
};

export function service(action: string, options: ServiceOptions, running: boolean, io = host, stop = false) {
  const { file, data, label } = definition(options);
  const existing = io.read(file);
  const mac = options.platform === 'darwin';
  const domain = 'gui/' + options.uid;
  const call = (...args: string[]) => mac ? io.exec('/bin/launchctl', args)
    : io.exec('/usr/bin/systemctl', ['--user', ...args]);
  const run = (...args: string[]) => {
    if (call(...args) !== 0) throw new ServiceError('SERVICE_MANAGER_FAILED');
  };
  if (action === 'status') return { installed: existing !== undefined, matches: existing === data, running };
  if (existing !== undefined && existing !== data) throw new ServiceError('SERVICE_FILE_CONFLICT');
  if (action === 'install') {
    if (running) throw new ServiceError('OWNER_RUNNING');
    if (existing === undefined) io.create(file, data);
    if (mac) {
      if (call('print', domain + '/' + label) !== 0) run('bootstrap', domain, file);
      else run('kickstart', domain + '/' + label);
    } else {
      run('daemon-reload');
      run('enable', '--now', label);
    }
    return { installed: true };
  }
  if (action !== 'uninstall') throw new ServiceError('INVALID_ARGUMENT');
  if (existing === undefined) return { installed: false };
  if (running && !stop) throw new ServiceError('OWNER_RUNNING');
  if (mac) {
    if (call('print', domain + '/' + label) === 0) run('bootout', domain + '/' + label);
  } else run('disable', ...(stop ? ['--now'] : []), label);
  if (io.read(file) !== data) throw new ServiceError('SERVICE_FILE_CONFLICT');
  io.remove(file);
  if (!mac) run('daemon-reload');
  return { installed: false };
}
