import { randomUUID } from 'node:crypto';
import { closeSync, fstatSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { launch } from './runtimeCheck.js';
import type { TTLRoomMcpServer } from './mcp.js';

async function startStdioServer(server: TTLRoomMcpServer) {
  const { attachStdioTransport } = await import('./stdio.js');
  const transport = attachStdioTransport(server);

  const cleanup = () => {
    transport.shutdown();
  };

  process.once('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.once('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });
  process.once('exit', cleanup);
}

async function main() {
  const command = process.argv[2];
  const { IpcError } = await import('./ipc.js');
  const { profileName, socketDir, PathError, contactMigration, contactsDir, privateFile } = await import('./localPaths.js');
  const { service, serviceOptions, ServiceError } = await import('./service.js');
  const { statusSummary, doctor } = await import('./doctor.js');
  const { TTLRoomMcpServer } = await import('./mcp.js');
  const { dispatchCliArgs } = await import('./installSkill.js');
  try {
    if (command === 'doctor' || command === 'service') {
      const action = command === 'service' ? process.argv[3] : undefined;
      const { values } = parseArgs({ args: process.argv.slice(action ? 4 : 3),
        options: { profile: { type: 'string' }, stop: { type: 'boolean' } } });
      if (values.stop && action !== 'uninstall') throw new IpcError('INVALID_ARGUMENT');
      const profile = profileName(values.profile);
      const { endpoint, request } = await import('./ipc.js');
      const probe = async () => request(endpoint(profile, socketDir(profile)), { method: 'status' });
      if (command === 'doctor') {
        for (const line of await doctor(profile, probe)) console.error(line);
        return;
      }
      const result = await probe().catch(error => {
        if (error instanceof IpcError && error.message === 'WATCH_DAEMON_UNAVAILABLE') return { ok: false, error: error.message };
        throw error;
      });
      if (!result.ok && result.error !== 'WATCH_DAEMON_UNAVAILABLE') throw new IpcError('OWNER_UNVERIFIED');
      console.log(JSON.stringify(service(action ?? '', serviceOptions(profile), result.ok, undefined, values.stop)));
      return;
    }
    if (command === 'contacts') {
      const { contactCli, contactsHelp } = await import('./contactCli.js');
      const args = process.argv.slice(3);
      if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) return console.log(contactsHelp);
      const index = args.findIndex(a => a === '--profile' || a.startsWith('--profile='));
      const profile = profileName(index < 0 ? undefined : args[index] === '--profile'
        ? args[index + 1] ?? '' : args[index]!.slice(10));
      contactMigration(profile);
      if (index < 0) args.push('--profile', profile);
      if (!args.some(a => a === '--socket-dir' || a.startsWith('--socket-dir='))) args.push('--socket-dir', socketDir(profile));
      await contactCli(args);
      return;
    }
    if (command === 'public-host') {
      const { publicHost, hostErrorMessage, hostExitCode } = await import('./publicHost.js');
      const stop = new AbortController();
      process.once('SIGINT', () => stop.abort());
      process.once('SIGTERM', () => stop.abort());
      await publicHost(process.argv.slice(3), console.log, stop.signal).catch(error => {
        console.error(hostErrorMessage(error));
        process.exitCode = hostExitCode(error);
      });
      return;
    }
    if (command && ['up', 'watch', 'status', 'bridge', 'import-invite', 'export-invite'].includes(command)) {
      await runOwnerCommand(command);
      return;
    }
    const exitCode = dispatchCliArgs(process.argv.slice(2), {
      stdout: (line) => {
        process.stdout.write(`${line}\n`);
      },
      stderr: (line) => {
        process.stderr.write(`${line}\n`);
      },
    });

    if (exitCode !== null) {
      process.exit(exitCode);
    }

    await startStdioServer(new TTLRoomMcpServer());
  } catch (error) {
    if (error instanceof TypeError && 'code' in error && String(error.code).startsWith('ERR_PARSE_ARGS')) {
      console.error('INVALID_ARGUMENT — run ttlroom-mcp --help');
      process.exitCode = 1;
      return;
    }
    if (!(error instanceof IpcError || error instanceof PathError || error instanceof ServiceError)) throw error;
    const code = /^[A-Z_]+$/.test(error.message) ? error.message : 'COMMAND_FAILED';
    const hint = code === 'INVALID_PROFILE' ? ' — choose a valid profile. Run ttlroom-mcp status --profile default'
      : code === 'INVALID_ARGUMENT' ? ' — run ttlroom-mcp --help'
      : code === 'CONTACT_PATH_CONFLICT' ? ' — two contact stores exist. Run ttlroom-mcp doctor'
      : code === 'UNSAFE_DIRECTORY' || code === 'UNSAFE_FILE' ? ' — verify permissions with ttlroom-mcp doctor'
      : code === 'OWNER_RUNNING' ? ' — leave the owner running. Inspect with ttlroom-mcp status'
      : code.startsWith('SERVICE_') ? ' — inspect with ttlroom-mcp service status' : '';
    console.error(code + hint);
    process.exitCode = 1;
  }

  function readToken(value: string): Buffer {
    const fd = Number(value);
    if (!/^[0-9]+$/.test(value) || !Number.isSafeInteger(fd) || fd < 3) throw new IpcError('IPC_AUTH_FAILED');
    const scratch = Buffer.alloc(33);
    try {
      const stat = fstatSync(fd);
      if (!stat.isFIFO() && !stat.isSocket() && !stat.isFile()) throw new IpcError('IPC_AUTH_FAILED');
      let pos = 0;
      try {
        while (pos < scratch.length) {
          const n = readSync(fd, scratch, pos, scratch.length - pos, null);
          if (!n) break;
          pos += n;
        }
      } finally {
        closeSync(fd);
      }
      if (pos !== 32) throw new IpcError('IPC_AUTH_FAILED');
      return Buffer.from(scratch.subarray(0, pos));
    } catch {
      throw new IpcError('IPC_AUTH_FAILED');
    } finally {
      scratch.fill(0);
    }
  }

  async function readInvite() {
    const inputStat = fstatSync(0);
    if (!inputStat.isFIFO() && !inputStat.isSocket()) throw new IpcError('PIPE_INVITE_ON_STDIN');
    let input = '';
    for await (const chunk of process.stdin.setEncoding('utf8')) {
      input += chunk;
      if (input.length > 8192) throw new IpcError('INVALID_INVITE');
    }
    const invite = input.trim();
    if (!invite || /\s/.test(invite)) throw new IpcError('INVALID_INVITE');
    return invite;
  }

  async function runOwnerCommand(input: string) {
    const { endpoint, request } = await import('./ipc.js');
    const { parseWakeOptions, wakeFlags } = await import('./wake.js');
    const { watch } = await import('./owner.js');
    const command = input === 'up' ? 'watch' : input;
    let options;
    try {
      options = parseArgs({
        args: process.argv.slice(3),
        options: {
          profile: { type: 'string' },
          'socket-dir': { type: 'string' },
          'auth-token-fd': { type: 'string' },
          ...wakeFlags,
          ...(['watch', 'bridge'].includes(command) && { contacts: { type: 'boolean' } as const }),
          ...(command === 'bridge' && { managed: { type: 'boolean' } as const, 'session-handle': { type: 'string' } as const }),
          ...(command === 'watch' && process.argv.includes('--contacts') && (await import('./contactCli.js')).unlockFlags),
          ...(command === 'watch' && { 'strict-custody': { type: 'boolean' } }),
          ...(command === 'import-invite' && { 'agent-label': { type: 'string' }, 'no-fetch': { type: 'boolean' } }),
          ...(command === 'export-invite' && { handle: { type: 'string' } }),
        },
      }).values;
    } catch {
      throw new IpcError('INVALID_ARGUMENT');
    }
    if (command !== 'watch' && Object.keys(options).some(name => name in wakeFlags)) throw new IpcError('INVALID_ARGUMENT');
    const profile = profileName(options.profile);
    if (command === 'watch' && options.contacts) contactMigration(profile);
    const contactsAllowed = () => {
      try { return privateFile(contactsDir(profile) + '/vault.json'); }
      catch { return false; }
    };
    const explicitDir = options['socket-dir'];
    const directory = socketDir(profile, explicitDir);
    const fd = options['auth-token-fd'];
    const inherited = fd === undefined ? undefined : readToken(fd);
    process.once('exit', () => inherited?.fill(0));
    const locate = () => endpoint(profile, directory, command === 'watch', inherited);

    if (command === 'bridge') {
      // Resolve per call so a bridge can start before the owner or survive its restart.
      if (options.managed && !(await probeOwner())) return unavailable();
      const bridgeId = randomUUID(),
        handle = options['session-handle'] as string | undefined;
      if (handle !== undefined && !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(handle))
        throw new IpcError('INVALID_ARGUMENT');
      const contacts = !!(options.contacts || handle);
      await startStdioServer(
        new TTLRoomMcpServer({
          contacts,
          contactsAllowed: options.managed ? contactsAllowed : undefined,
          handle,
          executeTool: async (name, args) => {
            try {
              return await request(locate(), { method: 'call', name, args, bridgeId, contacts });
            } catch (error) {
              return { ok: false, error: error instanceof IpcError ? error.message : 'WATCH_DAEMON_UNAVAILABLE' };
            }
          },
        }),
      );
      return;
    }
    async function probeOwner() {
      try {
        const result = await request(endpoint(profile, directory, false, inherited), { method: 'status' });
        if (result.ok) return result;
        if (result.error !== 'WATCH_DAEMON_UNAVAILABLE') throw new IpcError(String(result.error));
      } catch (error) {
        if (!(error instanceof IpcError && error.message === 'WATCH_DAEMON_UNAVAILABLE')) throw error;
      }
      return false;
    }
    function unavailable() {
      const dir = explicitDir === undefined ? '' : " --socket-dir '" + directory.replaceAll("'", "'\\''") + "'";
      console.error('WATCH_DAEMON_UNAVAILABLE — start the owner with ttlroom-mcp up --profile ' + profile + dir);
      process.exitCode = 1;
    }
    if (input === 'up' && await probeOwner()) {
      console.error('OWNER_ALREADY_RUNNING');
      return;
    }
    if (command === 'status') {
      const result = await probeOwner();
      if (!result) return unavailable();
      process.stdout.write(JSON.stringify(statusSummary(result, profile)) + '\n');
      return;
    }
    const ep = locate();
    if (command === 'watch') {
      let wake;
      try { wake = parseWakeOptions(options); } catch { throw new IpcError('INVALID_ARGUMENT'); }
      const stop = await watch(
        ep,
        options['strict-custody'] === true,
        undefined,
        {
          ...wake, contactsAllowed,
          log: ({ event, profile, generation, code }) => {
            process.stderr.write(JSON.stringify({ event, profile, generation, code }) + '\n');
          },
        },
        options.contacts
          ? (await import('./contactCli.js')).managerFactory({
              ...options, profile, 'socket-dir': directory,
              sealed: options.sealed === true,
              'vault-key-fd': options['vault-key-fd'] as string | undefined,
              'unattended-keyfile': options['unattended-keyfile'] === true,
            })
          : undefined,
      );
      let stopping = false;
      if (!stop.owner.contacts) {
        process.on('SIGUSR2', async () => {
          const { attachContacts, authorizeAttachment } = await import('./contactCli.js');
          if (stopping || stop.owner.contacts) return;
          try {
            if (authorizeAttachment()) attachContacts(stop.owner, { profile, 'socket-dir': directory, sealed: true }, true);
          } catch { console.error('Contacts locked. Rooms remain available.'); }
        });
        if (options.contacts) console.error('Send SIGUSR2 to request a trusted terminal unlock.');
      }
      if (input === 'up') console.error('OWNER_RUNNING — keep this terminal open');
      const shutdown = () => {
        if (stopping) return;
        stopping = true;
        void stop().then(() => process.exit(0), () => process.exit(1));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      return;
    }
    if (command === 'export-invite') {
      const output = fstatSync(1);
      if (!output.isFIFO() && !output.isSocket()) throw new IpcError('PIPE_INVITE_ON_STDOUT');
      if (typeof options.handle !== 'string') throw new IpcError('INVALID_ARGUMENT');
      const result = await request(ep, { method: 'export', sessionHandle: options.handle });
      if (!result.ok) throw new IpcError(String(result.error));
      process.stdout.write(String(result.inviteUrl) + '\n');
      return;
    }
    const result = await request(ep, { method: 'import', args: {
      inviteUrl: await readInvite(), agentLabel: options['agent-label'],
    } });
    if (!result.ok) throw new IpcError(String(result.error));
    process.stdout.write(JSON.stringify(result) + '\n');
  }

}

void launch(process.argv.slice(2), main).catch(error => {
  const contact = process.argv[2] === 'contacts';
  const safe = ['SAS mismatch', 'Pair incomplete', 'Pair unavailable', 'Pair send failed',
    'pairing not confirmed; entry left disabled', 'Explicit --allow-wake required', 'Alias already exists',
    'Invalid invite action', 'Expected reusable listener invite', 'Use replace'];
  console.error(contact && error instanceof Error && safe.includes(error.message)
    ? error.message : contact ? 'CONTACT_COMMAND_FAILED' : 'COMMAND_FAILED');
  if (process.exitCode !== 78) process.exitCode = 1;
});
