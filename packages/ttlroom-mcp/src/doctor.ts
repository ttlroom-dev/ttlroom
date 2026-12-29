import { join } from 'node:path';
import { homedir } from 'node:os';
import { installSkill, InstallSkillError } from './installSkill.js';
import { contactMigration, PathError, privateFile } from './localPaths.js';
import { checkRuntime } from './runtimeCheck.js';

export function ownerSummary(result: Record<string, unknown>) {
  const version = typeof result.version === 'string' && /^\d+\.\d+\.\d+$/.test(result.version)
    ? result.version : 'UNKNOWN';
  const listenerStatus = typeof result.listenerStatus === 'string' &&
    ['paired', 'listen_authorized', 'listening', 'invite_required', 'busy', 'offline', 'locked'].includes(result.listenerStatus)
    ? result.listenerStatus : undefined;
  return { ok: result.ok === true, version, listenerStatus, sessions: Number.isSafeInteger(result.sessions) ? result.sessions : undefined,
    strictCustody: result.strictCustody === true };
}

export async function doctor(profile: string, probe: () => Promise<Record<string, unknown>>,
  home = homedir(), cwd = process.cwd(), xdg = process.env.XDG_CONFIG_HOME) {
  const runtime = checkRuntime();
  const lines = [runtime ? runtime + ' — run nvm install 24' : 'Node ' + process.versions.node + ' and ML-KEM OK'];
  try {
    const paths = contactMigration(profile, home, xdg);
    if (paths.legacy || paths.unified) {
      const dir = paths.legacy ? paths.from : paths.to;
      privateFile(join(dir, 'vault.json'));
      privateFile(join(dir, 'vault.key'));
    }
    lines.push(paths.legacy ? 'CONTACTS_LEGACY — using existing profile in place' :
      paths.unified ? 'CONTACTS_OK' : 'CONTACTS_MISSING — optional');
  } catch (error) {
    lines.push(error instanceof PathError && error.message === 'UNSAFE_FILE'
      ? 'UNSAFE_FILE — verify vault ownership, remove links and restrict files to 0600'
      : error instanceof PathError && error.message === 'CONTACT_PATH_CONFLICT'
      ? 'CONTACT_PATH_CONFLICT — compare both profiles before choosing one'
      : 'UNSAFE_DIRECTORY — verify ownership, remove links and restrict profile directories to 0700');
  }
  const owner = ownerSummary(await probe().catch(() => ({})));
  lines.push(owner.ok ? 'OWNER_RUNNING version ' + owner.version : 'OWNER_UNAVAILABLE — run ttlroom-mcp up --profile ' + profile);
  if (owner.listenerStatus) lines.push('CONTACTS_LISTENER ' + owner.listenerStatus);
  for (const client of ['claude', 'codex', 'cursor'] as const) {
    try {
      const action = installSkill({ clients: [client], homeDir: home, cwdDir: cwd, force: false, dryRun: true }).results[0]!.action;
      lines.push(client + (action === 'unchanged' ? ' official' :
        (action === 'create' ? ' missing' : ' prior official') + ' — run ttlroom-mcp install-skill --client ' + client));
    } catch (error) {
      lines.push(client + (error instanceof InstallSkillError && error.code === 'CONFLICT'
        ? ' modified — review local edits before updating' : ' unsafe — check skill path and permissions'));
    }
  }
  return lines;
}

// A TTLRoom session UUID identifies a local room. It is distinct from a terminal wake target.
export function statusSummary(result: Record<string, unknown>, profile: string) {
  const uuid = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(v) &&
    v !== process.env.ORCA_TERMINAL_HANDLE ? v : undefined;
  const iso = (v: unknown) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v) && Number.isFinite(Date.parse(v)) ? v : undefined;
  const rooms = Array.isArray(result.rooms) ? result.rooms.map(room => {
    const { sessionHandle, transport, mode, role, wake = {} } = room;
    const counters = (source: Record<string, unknown>, names: string[]) =>
      Object.fromEntries(names.filter(name => Number.isSafeInteger(source[name])).map(name => [name, source[name]]));
    return {
      sessionHandle: uuid(sessionHandle),
      transport: ['sse', 'long_poll', 'backoff', 'stopped'].includes(transport) ? transport : undefined,
      mode: ['pq_e2ee', 'e2ee'].includes(mode) ? mode : undefined,
      role: ['host', 'guest'].includes(role) ? role : undefined,
      ...counters(room, ['seenSeq', 'observedSeq', 'processedSeq', 'acknowledgedSeq']),
      expiresAt: iso(room.expiresAt),
      terminalPending: room.terminalPending === true, hasUnackedBatch: room.hasUnackedBatch === true,
      wake: {
        ...counters(wake, ['attempts', 'totalWakes', 'maxWakes']),
        lastWakeAt: iso(wake.lastWakeAt),
        adapter: ['none', 'exec', 'orca'].includes(wake.adapter) ? wake.adapter : undefined,
        state: ['disabled', 'draining', 'idle', 'delivering', 'retrying', 'leased', 'stalled', 'budget_exhausted', 'stopped']
          .includes(wake.state) ? wake.state : undefined,
        lastDelivery: ['admitted_queued', 'admitted_submitted', 'accepted'].includes(wake.lastDelivery)
          ? wake.lastDelivery : undefined,
      },
    };
  }) : [];
  return { ...ownerSummary(result), profile, generation: uuid(result.generation), rooms };
}
