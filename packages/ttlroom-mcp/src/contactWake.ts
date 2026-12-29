import { WakeLease, parseWakeOptions, type WakeOptions } from './wake.js';
import type { RoomWatcher } from './watcher.js';
import type { Policy } from './contactVault.js';
import type { Availability } from './types.js';

export class ContactWake {
  private lease?: WakeLease;
  private pending?: string;
  private stopped = false;
  private running = false;
  private again = false;
  private count = 0;
  constructor(
    private policy: Policy,
    private history: number[],
    private identity: Pick<Availability, 'profile' | 'generation' | 'sessionHandle'>,
    private delivery?: WakeOptions['onAvailability'],
    private socketDir?: string,
  ) {}
  receipt(id: string) {
    if (this.pending !== id) return;
    this.pending = undefined;
    void this.lease?.stop();
  }
  stop() {
    this.stopped = true;
    void this.lease?.stop();
  }
  activity(watcher: Pick<RoomWatcher, 'drain' | 'ack'>) {
    if (this.stopped || this.policy.wakeMode === 'off' || this.pending) return;
    if (this.running) {
      this.again = true;
      return;
    }
    this.running = true;
    queueMicrotask(async () => {
      try {
        const result = await watcher.drain();
        if (
          this.stopped ||
          !result.ok ||
          result.redelivered ||
          typeof result.batchId !== 'string' ||
          !Array.isArray(result.untrustedMessages)
        ) return;
        if (!result.untrustedMessages.some(m => m.kind === 'msg' && !m.decryptError && m.text?.trim())) {
          if (!result.untrustedMessages.some(m => m.decryptError)) await watcher.ack(result.batchId);
          return;
        }
        const now = Date.now(),
          p = this.policy;
        while (this.history.length && this.history[0]! <= now - 86400000) this.history.shift();
        if (
          this.count >= p.maxWakesPerCall ||
          this.history.length >= p.maxWakesPerDay ||
          this.history.filter((t) => t > now - 3600000).length >= p.maxWakesPerHour
        )
          return;
        this.pending = result.batchId;
        this.count++;
        this.history.push(now);
        const { sessionHandle, profile } = this.identity;
        const adapter = this.delivery
          ? undefined
          : parseWakeOptions(
              p.wakeMode === 'session'
                ? { 'wake-adapter': 'orca', 'wake-target': p.wakeTarget }
                : {
                    'wake-adapter': 'exec',
                    'wake-command': p.wakeTarget,
                    'wake-arg': ['bridge', '--profile', profile, '--session-handle', sessionHandle,
                      ...(this.socketDir ? ['--socket-dir', this.socketDir] : [])],
                  },
            ).adapter;
        this.lease = new WakeLease(
          { adapter, contact: true, onAvailability: this.delivery, maxWakes: 1, maxRetries: 0 },
          () => (this.pending ? { ...this.identity, reason: 'message', highestSeq: 0 } : undefined),
          (event) => {
            if (event === 'stalled') this.stop();
          },
        );
        this.lease.signal();
      } catch {
        this.stop();
      } finally {
        this.running = false;
        if (this.again) {
          this.again = false;
          this.activity(watcher);
        }
      }
    });
  }
}
