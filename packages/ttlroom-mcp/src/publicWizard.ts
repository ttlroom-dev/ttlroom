// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { readSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { HostError } from './publicLedger.js';

export function unsafeHostEnvironment(env = process.env) {
  return process.getuid?.() === 0 || Object.keys(env).some(key =>
    /^(?:PI_|OPTCHAT_|TTLROOM_NOTES_|TTLROOM_FEEDBACK_TELEGRAM_BOT_TOKEN$)/.test(key)) ||
    ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX'].some(key => env[key] !== undefined);
}

export async function wizard(prepare: (base: string, markdown: string) => Promise<string>, signal?: AbortSignal,
  input: NodeJS.ReadStream = process.stdin, output: NodeJS.WriteStream = process.stderr) {
  if (!input.isTTY || !output.isTTY || unsafeHostEnvironment()) throw new HostError('UNSAFE_HOST_ENVIRONMENT');
  const rl = createInterface({ input, output, terminal: true });
  const cancel = new AbortController();
  const stop = signal ? AbortSignal.any([signal, cancel.signal]) : cancel.signal;
  rl.once('SIGINT', () => cancel.abort());
  rl.once('close', () => cancel.abort());
  const ask = (prompt: string) => rl.question(prompt + ' ', { signal: stop });
  try {
    const base = await ask('Base FAQ JSON path (Enter for new FAQ)?');
    const idSlug = base ? '' : await ask('Public ID (Enter for relay assignment)?');
    const title = base ? '' : await ask('Title?');
    const operatorName = base ? '' : await ask('Operator name?');
    const blocks: string[] = [];
    do {
      const id = await ask('Card ID?');
      const question = await ask('Question?');
      const chip = !base && blocks.length < 4 ? await ask('English topic button (2–20 characters, choose 2–4 in total)?') : '';
      const en = await ask('English answer?');
      const ru = await ask('Russian answer (optional for English only)?');
      blocks.push('## ' + id + ': ' + question + (chip ? '\n- chip: ' + chip : '') + '\n- en: ' + en + (ru ? '\n- ru: ' + ru : ''));
    } while (blocks.length < 60 && await ask('Add another card? [y/N]') === 'y');
    const template = base || JSON.stringify({ id: idSlug || undefined, descriptor: {
      ttlSeconds: 300, pairs: 4, maxEnvelopeBytes: 2048, slots: 2, hourlyCap: 6, dailyCap: 24,
      mode: 'faq', provider: 'none', operatorName, relayOperated: false, links: [],
      en: { title, who: 'Automated FAQ', about: 'Automatic replies from approved answers.', topics: [] },
      ru: null,
    }, facts: [] });
    const source = await prepare(template, blocks.join('\n\n'));
    output.write(source);
    if (await ask('Save this draft? [y/N]') !== 'y') throw new HostError('CANCELLED');
    return source;
  } finally { rl.close(); }
}

export async function confirmHost(prompt: string, signal?: AbortSignal) {
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new HostError('TTY_REQUIRED');
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const cancel = new AbortController();
  rl.once('SIGINT', () => cancel.abort());
  rl.once('close', () => cancel.abort());
  try {
    return await rl.question(prompt + ' Type yes to continue: ', {
      signal: signal ? AbortSignal.any([cancel.signal, signal]) : cancel.signal,
    }) === 'yes';
  } finally { rl.close(); }
}

export async function readInvite(fd?: number, signal?: AbortSignal) {
  const input = process.stdin;
  let value = '';
  if (fd !== undefined) {
    const byte = Buffer.alloc(1);
    while (value.length <= 48 && readSync(fd, byte)) {
      if (byte[0] === 10) break;
      value += byte.toString('latin1');
    }
  } else {
    if (!input.isTTY || !process.stderr.isTTY) throw new HostError('TTY_REQUIRED');
    process.stderr.write('Invite (hidden): ');
    const raw = input.isRaw;
    input.setRawMode(true);
    try {
      value = await new Promise<string>((resolve, reject) => {
        function finish(result?: string) {
          input.off('data', data).off('end', cancel).off('error', cancel);
          signal?.removeEventListener('abort', cancel);
          if (result === undefined) reject(new HostError('CANCELLED'));
          else resolve(result);
        }
        function cancel() { finish(); }
        function data(chunk: Buffer | string) {
          for (const c of chunk.toString()) {
            if (c === '\r' || c === '\n') return finish(value);
            if (c === '\x03' || c === '\x04') return cancel();
            if (c === '\x7f' || c === '\b') value = value.slice(0, -1);
            else value += c;
            if (value.length > 48) return cancel();
          }
        }
        input.on('data', data).once('end', cancel).once('error', cancel);
        signal?.addEventListener('abort', cancel, { once: true });
        if (signal?.aborted) cancel();
        else input.resume();
      });
    } finally { input.setRawMode(raw); input.pause(); process.stderr.write('\n'); }
  }
  if (!/^ttli_[A-Za-z0-9_-]{43}$/.test(value)) throw new HostError('INVALID_INVITE');
  return value;
}
