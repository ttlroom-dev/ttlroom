// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { PassThrough } from 'node:stream';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { wizard } from '../src/publicWizard.js';

beforeEach(() => {
  for (const name of ['ORCA_TERMINAL_HANDLE', 'CLAUDECODE', 'CODEX_SANDBOX']) vi.stubEnv(name, undefined);
});
afterEach(() => vi.unstubAllEnvs());

function terminal() {
  const input = Object.assign(new PassThrough(), { isTTY: true }) as unknown as NodeJS.ReadStream;
  const output = Object.assign(new PassThrough(), { isTTY: true }) as unknown as NodeJS.WriteStream;
  output.resume();
  return { input, output };
}

it('requires both terminals and rejects agent sessions before prompting', async () => {
  const { input, output } = terminal();
  const prepare = vi.fn();
  input.isTTY = false;
  await expect(wizard(prepare, undefined, input, output)).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
  input.isTTY = true;
  vi.stubEnv('ORCA_TERMINAL_HANDLE', 'active');
  await expect(wizard(prepare, undefined, input, output)).rejects.toThrow('UNSAFE_HOST_ENVIRONMENT');
  expect(prepare).not.toHaveBeenCalled();
});

it('previews a validated draft and requires confirmation', async () => {
  const { input, output } = terminal();
  const prepare = vi.fn(async () => 'draft');
  const result = wizard(prepare, undefined, input, output);
  for (const answer of ['base.json', 'hours', 'When?', 'Nine.', '', 'n', 'y']) {
    await new Promise(resolve => setImmediate(resolve));
    input.push(answer + '\n');
  }
  await expect(result).resolves.toBe('draft');
  expect(prepare).toHaveBeenCalledWith('base.json', '## hours: When?\n- en: Nine.');
});

it('aborts on EOF without a draft', async () => {
  const { input, output } = terminal();
  const result = wizard(vi.fn(), undefined, input, output);
  input.push(null);
  await expect(result).rejects.toThrow();
});

it('creates a short FAQ with no pre-existing JSON', async () => {
  const { input, output } = terminal();
  const prepare = vi.fn(async (base: string, markdown: string) => {
    const { draftConfig, parseFaqDraft, validateFaqDraft } = await import('../src/faqDraft.js');
    const config = draftConfig(parseFaqDraft(markdown), JSON.parse(base));
    validateFaqDraft(config);
    return JSON.stringify(config);
  });
  const result = wizard(prepare, undefined, input, output);
  for (const answer of ['', 'library-guide', 'Library guide', 'Library', 'hours', 'When?', 'Hours', 'Nine.', '', 'y',
    'books', 'How many?', 'Books', 'Two.', '', 'n']) {
    await new Promise(resolve => setImmediate(resolve));
    input.push(answer + '\n');
  }
  await vi.waitFor(() => expect(prepare).toHaveBeenCalledOnce());
  await prepare.mock.results[0]!.value;
  await new Promise(resolve => setImmediate(resolve));
  input.push('y\n');
  expect(JSON.parse(await result)).toMatchObject({ topicIds: ['hours', 'books'], descriptor: {
    pairs: 4, ttlSeconds: 300, relayOperated: false, mode: 'faq',
  } });
});
