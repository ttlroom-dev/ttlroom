// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { afterEach, expect, it } from 'vitest';
import { linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseMarkdown, readMarkdown } from '../src/publicMarkdown.js';
import { publicHost } from '../src/publicHost.js';

const card = '## hours: opening times\n- q: hours\n- en: Nine.\n- ru: Девять.';
const base = fileURLToPath(new URL('../examples/endpoint.example.json', import.meta.url));
const dirs: string[] = [];
function temp() {
  const dir = mkdtempSync(join(tmpdir(), 'cards-'));
  dirs.push(dir);
  return join(dir, 'input');
}
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true }); });

it('imports only cards, normalizes CRLF and refuses to replace a draft', async () => {
  const input = temp(), out = input + '.json';
  writeFileSync(input, (card + '\n\n## books: books\n- en: Two.').replaceAll('\n', '\r\n'));
  const run = () => publicHost(['import-md', '--in', input, '--base', base, '--out', out]);
  await run();
  expect(statSync(out).mode & 0o777).toBe(0o600);
  expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual({ ...JSON.parse(readFileSync(base, 'utf8')),
    facts: [{ id: 'hours', q: ['opening times', 'hours'], en: 'Nine.', ru: 'Девять.' },
      { id: 'books', q: ['books'], en: 'Two.' }] });
  await expect(run()).rejects.toThrow('EEXIST');
});

it('writes nothing if a valid question resolves to a different card in simulation', async () => {
  const input = temp(), out = input + '.json';
  writeFileSync(input, '## hours: Tell me about books.\n- en: Nine.\n\n## books: books\n- en: Two.');
  await expect(publicHost(['import-md', '--in', input, '--base', base, '--out', out]))
    .rejects.toThrow('SIMULATION_FAQ_MISMATCH');
  expect(statSync(out, { throwIfNoEntry: false })).toBeUndefined();
});

it.each(['---\n' + card, card + '\n```', card + '<br>', card + '\u0000', card + '\u202e',
  card + ' [x](bad)', card + ' javascript:x', card + ' {{name}}', card + '\n- q: late',
  card + '\n- ru: duplicate', card + '\n\n' + card, '## x: question\n- ru: no',
  '## a: one\n' + '- q: extra\n'.repeat(12) + '- en: yes'])('rejects unsupported input %#', text => {
  expect(() => parseMarkdown(text)).toThrow('INVALID_MARKDOWN');
});

it('enforces the card and byte boundaries and refuses links and broken UTF-8', () => {
  const cards = Array.from({ length: 61 }, (_, i) => '## x' + i + ': number ' + i + '\n- en: yes');
  expect(parseMarkdown(cards.slice(1).join('\n\n'))).toHaveLength(60);
  expect(() => parseMarkdown(cards.join('\n\n'))).toThrow();
  const path = temp();
  writeFileSync(path, 'a'.repeat(65536));
  expect(readMarkdown(path)).toHaveLength(65536);
  writeFileSync(path, 'a'.repeat(65537));
  expect(() => readMarkdown(path)).toThrow();
  writeFileSync(path, Buffer.from([255]));
  expect(() => readMarkdown(path)).toThrow();
  writeFileSync(path, card);
  symlinkSync(path, path + '-sym');
  expect(() => readMarkdown(path + '-sym')).toThrow();
  linkSync(path, path + '-hard');
  expect(() => readMarkdown(path)).toThrow();
});
