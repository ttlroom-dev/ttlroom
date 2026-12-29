import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { envelopeBytes, faq, faqReply, renderFact, validFacts } from '../src/publicFaq.js';
import { preparePqPlaintext } from '../src/pqCrypto.js';
import { parseHostConfig, PublicResponder } from '../src/publicResponder.js';

const base = parseHostConfig(readFileSync(new URL('../examples/endpoint.example.json', import.meta.url), 'utf8'));
const descriptor = { ...base.descriptor, ru: base.descriptor.en };
const facts = [
  { id: 'first', q: ['hours', 'opening times', 'приём'], en: 'Nine', ru: 'Девять' },
  { id: 'second', q: ['books', 'holiday hours'], en: 'Two', ru: 'Две' },
];
const host = new PublicResponder(parseHostConfig(JSON.stringify({ ...base, descriptor, facts })));

it.each([
  ['Tell me about opening times.', 'Nine [card:first]'],
  ['Расскажите о теме «ПРИЕМ».', 'Nine [card:first]'],
  ['прие\u0308м', 'Nine [card:first]'],
  ['holiday hours', 'Two [card:second]'],
  ['hours opening times', 'Nine [card:first]'],
  ['books opening times', 'Which topic do you mean?'],
  ['unrelated', 'I have no approved answer for that.'],
  ['hours ttlh_', 'I have no approved answer for that.'],
])('agrees with the host for %s', async (question, expected) => {
  expect(faqReply(facts, question, false)).toBe(expected);
  for (const lang of ['en', 'ru'] as const) {
    expect((await host.respond(['books', question], lang)).text).toBe(faqReply(facts, question, lang === 'ru'));
  }
});

it('counts the serialized UTF-8 payload, attribution and authentication tag', () => {
  const text = renderFact('Ёж "привет" 🦔', 'first');
  expect(envelopeBytes(text)).toBe(Buffer.byteLength(JSON.stringify({ text, agentLabel: '', kind: 'msg' })) + 16);
  expect(envelopeBytes(text)).toBe(preparePqPlaintext({ text, agentLabel: '', kind: 'msg' }, 0).ciphertextBytes);
  const large = [{ ...facts[0]!, ru: '界'.repeat(420) }];
  expect(validFacts(large, descriptor)).toBe(true);
  expect(validFacts(large, { ...descriptor, maxEnvelopeBytes: 1024 })).toBe(false);
  expect(validFacts([{ ...facts[0]!, en: 'a'.repeat(421) }], descriptor)).toBe(false);
});

it('rejects collisions after folding ё and word order', () => {
  expect(faq(facts, 'приём books')).toEqual({ intent: 'clarify', clarifierId: 'topic' });
  for (const q of [['прием'], ['times opening'], ['...']]) {
    expect(validFacts([facts[0], { ...facts[1], q }], descriptor)).toBe(false);
  }
});
