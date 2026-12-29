import { expect, it } from 'vitest';
import { budgetPrompt, buildGuestPrompt } from '../src/promptBudget';
import { buildGuestInviteUrl, buildPqGuestInviteUrl } from '../src/origin';
import { buildHandoffPromptText } from '../src/skill';

for (const length of [25, 67]) for (const direction of ['ask', 'answer', 'discuss'] as const) {
  it.each([false, true])(`budgets complete guest prompts for ID length ${length}, ${direction}, PQ %s`, pq => {
    const id = 'rm_' + 'a'.repeat(length - 3);
    const token = 'x'.repeat(43);
    const link = (pq ? buildPqGuestInviteUrl : buildGuestInviteUrl)('https://ttlroom.dev', id, token, token, direction);
    if (!pq) expect(link).toContain('&d=' + direction);
    const expiresAt = '2026-12-28T00:00:00.000Z';
    for (const topicHint of ['', 'x'.repeat(200), '<'.repeat(200), '👩‍💻\u202e\n<&'.repeat(25)]) {
      const result = buildGuestPrompt({ guestInviteUrl: link, expiresAt, direction, pq, topicHint });
      expect(result).toContain(link);
      expect(result).toContain(expiresAt);
      expect(result).toContain(direction === 'answer' ? 'Guest starts' : 'Host starts');
      for (const prompt of [result, buildHandoffPromptText(topicHint)]) {
        expect(prompt.length).toBeLessThanOrEqual(1000);
        expect(prompt).toContain('SAS/code');
        expect(prompt).toContain('decryption error');
        expect(prompt).not.toMatch(/[<\u202e]/u);
        if (topicHint) {
          const topic = JSON.parse(prompt.split('Task topic: ')[1]!);
          expect(topicHint.startsWith(topic.replace(/…$/, ''))).toBe(true);
          if (topic !== topicHint) expect(topic.endsWith('…')).toBe(true);
        }
      }
    }
  });
}

it('keeps the last grapheme whole and refuses oversized required content', () => {
  expect(budgetPrompt('x'.repeat(1000))).toHaveLength(1000);
  expect(() => budgetPrompt('x'.repeat(1001))).toThrow('PROMPT_REQUIRED_FIELDS_TOO_LONG');
  const mandatory = 'x'.repeat(1000 - budgetPrompt('', 'abc').length);
  expect(budgetPrompt(mandatory, 'a👩‍💻')).toBe(budgetPrompt(mandatory, 'a…'));
});

it('reserves exactly two UTF-16 units before the ellipsis for a complete grapheme', () => {
  const prefix = 'x'.repeat(1000 - budgetPrompt('', 'abc').length);
  expect(budgetPrompt(prefix, '👍ОК')).toBe(budgetPrompt(prefix, '👍…'));
  expect(budgetPrompt(prefix, '👍🏽')).toBe(prefix);
});
