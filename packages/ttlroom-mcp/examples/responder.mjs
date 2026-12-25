#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// A one-shot selector. Only the host can render the approved answers.
let input = '';
for await (const chunk of process.stdin.setEncoding('utf8')) {
  input += chunk;
  if (Buffer.byteLength(input) > 16_384) process.exit(1);
}
const { index, messages } = JSON.parse(input);
const text = messages.at(-1).toLowerCase();
const matches = index.filter(fact => fact.q.some(q => text.includes(q.toLowerCase())));
const result = matches.length === 1 ? { intent: 'answer', factIds: [matches[0].id] }
  : matches.length ? { intent: 'clarify', clarifierId: 'topic' } : { intent: 'refuse' };
process.stdout.write(JSON.stringify(result) + '\n');
