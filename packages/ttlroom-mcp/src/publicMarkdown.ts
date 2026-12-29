// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, openSync, readSync, writeFileSync } from 'node:fs';
import { HostError } from './publicLedger.js';
import { parseFaqDraft, type Fact } from './faqDraft.js';

const limit = 64 * 1024;
function invalid(): never { throw new HostError('INVALID_MARKDOWN'); }

export function readMarkdown(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > limit) invalid();
    const bytes = Buffer.alloc(limit + 1);
    let size = 0;
    while (size <= limit) {
      const count = readSync(fd, bytes, size, bytes.length - size, null);
      if (!count) break;
      size += count;
    }
    if (size > limit) invalid();
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size));
  } finally { closeSync(fd); }
}

export function parseMarkdown(source: string): Fact[] {
  try { return parseFaqDraft(source).cards.map(({ chip, chipRu, ...fact }) => fact); }
  catch (error) { throw new HostError((error as Error).message); }
}

export function writeDraft(path: string, source: string) {
  const fd = openSync(path, 'wx', 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, source);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}
