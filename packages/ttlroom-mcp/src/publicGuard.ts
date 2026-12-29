import { credential } from './credentialPatterns.js';
import { scanOutboundDlp } from './dlp.js';

export function publicSecret(...inputs: string[]): boolean {
  return inputs.some(text => credential(text) || /ttlh_|[#&](?:g|k|h|p)=[A-Za-z0-9_-]{43}/.test(text)) ||
    scanOutboundDlp(...inputs).blocked;
}

// The studio and the selector must agree on which topic labels are distinct.
export function faqTerms(text: string): string[] {
  return [...new Set(text.normalize('NFC').toLowerCase().match(/[\p{L}\p{N}]+/gu))].sort();
}
