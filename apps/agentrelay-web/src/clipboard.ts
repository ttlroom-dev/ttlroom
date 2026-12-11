export interface ClipboardResult {
  ok: boolean;
}

export async function copyToClipboard(text: string): Promise<ClipboardResult> {
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return { ok: true };
    } catch {
      return { ok: false };
    }
  }
  return { ok: false };
}
