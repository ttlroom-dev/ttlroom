import type { DecryptedRoomMessage, EncryptionMode, Locale } from './types';

export interface FormatTranscriptOptions {
  roomId: string;
  topic?: string;
  encryptionMode: EncryptionMode;
  messages: readonly DecryptedRoomMessage[];
  exportedAt?: string;
  expiresAt?: string;
  closeReason?: string | null;
  locale?: Locale;
}

/**
 * Normalizes untrusted single-line metadata by collapsing line breaks, tabs, and Unicode line
 * separators into spaces, stripping ASCII control characters, and trimming outer whitespace.
 */
function normalizeSingleLineMetadata(raw: string): string {
  return raw
    .replace(/[\r\n\t\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
}

/**
 * Emits a single-line value as a dynamically delimited CommonMark/GFM inline code span:
 * - Normalizes line breaks, tabs, and ASCII control characters to a single line.
 * - Computes the longest contiguous run of backticks `k` in the normalized string.
 * - Wraps in backticks repeated `k + 1` times.
 * - Pads with a single leading & trailing space whenever the content starts or ends with a
 *   backtick or space, or is empty/whitespace-only, so CommonMark and extended GFM renderers
 *   always produce a literal `inlineCode` node with zero autolinks, emphasis, HTML, images,
 *   or backtick breakouts.
 */
export function formatInlineCodeSpan(raw: string): string {
  const normalized = raw
    .replace(/[\r\n\t\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '');
  const runs = normalized.match(/`+/g);
  let maxBacktickRun = 0;
  if (runs) {
    for (const run of runs) {
      if (run.length > maxBacktickRun) {
        maxBacktickRun = run.length;
      }
    }
  }
  const delimiter = '`'.repeat(maxBacktickRun + 1);
  const needsPadding =
    normalized.length === 0 ||
    /^\s+$/.test(normalized) ||
    normalized.startsWith('`') ||
    normalized.endsWith('`') ||
    normalized.startsWith(' ') ||
    normalized.endsWith(' ');
  return needsPadding
    ? `${delimiter} ${normalized} ${delimiter}`
    : `${delimiter}${normalized}${delimiter}`;
}

/**
 * Canonical room IDs (`rm_<alphanumeric>`) contain a single intraword underscore that is
 * inert in CommonMark/GFM; non-canonical IDs fall back to a dynamically delimited code span.
 */
function sanitizeRoomIdLiteral(roomId: string): string {
  return /^rm_[a-zA-Z0-9]{1,64}$/.test(roomId)
    ? roomId
    : formatInlineCodeSpan(normalizeSingleLineMetadata(roomId));
}

/**
 * Canonical UTC ISO-8601 timestamps are inert in CommonMark/GFM; any non-canonical value
 * falls back to a dynamically delimited code span.
 */
function sanitizeTimestampLiteral(raw: string): string {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(raw)
    ? raw
    : formatInlineCodeSpan(normalizeSingleLineMetadata(raw));
}

/**
 * Wraps untrusted message bodies inside a dynamic backtick code fence strictly longer
 * than any consecutive backtick run in the body so Markdown viewers treat the entire
 * message as literal text and cannot interpret inline HTML, links, or remote images.
 */
function fenceMarkdownBody(text: string): string {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const runs = normalized.match(/`+/g);
  let maxBacktickRun = 0;
  if (runs) {
    for (const run of runs) {
      if (run.length > maxBacktickRun) {
        maxBacktickRun = run.length;
      }
    }
  }
  const fence = '`'.repeat(Math.max(3, maxBacktickRun + 1));
  return `${fence}text\n${normalized}\n${fence}`;
}

export function formatTranscriptMarkdown(options: FormatTranscriptOptions): string {
  const {
    roomId,
    topic = '',
    encryptionMode,
    messages,
    exportedAt = new Date().toISOString(),
    expiresAt,
    closeReason,
    locale = 'en',
  } = options;

  const isRu = locale === 'ru';
  const safeRoomId = sanitizeRoomIdLiteral(roomId);
  const normalizedTopic = normalizeSingleLineMetadata(topic);
  const safeTopic = normalizedTopic ? formatInlineCodeSpan(normalizedTopic) : '';
  const normalizedCloseReason = closeReason ? normalizeSingleLineMetadata(closeReason) : '';
  const safeCloseReason = normalizedCloseReason ? formatInlineCodeSpan(normalizedCloseReason) : '';
  const modeLabel =
    encryptionMode === 'e2ee'
      ? 'E2EE Zero-Knowledge (AES-256-GCM)'
      : encryptionMode === 'pq_e2ee'
        ? 'PQ Hybrid Zero-Knowledge (ML-KEM-768 + X25519 + HKDF Ratchet)'
        : isRu
          ? 'TLS Ephemeral (только RAM)'
          : 'TLS Ephemeral (RAM only)';

  const lines: string[] = [
    isRu ? `# Стенограмма TTLRoom — ${safeRoomId}` : `# TTLRoom Transcript — ${safeRoomId}`,
    '',
    `- **${isRu ? 'Режим' : 'Mode'}:** ${modeLabel}`,
    `- **${isRu ? 'Экспортировано (UTC)' : 'Exported (UTC)'}:** ${sanitizeTimestampLiteral(exportedAt)}`,
  ];

  if (expiresAt) {
    lines.push(
      `- **${isRu ? 'Истекает (UTC)' : 'Expires (UTC)'}:** ${sanitizeTimestampLiteral(expiresAt)}`,
    );
  }
  if (safeCloseReason) {
    lines.push(`- **${isRu ? 'Причина закрытия' : 'Close reason'}:** ${safeCloseReason}`);
  }
  if (safeTopic) {
    lines.push(`- **${isRu ? 'Тема (локально)' : 'Topic (local)'}:** ${safeTopic}`);
  }

  lines.push(`- **${isRu ? 'Сообщений' : 'Messages'}:** ${messages.length}`, '', '---', '');

  if (messages.length === 0) {
    lines.push(isRu ? '_Сообщений пока нет._' : '_No messages recorded._', '');
    return lines.join('\n');
  }

  for (const msg of messages) {
    const roleLabel =
      msg.role === 'host'
        ? isRu
          ? 'ХОСТ'
          : 'HOST'
        : msg.role === 'guest'
          ? isRu
            ? 'ГОСТЬ'
            : 'GUEST'
          : msg.role === 'system'
            ? isRu
              ? 'СИСТЕМА'
              : 'SYSTEM'
            : formatInlineCodeSpan(normalizeSingleLineMetadata(String(msg.role).toUpperCase()));
    const normalizedAgent = msg.agent ? normalizeSingleLineMetadata(msg.agent) : '';
    const agentPart = normalizedAgent ? ` (${formatInlineCodeSpan(normalizedAgent)})` : '';
    const normalizedKind = msg.kind ? normalizeSingleLineMetadata(msg.kind) : '';
    const safeKind =
      normalizedKind && normalizedKind !== 'msg'
        ? /^[a-zA-Z0-9-]+$/.test(normalizedKind)
          ? normalizedKind
          : formatInlineCodeSpan(normalizedKind)
        : '';
    const kindPart = safeKind ? ` [${safeKind}]` : '';
    const safeCreatedAt = sanitizeTimestampLiteral(msg.createdAt);
    lines.push(`### #${msg.seq} ${roleLabel}${agentPart}${kindPart} — ${safeCreatedAt}`);
    lines.push('');
    if (msg.decryptError) {
      lines.push(
        fenceMarkdownBody(
          `${isRu ? 'Ошибка расшифровки' : 'Decryption error'}: ${msg.decryptError}`,
        ),
      );
    } else {
      lines.push(fenceMarkdownBody(msg.text));
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function downloadMarkdownFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
