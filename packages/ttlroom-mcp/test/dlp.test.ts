import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { bytesToBase64Url, generateRoomKeyBytes } from '../src/crypto';
import { scanOutboundDlp, type DlpCategory } from '../src/dlp';
import { buildGuestInviteUrl, buildWatchUrl } from '../src/origin';
import { RoomSessionStore } from '../src/session';
import { TTLRoomToolExecutor } from '../src/tools';

// Build synthetic canonical-format test vectors dynamically so no static secret literals exist in source.
function buildSyntheticSecrets(): Array<{ category: DlpCategory; sample: string }> {
  const b64Seg = (prefix: string, len: number) =>
    `${prefix}${'AbCdEf0123456789_-'.repeat(Math.ceil(len / 18)).slice(0, len)}`;

  return [
    {
      category: 'PEM_PRIVATE_KEY',
      sample: ['-----BEGIN', 'OPENSSH', 'PRIVATE KEY-----'].join(' '),
    },
    {
      category: 'PEM_PRIVATE_KEY',
      sample: ['-----BEGIN', 'RSA', 'PRIVATE KEY-----'].join(' '),
    },
    {
      category: 'OPENAI_API_KEY',
      sample: ['sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('-'),
    },
    {
      category: 'OPENAI_API_KEY',
      sample: ['sk', 'svcacct', 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6'].join('-'),
    },
    {
      category: 'OPENAI_API_KEY',
      sample: ['sk-', 'a'.repeat(20), 'T3BlbkFJ', 'b'.repeat(20)].join(''),
    },
    {
      category: 'ANTHROPIC_API_KEY',
      sample: ['sk', 'ant', 'api03', 'XyZ0123456789abcdefghijkLMNOPQ'].join('-'),
    },
    {
      category: 'GITHUB_TOKEN',
      sample: ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_'),
    },
    {
      category: 'GITHUB_TOKEN',
      sample: ['github', 'pat', '11ABCDEFG0123456789_xyz987654321'].join('_'),
    },
    {
      category: 'AWS_ACCESS_KEY_ID',
      sample: ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
    },
    {
      category: 'AWS_ACCESS_KEY_ID',
      sample: ['ASIA', '1234567890ABCDEF'].join(''),
    },
    {
      category: 'SLACK_TOKEN',
      sample: ['xoxb', '123456789012', 'abcdefghij123456'].join('-'),
    },
    {
      category: 'STRIPE_SECRET_KEY',
      sample: ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz'].join('_'),
    },
    {
      category: 'STRIPE_SECRET_KEY',
      sample: ['rk', 'live', '99ZyXwVuTsRqPoNmLkJiHgFeDcBa'].join('_'),
    },
    {
      category: 'GOOGLE_API_KEY',
      sample: ['AIza', 'SyD1234567890_AbCdEfGhIjKlMnOpQrStU'].join(''),
    },
    {
      category: 'BEARER_JWT',
      sample: [b64Seg('eyJ', 24), b64Seg('eyJ', 28), b64Seg('sig', 24)].join('.'),
    },
    {
      category: 'TELEGRAM_BOT_TOKEN',
      sample: ['123456789', ':', 'AA', 'HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1'].join(''),
    },
  ];
}

// Synthetic vectors whose trailing character is `-` or `_` (where `\b` previously failed).
function buildPunctuationEndingSecrets(): Array<{ category: DlpCategory; sample: string }> {
  return [
    {
      category: 'OPENAI_API_KEY',
      sample: ['sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0-'].join('-'),
    },
    {
      category: 'OPENAI_API_KEY',
      sample: ['sk', 'svcacct', 'Z9y8X7w6V5u4T3s2R1q0_'].join('-'),
    },
    {
      category: 'ANTHROPIC_API_KEY',
      sample: ['sk', 'ant', 'api03', 'XyZ0123456789abcdefg-'].join('-'),
    },
    {
      category: 'ANTHROPIC_API_KEY',
      sample: ['sk', 'ant', 'XyZ0123456789abcdefg_'].join('-'),
    },
    {
      category: 'GITHUB_TOKEN',
      sample: ['github', 'pat', '11ABCDEFG0123456789_xyz_'].join('_'),
    },
    {
      category: 'SLACK_TOKEN',
      sample: ['xoxb', '123456789012', 'abcdefghij-'].join('-'),
    },
    {
      category: 'GOOGLE_API_KEY',
      sample: ['AIza', 'SyD1234567890AbCdEfGhIjKlMnOpQrStU-'].join(''),
    },
    {
      category: 'GOOGLE_API_KEY',
      sample: ['AIza', 'SyD1234567890AbCdEfGhIjKlMnOpQrStU_'].join(''),
    },
    {
      category: 'BEARER_JWT',
      sample: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'AbCdEfGhIjKlMnOpQrSt-'].join(
        '.',
      ),
    },
    {
      category: 'BEARER_JWT',
      sample: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'AbCdEfGhIjKlMnOpQrSt_'].join(
        '.',
      ),
    },
    {
      category: 'TELEGRAM_BOT_TOKEN',
      sample: ['123456789', ':', 'AA', 'HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw-'].join(''),
    },
    {
      category: 'TELEGRAM_BOT_TOKEN',
      sample: ['1234567890', ':', 'AA', 'HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw_'].join(''),
    },
  ];
}

describe('ttlroom-mcp outbound DLP filter', () => {
  const syntheticSecrets = buildSyntheticSecrets();

  it('blocks all 10 canonical secret categories without echoing secret values', async () => {
    const seenCategories = new Set<DlpCategory>();

    for (const { category, sample } of syntheticSecrets) {
      const scan = scanOutboundDlp(`Please check this value: ${sample} in config.`);
      expect(scan.blocked).toBe(true);
      expect(scan.matchedCategories).toContain(category);
      seenCategories.add(category);
    }

    expect(seenCategories.size).toBe(10);

    // Verify ttlroom_send blocks BEFORE network fetch and NEVER leaks secret substring in response
    const fetchSpy = vi.fn();
    const store = new RoomSessionStore();
    const roomId = 'rm_DlpTestRoom1234567890';
    const expiresAtMs = Date.now() + 900_000;
    store.set({
      roomId,
      origin: 'https://ttlroom.dev',
      role: 'host',
      token: bytesToBase64Url(crypto.randomBytes(32)),
      keyBytes: generateRoomKeyBytes(),
      lastSeq: 0,
      ownSeqs: new Set<number>(),
      createdAt: new Date().toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      closed: false,
    });

    const executor = new TTLRoomToolExecutor({
      sessionStore: store,
      fetchFn: fetchSpy as unknown as typeof fetch,
    });

    for (const { category, sample } of syntheticSecrets) {
      const res = await executor.execute('ttlroom_send', {
        roomId,
        text: `context ${sample} end`,
      });
      expect(res.ok).toBe(false);
      expect(res.error).toBe('SECRET_DETECTED_BLOCKED');
      expect(res.matchedCategories).toContain(category);

      const serialized = JSON.stringify(res);
      expect(serialized).not.toContain(sample);
    }

    // Also blocks when secret is placed inside agentLabel
    const secretInLabel = syntheticSecrets[2]!.sample;
    const labelRes = await executor.execute('ttlroom_send', {
      roomId,
      text: 'Normal safe message text',
      agentLabel: secretInLabel,
    });
    expect(labelRes.ok).toBe(false);
    expect(labelRes.error).toBe('SECRET_DETECTED_BLOCKED');
    expect(JSON.stringify(labelRes)).not.toContain(secretInLabel);

    expect(fetchSpy).not.toHaveBeenCalled();
    store.zeroAll();
  });

  it('catches tokens ending in hyphen/underscore across JSON quotes, punctuation, newlines, and EOF', () => {
    const vectors = buildPunctuationEndingSecrets();
    const wrappers: Array<(token: string) => string> = [
      (t) => t, // bare EOF
      (t) => `{"token":"${t}"}`, // JSON double quotes
      (t) => `['${t}', 'other']`, // single quotes & comma
      (t) => `\`${t}\``, // markdown backticks
      (t) => `API_KEY=${t}\nNEXT=1`, // env assignment + newline
      (t) => `(${t});`, // parens & semicolon
      (t) => `Bearer ${t}.`, // trailing sentence period
    ];

    for (const { category, sample } of vectors) {
      for (const wrap of wrappers) {
        const text = wrap(sample);
        const scan = scanOutboundDlp(text);
        expect(
          scan.blocked,
          `Expected DLP block for ${category} in wrapper "${text.slice(0, 24)}..."`,
        ).toBe(true);
        expect(scan.matchedCategories).toContain(category);
      }
    }

    // Exact-length and boundary safety: longer identifier/slug wrapping should not match fixed-length patterns
    const overlongGoogle = ['AIza', 'SyD1234567890AbCdEfGhIjKlMnOpQrStUVX'].join(''); // 40 chars (36 after AIza)
    const overlongAws = ['AKIA', 'IOSFODNN7EXAMPLEZ'].join(''); // 21 chars
    const overlongTg = ['123456789', ':', 'AA', 'HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1X'].join(''); // 34 chars after AA
    const embeddedPrefix = ['my', 'sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4'].join('-');

    expect(scanOutboundDlp(overlongGoogle).blocked).toBe(false);
    expect(scanOutboundDlp(overlongAws).blocked).toBe(false);
    expect(scanOutboundDlp(overlongTg).blocked).toBe(false);
    expect(scanOutboundDlp(embeddedPrefix).blocked).toBe(false);
  });

  it('produces zero false positives on realistic engineering text, URLs, TTLRoom invites, and RU/EN specs', () => {
    const roomId = 'rm_SafeRoomId1234567890ab';
    const token = bytesToBase64Url(crypto.randomBytes(32));
    const key = bytesToBase64Url(generateRoomKeyBytes());
    const guestUrl = buildGuestInviteUrl('https://ttlroom.dev', roomId, token, key);
    const watchUrl = buildWatchUrl('https://ttlroom.dev', roomId, token, key);

    const safeCandidates = [
      // TypeScript / JS code snippets
      `export async function verifyWebhook(req: Request): Promise<Response> {
        const auth = req.headers.get('Authorization'); // e.g. Bearer <token>
        const sig = crypto.createHmac('sha256', env.WEBHOOK_SECRET).update(body).digest('hex');
        return new Response(JSON.stringify({ ok: true, sig }), { status: 200 });
      }`,
      // TTLRoom invite & watch URLs
      `Guest link: ${guestUrl}\nWatch+Burn link: ${watchUrl}`,
      // Complex HTTPS URLs with base64url query/hash segments and slugs
      'Docs: https://ttlroom.dev/mcp and https://api.example.com/v2/invoices/inv_01J9XYZABC-12345_67890?cursor=opaque_cursor_value_1234567890',
      // UUIDs & Git SHAs
      'Commit 9a1472a873b07f260c06a2481635c70ac29697be for request 550e8400-e29b-41d4-a716-446655440000 (short sha 9a1472a).',
      // Base64 non-JWT blobs & PEM public key (not private key!)
      'Public cert snippet: -----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...\n-----END PUBLIC KEY-----',
      'Encoded payload: SGVsbG8gd29ybGQsIHRoaXMgaXMgYSBiYXNlNjQgYmxvYg== and version v1.2.3-rc.1',
      // Two-part dotted string (not a 3-part JWT)
      'Header fragment only: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      // .env.example placeholders & test keys
      [
        'OPENAI_API_KEY=REPLACE_WITH_YOUR_OPENAI_KEY',
        'ANTHROPIC_API_KEY=REPLACE_WITH_ANTHROPIC_KEY',
        'GITHUB_TOKEN=ghp_placeholder_short',
        ['STRIPE_SECRET_KEY=sk_test', '51ExamplePlaceholderKey1234567890'].join('_'),
        'AWS_ACCESS_KEY_ID=REPLACE_WITH_AWS_KEY',
        'GOOGLE_API_KEY=AIza_placeholder_short',
        'TELEGRAM_BOT_TOKEN=123456789:REPLACE_WITH_BOT_TOKEN',
      ].join('\n'),
      // Markdown table & API contract
      `| Endpoint | Method | Status | Notes |
| --- | --- | --- | --- |
| /api/rooms | POST | 201 | Creates E2EE room |
| /api/rooms/:id/messages | GET | 200 | Long-poll up to 25s |`,
      // Russian & English long specification prose
      'Привет! Подготовил спецификацию интеграции фронтенда и бэкенда для нового модуля биллинга. Проверь, пожалуйста, поля `invoiceId`, `currency`, `expiresAt`, а также схему пагинации `cursor` / `limit` и коды ошибок 409 / 422. Let us align on idempotency keys and retry backoff before merging PR #412.',
    ];

    for (const candidate of safeCandidates) {
      const scan = scanOutboundDlp(candidate);
      expect(scan, `Unexpected DLP match on safe candidate: ${candidate.slice(0, 80)}`).toEqual({
        blocked: false,
        matchedCategories: [],
      });
    }

    // Stress-test 50 freshly generated TTLRoom invite/watch URLs to ensure random tokens/keys never false-positive
    for (let i = 0; i < 50; i += 1) {
      const randToken = bytesToBase64Url(crypto.randomBytes(32));
      const randKey = bytesToBase64Url(generateRoomKeyBytes());
      const randGuest = buildGuestInviteUrl('https://ttlroom.dev', roomId, randToken, randKey);
      const randWatch = buildWatchUrl('https://ttlroom.dev', roomId, randToken, randKey);
      expect(scanOutboundDlp(randGuest, randWatch).blocked).toBe(false);
    }
  });
});
