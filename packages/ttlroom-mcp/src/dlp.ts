export type DlpCategory =
  | 'PEM_PRIVATE_KEY'
  | 'OPENAI_API_KEY'
  | 'ANTHROPIC_API_KEY'
  | 'GITHUB_TOKEN'
  | 'AWS_ACCESS_KEY_ID'
  | 'SLACK_TOKEN'
  | 'STRIPE_SECRET_KEY'
  | 'GOOGLE_API_KEY'
  | 'BEARER_JWT'
  | 'TELEGRAM_BOT_TOKEN';

interface DlpRule {
  readonly category: DlpCategory;
  readonly patterns: readonly RegExp[];
}

/**
 * Narrow, high-precision outbound DLP rules across 10 canonical secret classes.
 * Matches ONLY unmistakable canonical secret formats — zero fuzzy/entropy/word heuristics.
 * Uses explicit token boundaries `(?<![A-Za-z0-9_-])` / `(?![A-Za-z0-9_-])` instead of `\b`
 * so tokens whose alphabet includes `-` or `_` are bounded accurately next to quotes,
 * JSON punctuation, whitespace, newlines, or EOF.
 */
const DLP_RULES: readonly DlpRule[] = Object.freeze([
  {
    category: 'PEM_PRIVATE_KEY',
    patterns: [/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/],
  },
  {
    category: 'OPENAI_API_KEY',
    patterns: [
      /(?<![A-Za-z0-9_-])sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
      /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}(?![A-Za-z0-9_-])/,
    ],
  },
  {
    category: 'ANTHROPIC_API_KEY',
    patterns: [/(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/],
  },
  {
    category: 'GITHUB_TOKEN',
    patterns: [
      /(?<![A-Za-z0-9_-])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}(?![A-Za-z0-9_-])/,
      /(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_-])/,
    ],
  },
  {
    category: 'AWS_ACCESS_KEY_ID',
    patterns: [/(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_-])/],
  },
  {
    category: 'SLACK_TOKEN',
    patterns: [/(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9_-])/],
  },
  {
    category: 'STRIPE_SECRET_KEY',
    patterns: [/(?<![A-Za-z0-9_-])(?:sk|rk)_live_[0-9A-Za-z]{20,}(?![A-Za-z0-9_-])/],
  },
  {
    category: 'GOOGLE_API_KEY',
    patterns: [/(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/],
  },
  {
    category: 'BEARER_JWT',
    patterns: [
      /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/,
    ],
  },
  {
    category: 'TELEGRAM_BOT_TOKEN',
    patterns: [/(?<![A-Za-z0-9_-])\d{8,10}:AA[0-9A-Za-z_-]{33}(?![A-Za-z0-9_-])/],
  },
]);

export interface DlpScanResult {
  blocked: boolean;
  matchedCategories: DlpCategory[];
}

/**
 * Scans one or more outbound text inputs for canonical secret formats.
 * Returns ONLY category names — never echoes matched substrings.
 */
export function scanOutboundDlp(...inputs: Array<string | undefined | null>): DlpScanResult {
  const matched = new Set<DlpCategory>();

  for (const input of inputs) {
    if (typeof input !== 'string' || input.length === 0) {
      continue;
    }
    for (const rule of DLP_RULES) {
      if (matched.has(rule.category)) {
        continue;
      }
      for (const pattern of rule.patterns) {
        if (pattern.test(input)) {
          matched.add(rule.category);
          break;
        }
      }
    }
  }

  return {
    blocked: matched.size > 0,
    matchedCategories: Array.from(matched),
  };
}
