/**
 * ZeroLeakRedactor — Core AI Agent PII & Secret Firewall Engine.
 *
 * Pure TypeScript / Node.js built-ins only (zero external runtime dependencies).
 * Designed to sit directly before OpenAI / Anthropic / Gemini / HTTP Request nodes in n8n.
 *
 * Capabilities:
 * - Redacts LLM/Cloud/SaaS API keys (OpenAI, Anthropic, Stripe, GitHub, Slack, Google, AWS, PEM private keys, DB credentials)
 * - Redacts JWTs & Bearer/Basic authorization tokens
 * - Redacts Luhn-verified credit cards with valid IIN prefixes (zero false positives on timestamps/IDs)
 * - Redacts emails, ISO 13616 Mod-97 verified IBANs, and EU/DACH/international phone numbers
 * - Recursively sanitizes nested URL query & hash fragment secrets, URL userinfo, and stringified JSON
 * - Produces structured `redactionManifest`, deterministic SHA-256 `auditHash`, and `failOnSecret` verdict
 */

import { createHash } from 'node:crypto';

export type RedactionSeverity = 'critical' | 'high' | 'medium';

export interface RedactionEntry {
  path: string;
  category: string;
  severity: RedactionSeverity;
  previewLength: number;
}

export interface RedactionManifest {
  totalRedactions: number;
  criticalSecretCount: number;
  highRiskCount: number;
  piiCount: number;
  countsByCategory: Record<string, number>;
  severityCounts: Record<RedactionSeverity, number>;
  fieldsRedacted: string[];
  entries: RedactionEntry[];
  entriesTruncated: boolean;
  zeroLeakVerified: boolean;
  redactedAt: string;
}

export interface CustomPatternRule {
  name: string;
  pattern: string;
  flags?: string;
  severity?: RedactionSeverity;
}

export interface RedactorOptions {
  redactSecrets?: boolean;
  redactPii?: boolean;
  redactPayment?: boolean;
  redactUrls?: boolean;
  failOnSecret?: boolean;
  pseudonymize?: boolean;
  allowlistKeys?: string[];
  customPatterns?: CustomPatternRule[];
  timestampOverride?: string;
  maxDepth?: number;
}

export interface RedactionResult<T = unknown> {
  redacted: T;
  blocked: boolean;
  containsCriticalSecret: boolean;
  riskLevel: 'CLEAN' | 'LOW' | 'HIGH' | 'CRITICAL';
  redactionManifest: RedactionManifest;
  auditHash: string;
}

const REDACTION_MARKER_RE = /^(?:(?:Bearer|Basic)\s+)?\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{8})?\]$/;

const CRITICAL_CATEGORIES = new Set<string>([
  'API_KEY',
  'API_KEY_FIELD',
  'AWS_ACCESS_KEY',
  'AUTH_HEADER',
  'BEARER_TOKEN',
  'COOKIE',
  'CREDIT_CARD',
  'CUSTOM_SECRET',
  'DB_CREDENTIALS',
  'GITHUB_TOKEN',
  'GOOGLE_API_KEY',
  'INLINE_SECRET',
  'JWT',
  'PASSWORD_FIELD',
  'PAYMENT_FIELD',
  'PRIVATE_KEY',
  'QUERY_SECRET',
  'SECRET_TOKEN',
  'SLACK_TOKEN',
  'STRIPE_KEY',
  'URL_CREDENTIALS',
]);

const HIGH_CATEGORIES = new Set<string>([
  'IBAN',
  'PII_FIELD',
]);

function categorySeverity(category: string, override?: RedactionSeverity): RedactionSeverity {
  if (override) return override;
  if (CRITICAL_CATEGORIES.has(category)) return 'critical';
  if (HIGH_CATEGORIES.has(category)) return 'high';
  return 'medium';
}

const SENSITIVE_FIELD_PATTERNS: ReadonlyArray<{
  re: RegExp;
  category: string;
  group: 'secret' | 'pii' | 'payment';
}> = [
  { re: /^(?:user_?)?pass(?:word|wd|phrase)?$/i, category: 'PASSWORD_FIELD', group: 'secret' },
  { re: /^(?:new|old|current|confirm)_?pass(?:word|wd)?$/i, category: 'PASSWORD_FIELD', group: 'secret' },
  { re: /^(?:authorization|auth[-_]?header|proxy[-_]?authorization)$/i, category: 'AUTH_HEADER', group: 'secret' },
  { re: /^(?:set[-_]?)?cookies?$/i, category: 'COOKIE', group: 'secret' },
  {
    re: /^(?:x[-_]?api[-_]?key|x[-_]?auth[-_]?token|x[-_]?access[-_]?token|x[-_]?refresh[-_]?token|x[-_]?session[-_]?token|x[-_]?csrf[-_]?token|x[-_]?xsrf[-_]?token|x[-_]?secret(?:[-_]?key)?|x[-_]?amz[-_]?(?:security[-_]?token|credential|signature)|x[-_]?goog[-_]?api[-_]?key|x[-_]?stripe[-_]?signature|stripe[-_]?signature|private[-_]?token|apikey)$/i,
    category: 'API_KEY_FIELD',
    group: 'secret',
  },
  {
    re: /^(?:access|refresh|id|auth|session|csrf|xsrf|bearer|oauth|api|private|secret)[-_]?token$/i,
    category: 'SECRET_TOKEN',
    group: 'secret',
  },
  {
    re: /^(?:token|jwt|session[-_]?id|sid|phpsessid|jsessionid)$/i,
    category: 'SECRET_TOKEN',
    group: 'secret',
  },
  {
    re: /^(?:api[-_]?key|secret[-_]?key|private[-_]?key|client[-_]?secret|app[-_]?secret|webhook[-_]?secret|signing[-_]?secret|aws[-_]?secret(?:[-_]?access[-_]?key)?|encryption[-_]?key|master[-_]?key|secret)$/i,
    category: 'API_KEY_FIELD',
    group: 'secret',
  },
  {
    re: /^(?:credit[-_]?card|card[-_]?num(?:ber)?|cc[-_]?num(?:ber)?|pan|cvv|cvc|csc|security[-_]?code|card[-_]?pin)$/i,
    category: 'PAYMENT_FIELD',
    group: 'payment',
  },
  { re: /^(?:iban|bank[-_]?account[-_]?iban)$/i, category: 'IBAN', group: 'payment' },
  { re: /^(?:e[-_]?mail|user[-_]?email|contact[-_]?email|billing[-_]?email)$/i, category: 'EMAIL', group: 'pii' },
  { re: /^(?:phone|phone[-_]?number|mobile|tel|telephone)$/i, category: 'PHONE', group: 'pii' },
  { re: /^(?:ssn|social[-_]?security(?:[-_]?number)?|tax[-_]?id|passport[-_]?number|steuer[-_]?id)$/i, category: 'PII_FIELD', group: 'pii' },
];

const SENSITIVE_QUERY_KEYS = new Set<string>([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'auth_token',
  'authorization',
  'api_key',
  'apikey',
  'key',
  'secret',
  'client_secret',
  'private_key',
  'password',
  'passwd',
  'pwd',
  'pass',
  'session',
  'session_id',
  'sid',
  'jwt',
  'cookie',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
  'webhook_secret',
  'code',
]);

const SENSITIVE_QUERY_PII_KEYS = new Set<string>([
  'email',
  'user_email',
  'phone',
  'iban',
  'ssn',
]);

const SENSITIVE_QUERY_PAYMENT_KEYS = new Set<string>([
  'credit_card',
  'card_number',
  'cvv',
  'cvc',
  'pan',
]);

const IBAN_COUNTRY_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
  BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22,
  DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
  GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27,
  MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
};

/**
 * Validates a digit sequence using ISO/IEC 7812 Luhn checksum + known card network IIN prefixes.
 */
export function isValidCreditCard(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  // Require valid payment network IIN prefix to avoid false positives on timestamps/tracking numbers
  const validPrefix =
    /^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digits) || // Visa (13, 16, 19)
    /^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits) || // Mastercard (16)
    /^3[47]\d{13}$/.test(digits) || // Amex (15)
    /^(?:6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits) || // Discover (16)
    /^3(?:0[0-5]|[68]\d)\d{11}$/.test(digits) || // Diners Club (14)
    /^35(?:2[89]|[3-8]\d)\d{12}$/.test(digits) || // JCB (16)
    /^(?:50|5[6-9]|6\d)\d{11,17}$/.test(digits); // Maestro / UnionPay (13-19)

  if (!validPrefix) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Validates an IBAN using ISO 13616 country length + Mod-97 checksum (BigInt exact).
 */
export function isValidIban(raw: string): boolean {
  const compact = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const country = compact.slice(0, 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[country];
  if (expectedLen !== undefined && compact.length !== expectedLen) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let numeric = '';
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    numeric += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  return BigInt(numeric) % 97n === 1n;
}

interface InternalTracker {
  countsByCategory: Record<string, number>;
  severityCounts: Record<RedactionSeverity, number>;
  fieldsRedacted: Set<string>;
  entries: RedactionEntry[];
  entriesTruncated: boolean;
  totalRedactions: number;
  criticalSecretCount: number;
  highRiskCount: number;
  piiCount: number;
  record(category: string, path: string, rawLength: number, severityOverride?: RedactionSeverity): void;
}

function createTracker(): InternalTracker {
  const tracker: InternalTracker = {
    countsByCategory: {},
    severityCounts: { critical: 0, high: 0, medium: 0 },
    fieldsRedacted: new Set<string>(),
    entries: [],
    entriesTruncated: false,
    totalRedactions: 0,
    criticalSecretCount: 0,
    highRiskCount: 0,
    piiCount: 0,
    record(category, path, rawLength, severityOverride) {
      const severity = categorySeverity(category, severityOverride);
      tracker.totalRedactions += 1;
      tracker.countsByCategory[category] = (tracker.countsByCategory[category] ?? 0) + 1;
      tracker.severityCounts[severity] += 1;
      if (severity === 'critical') tracker.criticalSecretCount += 1;
      else if (severity === 'high') tracker.highRiskCount += 1;
      else tracker.piiCount += 1;

      if (path) tracker.fieldsRedacted.add(path);
      if (tracker.entries.length < 200) {
        tracker.entries.push({
          path: path || '$',
          category,
          severity,
          previewLength: rawLength,
        });
      } else {
        tracker.entriesTruncated = true;
      }
    },
  };
  return tracker;
}

function formatMarker(category: string, rawValue: string, pseudonymize: boolean): string {
  if (!pseudonymize) return `[REDACTED:${category}]`;
  const tag = createHash('sha256').update(`${category}:${rawValue}`).digest('hex').slice(0, 8);
  return `[REDACTED:${category}:${tag}]`;
}

function isAlreadyRedacted(val: unknown): boolean {
  return typeof val === 'string' && REDACTION_MARKER_RE.test(val.trim());
}

interface CompiledCustomRule {
  category: string;
  re: RegExp;
  severity: RedactionSeverity;
}

function compileCustomRules(rules: CustomPatternRule[] | undefined): CompiledCustomRule[] {
  if (!rules || rules.length === 0) return [];
  const compiled: CompiledCustomRule[] = [];
  for (const rule of rules.slice(0, 25)) {
    if (!rule.pattern || rule.pattern.length > 256) continue;
    const safeName = (rule.name || 'CUSTOM_SECRET')
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, '_')
      .slice(0, 32);
    const rawFlags = (rule.flags ?? 'g').replace(/[^gimsu]/g, '');
    const flags = rawFlags.includes('g') ? rawFlags : `${rawFlags}g`;
    compiled.push({
      category: safeName || 'CUSTOM_SECRET',
      re: new RegExp(rule.pattern, flags),
      severity: rule.severity ?? 'critical',
    });
  }
  return compiled;
}

interface EffectiveConfig {
  redactSecrets: boolean;
  redactPii: boolean;
  redactPayment: boolean;
  redactUrls: boolean;
  pseudonymize: boolean;
  allowlistKeys: Set<string>;
  customRules: CompiledCustomRule[];
  maxDepth: number;
}

function matchSensitiveField(
  key: string,
  cfg: EffectiveConfig,
): { category: string; group: 'secret' | 'pii' | 'payment' } | null {
  const clean = key.trim();
  if (cfg.allowlistKeys.has(clean.toLowerCase())) return null;
  for (const item of SENSITIVE_FIELD_PATTERNS) {
    if (item.group === 'secret' && !cfg.redactSecrets) continue;
    if (item.group === 'pii' && !cfg.redactPii) continue;
    if (item.group === 'payment' && !cfg.redactPayment) continue;
    if (item.re.test(clean)) return { category: item.category, group: item.group };
  }
  return null;
}

function tryDecodeUrlComponent(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

function sanitizeQueryString(
  rawQuery: string,
  tracker: InternalTracker,
  cfg: EffectiveConfig,
  fieldPath: string,
  urlDepth: number,
): { query: string; changed: boolean } {
  const parts = rawQuery.split('&');
  const rebuilt: string[] = [];
  let changed = false;

  for (const part of parts) {
    if (part.length === 0) {
      rebuilt.push(part);
      continue;
    }
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
    const decodedKey = tryDecodeUrlComponent(rawKey);
    const decodedVal = tryDecodeUrlComponent(rawVal);
    const lowerKey = decodedKey.toLowerCase();

    if (isAlreadyRedacted(decodedVal)) {
      rebuilt.push(eqIdx >= 0 ? `${rawKey}=${decodedVal}` : rawKey);
      continue;
    }

    if (cfg.allowlistKeys.has(lowerKey)) {
      rebuilt.push(part);
      continue;
    }

    let sensitiveCategory: string | null = null;
    if (cfg.redactSecrets && SENSITIVE_QUERY_KEYS.has(lowerKey)) {
      sensitiveCategory = 'QUERY_SECRET';
    } else if (cfg.redactPii && SENSITIVE_QUERY_PII_KEYS.has(lowerKey)) {
      sensitiveCategory = lowerKey.includes('email') ? 'EMAIL' : lowerKey === 'phone' ? 'PHONE' : 'PII_FIELD';
    } else if (cfg.redactPayment && SENSITIVE_QUERY_PAYMENT_KEYS.has(lowerKey)) {
      sensitiveCategory = 'PAYMENT_FIELD';
    } else {
      const matched = matchSensitiveField(decodedKey, cfg);
      if (matched) sensitiveCategory = matched.category === 'EMAIL' ? 'EMAIL' : 'QUERY_SECRET';
    }

    if (sensitiveCategory && rawVal.length > 0) {
      tracker.record(sensitiveCategory, `${fieldPath}?${decodedKey}`, decodedVal.length);
      rebuilt.push(`${rawKey}=${formatMarker(sensitiveCategory, decodedVal, cfg.pseudonymize)}`);
      changed = true;
      continue;
    }

    if (eqIdx >= 0 && decodedVal.length > 0) {
      // Check double-encoded nested URLs inside non-sensitive params (e.g. ?redirect=https%3A%2F%2F...)
      const cleanedVal = redactStringValue(
        decodedVal,
        tracker,
        cfg,
        `${fieldPath}?${decodedKey}`,
        urlDepth + 1,
      );
      if (cleanedVal !== decodedVal) {
        const reencoded = isAlreadyRedacted(cleanedVal)
          ? cleanedVal
          : encodeURIComponent(cleanedVal);
        rebuilt.push(`${rawKey}=${reencoded}`);
        changed = true;
      } else {
        rebuilt.push(part);
      }
    } else {
      rebuilt.push(part);
    }
  }

  return { query: rebuilt.join('&'), changed };
}

function redactParsedUrl(
  rawUrl: string,
  tracker: InternalTracker,
  cfg: EffectiveConfig,
  fieldPath: string,
  urlDepth: number,
): string {
  if (!cfg.redactUrls || urlDepth > 5) return rawUrl;

  let parsed: URL;
  let isRelative = false;
  try {
    parsed = new URL(rawUrl);
  } catch {
    if ((rawUrl.startsWith('/') || rawUrl.includes('?')) && !/\s/.test(rawUrl)) {
      try {
        parsed = new URL(rawUrl, 'https://veristack.local');
        isRelative = true;
      } catch {
        return rawUrl;
      }
    } else {
      return rawUrl;
    }
  }

  let changed = false;

  // 1. Userinfo (user:pass@host)
  let authPrefix = '';
  if (cfg.redactSecrets && (parsed.username || parsed.password)) {
    const rawCreds = `${parsed.username}:${parsed.password}`;
    tracker.record('URL_CREDENTIALS', `${fieldPath}.auth`, rawCreds.length);
    authPrefix = `${formatMarker('URL_CREDENTIALS', rawCreds, cfg.pseudonymize)}@`;
    changed = true;
  } else if (parsed.username || parsed.password) {
    authPrefix = `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@`;
  }

  // 2. Path inline secrets
  let pathname = parsed.pathname;
  if (pathname && pathname !== '/') {
    const cleanPath = redactInlinePatterns(pathname, tracker, cfg, `${fieldPath}.path`);
    if (cleanPath !== pathname) {
      pathname = cleanPath;
      changed = true;
    }
  }

  // 3. Query string parameters (including nested URLs)
  let search = parsed.search;
  if (search && search.length > 1) {
    const sanitized = sanitizeQueryString(
      search.slice(1),
      tracker,
      cfg,
      fieldPath,
      urlDepth,
    );
    if (sanitized.changed) {
      search = `?${sanitized.query}`;
      changed = true;
    }
  }

  // 4. Hash fragment secrets (e.g., OAuth implicit flow #access_token=...&id_token=...)
  let hash = parsed.hash;
  if (hash && hash.length > 1) {
    const fragBody = hash.slice(1);
    if (fragBody.includes('=')) {
      const sanitizedFrag = sanitizeQueryString(
        fragBody,
        tracker,
        cfg,
        `${fieldPath}#`,
        urlDepth,
      );
      if (sanitizedFrag.changed) {
        hash = `#${sanitizedFrag.query}`;
        changed = true;
      }
    } else {
      const cleanFrag = redactInlinePatterns(fragBody, tracker, cfg, `${fieldPath}#`);
      if (cleanFrag !== fragBody) {
        hash = `#${cleanFrag}`;
        changed = true;
      }
    }
  }

  if (!changed) return rawUrl;
  if (isRelative) {
    return `${pathname}${search}${hash}`;
  }
  return `${parsed.protocol}//${authPrefix}${parsed.host}${pathname}${search}${hash}`;
}

function redactInlinePatterns(
  input: string,
  tracker: InternalTracker,
  cfg: EffectiveConfig,
  fieldPath: string,
): string {
  let out = input;

  if (cfg.redactSecrets) {
    // 1. Private key PEM blocks (full block or header)
    out = out.replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      (m) => {
        tracker.record('PRIVATE_KEY', fieldPath, m.length);
        return formatMarker('PRIVATE_KEY', m, cfg.pseudonymize);
      },
    );
    out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, (m) => {
      tracker.record('PRIVATE_KEY', fieldPath, m.length);
      return formatMarker('PRIVATE_KEY', m, cfg.pseudonymize);
    });

    // 2. Database & service connection strings with embedded passwords
    out = out.replace(
      /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|ftp|sftp):\/\/)([^:\s/@]+):([^@\s/]+)@([^\s"'<>]+)/gi,
      (m, proto: string, _user: string, _pass: string, hostPart: string) => {
        tracker.record('DB_CREDENTIALS', fieldPath, m.length);
        return `${proto}${formatMarker('DB_CREDENTIALS', m, cfg.pseudonymize)}@${hostPart}`;
      },
    );

    // 3. Bearer / Basic Authorization tokens
    out = out.replace(
      /\b(Bearer|Basic)\s+(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{12,})/g,
      (m, scheme: string, tok: string) => {
        tracker.record('BEARER_TOKEN', fieldPath, tok.length);
        return `${scheme} ${formatMarker('BEARER_TOKEN', tok, cfg.pseudonymize)}`;
      },
    );

    // 4. JWTs (3-segment base64url starting with eyJ)
    out = out.replace(
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      (m) => {
        tracker.record('JWT', fieldPath, m.length);
        return formatMarker('JWT', m, cfg.pseudonymize);
      },
    );

    // 5. Stripe / webhook secret keys (sk_live_, sk_test_, rk_live_, whsec_)
    out = out.replace(/\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g, (m) => {
      tracker.record('STRIPE_KEY', fieldPath, m.length);
      return formatMarker('STRIPE_KEY', m, cfg.pseudonymize);
    });
    out = out.replace(/\bwhsec_[0-9A-Za-z]{16,}\b/g, (m) => {
      tracker.record('API_KEY', fieldPath, m.length);
      return formatMarker('API_KEY', m, cfg.pseudonymize);
    });

    // 6. OpenAI / Anthropic style sk- keys (sk-ant-..., sk-proj-..., sk-...)
    out = out.replace(/\bsk-(?:ant-(?:api\d{2}-)?|proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, (m) => {
      tracker.record('API_KEY', fieldPath, m.length);
      return formatMarker('API_KEY', m, cfg.pseudonymize);
    });

    // 7. GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_)
    out = out.replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g, (m) => {
      tracker.record('GITHUB_TOKEN', fieldPath, m.length);
      return formatMarker('GITHUB_TOKEN', m, cfg.pseudonymize);
    });

    // 8. Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)
    out = out.replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, (m) => {
      tracker.record('SLACK_TOKEN', fieldPath, m.length);
      return formatMarker('SLACK_TOKEN', m, cfg.pseudonymize);
    });

    // 9. Google API keys (AIza...)
    out = out.replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, (m) => {
      tracker.record('GOOGLE_API_KEY', fieldPath, m.length);
      return formatMarker('GOOGLE_API_KEY', m, cfg.pseudonymize);
    });

    // 10. AWS Access Key IDs
    out = out.replace(/\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, (m) => {
      tracker.record('AWS_ACCESS_KEY', fieldPath, m.length);
      return formatMarker('AWS_ACCESS_KEY', m, cfg.pseudonymize);
    });

    // 11. Inline key=value / key: value secrets in free text
    out = out.replace(
      /\b(api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|webhook[_-]?secret|private[_-]?key|password|passwd|pwd)\s*([:=])\s*(["']?)(?!\[REDACTED:)([^\s"',;}\]]{6,})\3/gi,
      (_m, keyName: string, sep: string, quote: string, val: string) => {
        tracker.record('INLINE_SECRET', `${fieldPath}.${keyName}`, val.length);
        return `${keyName}${sep}${quote}${formatMarker('INLINE_SECRET', val, cfg.pseudonymize)}${quote}`;
      },
    );
  }

  // 12. Custom user regex rules
  for (const rule of cfg.customRules) {
    rule.re.lastIndex = 0;
    out = out.replace(rule.re, (m) => {
      if (isAlreadyRedacted(m)) return m;
      tracker.record(rule.category, fieldPath, m.length, rule.severity);
      return formatMarker(rule.category, m, cfg.pseudonymize);
    });
  }

  // 13. Credit card numbers (Luhn + IIN verified)
  if (cfg.redactPayment) {
    out = out.replace(/(?<![\dA-Za-z])(?:\d[ -]?){13,19}(?![\dA-Za-z])/g, (m) => {
      const trimmed = m.trim();
      if (!isValidCreditCard(trimmed)) return m;
      const leadSpace = m.slice(0, m.indexOf(trimmed));
      const trailSpace = m.slice(m.indexOf(trimmed) + trimmed.length);
      tracker.record('CREDIT_CARD', fieldPath, trimmed.length);
      return `${leadSpace}${formatMarker('CREDIT_CARD', trimmed, cfg.pseudonymize)}${trailSpace}`;
    });

    // 14. IBANs (ISO 13616 Mod-97 verified)
    out = out.replace(
      /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g,
      (m) => {
        if (!isValidIban(m)) return m;
        tracker.record('IBAN', fieldPath, m.length);
        return formatMarker('IBAN', m, cfg.pseudonymize);
      },
    );
  }

  // 15. PII: Emails & Phone numbers
  if (cfg.redactPii) {
    out = out.replace(
      /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g,
      (m) => {
        tracker.record('EMAIL', fieldPath, m.length);
        return formatMarker('EMAIL', m, cfg.pseudonymize);
      },
    );

    // Phone numbers: international E.164 (+49..., +84..., +1...) or 00CC... or formatted local numbers with area code
    out = out.replace(
      /(?<![A-Za-z0-9._-])(?:\+\d{1,3}|00\d{2})[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d{2,5}(?:[\s./-]?\d{2,5}){1,4}(?![A-Za-z0-9._-])|(?<![A-Za-z0-9._-])\(0\d{1,4}\)[\s.-]?\d{3,5}[\s.-]?\d{2,5}(?![A-Za-z0-9._-])|(?<![A-Za-z0-9._-])0\d{2,4}[/-]\d{5,9}(?![A-Za-z0-9._-])/g,
      (m) => {
        const digitsOnly = m.replace(/\D/g, '');
        if (digitsOnly.length < 8 || digitsOnly.length > 15) return m;
        // Guard against ISO dates like 2026-12-26 or version strings
        if (/^\d{4}-\d{2}-\d{2}$/.test(m.trim())) return m;
        tracker.record('PHONE', fieldPath, m.length);
        return formatMarker('PHONE', m, cfg.pseudonymize);
      },
    );
  }

  return out;
}

function redactStringValue(
  raw: string,
  tracker: InternalTracker,
  cfg: EffectiveConfig,
  fieldPath: string,
  urlDepth: number,
): string {
  if (raw.length === 0 || isAlreadyRedacted(raw)) return raw;

  // Handle stringified JSON embedded inside string fields (e.g. webhook body / LLM tool args)
  const trimmed = raw.trim();
  if (
    urlDepth <= 2 &&
    ((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']')))
  ) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const beforeCount = tracker.totalRedactions;
      const cleaned = redactAny(parsed, tracker, cfg, `${fieldPath}.json`, 0, new WeakSet());
      if (tracker.totalRedactions > beforeCount) {
        return JSON.stringify(cleaned);
      }
      return raw;
    } catch {
      // Not valid JSON; continue with URL + inline text redaction
    }
  }

  let out = raw;

  // Handle standalone URL, percent-encoded nested URL, or embedded http(s):// URLs inside text
  if (cfg.redactUrls && urlDepth <= 5) {
    if (/^https?:\/\/\S+$/i.test(trimmed)) {
      out = redactParsedUrl(trimmed, tracker, cfg, fieldPath, urlDepth);
    } else if (/^https?%3A%2F%2F\S+$/i.test(trimmed)) {
      const decoded = tryDecodeUrlComponent(trimmed);
      if (decoded !== trimmed && /^https?:\/\//i.test(decoded)) {
        out = redactParsedUrl(decoded, tracker, cfg, fieldPath, urlDepth + 1);
      }
    } else if (/https?:\/\//i.test(out)) {
      out = out.replace(/https?:\/\/[^\s"'<>)\]]+/gi, (urlMatch) => {
        const trailingMatch = /[.,;:]+$/.exec(urlMatch);
        const coreUrl = trailingMatch
          ? urlMatch.slice(0, urlMatch.length - trailingMatch[0].length)
          : urlMatch;
        const suffix = trailingMatch ? trailingMatch[0] : '';
        return `${redactParsedUrl(coreUrl, tracker, cfg, fieldPath, urlDepth)}${suffix}`;
      });
    } else if (/^\/[^\s?]*\?[^\s]+$/.test(trimmed)) {
      out = redactParsedUrl(trimmed, tracker, cfg, fieldPath, urlDepth);
    }
  }

  return redactInlinePatterns(out, tracker, cfg, fieldPath);
}

function redactAny(
  value: unknown,
  tracker: InternalTracker,
  cfg: EffectiveConfig,
  fieldPath: string,
  depth: number,
  seen: WeakSet<object>,
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return redactStringValue(value, tracker, cfg, fieldPath, 0);
  }
  if (typeof value !== 'object') return value;

  if (depth >= cfg.maxDepth) {
    return '[REDACTED:MAX_DEPTH_EXCEEDED]';
  }
  if (seen.has(value)) {
    return '[REDACTED:CIRCULAR_REF]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    const res = value.map((item, idx) =>
      redactAny(item, tracker, cfg, `${fieldPath}[${idx}]`, depth + 1, seen),
    );
    seen.delete(value);
    return res;
  }

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    const childPath = fieldPath ? `${fieldPath}.${key}` : key;
    const sensitive = matchSensitiveField(key, cfg);

    if (sensitive && val !== null && val !== undefined && val !== '') {
      if (typeof val === 'string') {
        if (isAlreadyRedacted(val)) {
          out[key] = val;
        } else if (sensitive.category === 'AUTH_HEADER') {
          const schemeMatch = /^(Bearer|Basic)\s+(.+)$/i.exec(val.trim());
          tracker.record('AUTH_HEADER', childPath, val.length);
          out[key] = schemeMatch
            ? `${schemeMatch[1]} ${formatMarker('AUTH_HEADER', schemeMatch[2]!, cfg.pseudonymize)}`
            : formatMarker('AUTH_HEADER', val, cfg.pseudonymize);
        } else {
          tracker.record(sensitive.category, childPath, val.length);
          out[key] = formatMarker(sensitive.category, val, cfg.pseudonymize);
        }
        continue;
      }
      if (typeof val === 'number') {
        const s = String(val);
        tracker.record(sensitive.category, childPath, s.length);
        out[key] = formatMarker(sensitive.category, s, cfg.pseudonymize);
        continue;
      }
    }

    out[key] = redactAny(val, tracker, cfg, childPath, depth + 1, seen);
  }
  seen.delete(value);
  return out;
}

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${canonicalStringify((value as Record<string, unknown>)[k])}`)
    .join(',')}}`;
}

/**
 * Verifies no critical raw secret patterns survive in the serialized redacted payload.
 */
function verifyZeroLeakResidual(serialized: string, cfg: EffectiveConfig): boolean {
  if (!cfg.redactSecrets) return true;
  const residualPatterns: RegExp[] = [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
    /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
    /\bsk-(?:ant-(?:api\d{2}-)?|proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/,
    /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/,
    /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
    /\bAIza[0-9A-Za-z_-]{35}\b/,
    /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/,
  ];
  return residualPatterns.every((re) => !re.test(serialized));
}

export function redactPayload<T = unknown>(
  payload: T,
  options: RedactorOptions = {},
): RedactionResult<T> {
  const cfg: EffectiveConfig = {
    redactSecrets: options.redactSecrets ?? true,
    redactPii: options.redactPii ?? true,
    redactPayment: options.redactPayment ?? true,
    redactUrls: options.redactUrls ?? true,
    pseudonymize: options.pseudonymize ?? false,
    allowlistKeys: new Set((options.allowlistKeys ?? []).map((k) => k.trim().toLowerCase())),
    customRules: compileCustomRules(options.customPatterns),
    maxDepth: options.maxDepth ?? 32,
  };

  const tracker = createTracker();
  const redacted = redactAny(payload, tracker, cfg, '', 0, new WeakSet()) as T;
  const serializedRedacted = canonicalStringify(redacted);
  const zeroLeakVerified = verifyZeroLeakResidual(serializedRedacted, cfg);

  const redactedAt = options.timestampOverride ?? new Date().toISOString();
  const fieldsRedacted = Array.from(tracker.fieldsRedacted).sort().slice(0, 100);

  const redactionManifest: RedactionManifest = {
    totalRedactions: tracker.totalRedactions,
    criticalSecretCount: tracker.criticalSecretCount,
    highRiskCount: tracker.highRiskCount,
    piiCount: tracker.piiCount,
    countsByCategory: { ...tracker.countsByCategory },
    severityCounts: { ...tracker.severityCounts },
    fieldsRedacted,
    entries: tracker.entries,
    entriesTruncated: tracker.entriesTruncated,
    zeroLeakVerified,
    redactedAt,
  };

  const containsCriticalSecret = tracker.criticalSecretCount > 0;
  const blocked = Boolean(options.failOnSecret) && containsCriticalSecret;

  let riskLevel: RedactionResult['riskLevel'] = 'CLEAN';
  if (tracker.criticalSecretCount > 0) riskLevel = 'CRITICAL';
  else if (tracker.highRiskCount > 0) riskLevel = 'HIGH';
  else if (tracker.piiCount > 0) riskLevel = 'LOW';

  // Tamper-evident deterministic SHA-256 audit receipt (never hashes raw secret material)
  const auditPreimage = canonicalStringify({
    redacted,
    totalRedactions: redactionManifest.totalRedactions,
    criticalSecretCount: redactionManifest.criticalSecretCount,
    highRiskCount: redactionManifest.highRiskCount,
    piiCount: redactionManifest.piiCount,
    countsByCategory: redactionManifest.countsByCategory,
    fieldsRedacted,
    zeroLeakVerified,
  });
  const auditHash = createHash('sha256').update(auditPreimage).digest('hex');

  return {
    redacted,
    blocked,
    containsCriticalSecret,
    riskLevel,
    redactionManifest,
    auditHash,
  };
}
