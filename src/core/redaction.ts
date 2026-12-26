export const REDACTED = '[REDACTED]';

const SENSITIVE_KEY = /^(raw|rawv2|secret|match|password|passwd|pwd|token|access_token|refresh_token|api_key|apikey|authorization|private_key|privatekey|client_secret|line)$/i;

const KEY_VALUE_SECRET =
  /(["']?(?:password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|private[_-]?key|authorization)["']?\s*[:=]\s*)(["']?)([^"'\s,;}\[\]]{3,})\2/gi;

const TOKEN_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bASIA[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\bsk_live_[A-Za-z0-9]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

/** Redact common secret shapes and bound the result length. */
export function redactText(input: string, maxLength = 4000): string {
  let output = input;
  for (const pattern of TOKEN_PATTERNS) {
    output = output.replace(pattern, REDACTED);
  }
  output = output.replace(
    /\b(authorization\s*[:=]\s*)(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi,
    `$1$2 ${REDACTED}`,
  );
  output = output.replace(
    /(https?:\/\/)([^/\s:@]+)(?::[^/\s@]*)?@/gi,
    `$1${REDACTED}@`,
  );
  output = output.replace(
    /([?&](?:token|key|api_key|apikey|secret|password|sig|signature)=)[^&#\s]+/gi,
    `$1${REDACTED}`,
  );
  output = output.replace(KEY_VALUE_SECRET, (_match, prefix: string, quote: string) => {
    return `${prefix}${quote}${REDACTED}${quote}`;
  });
  if (output.length > maxLength) {
    return `${output.slice(0, maxLength)}…[truncated]`;
  }
  return output;
}

function sanitizeValue(value: unknown, depth: number): unknown {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === 'string') {
    return redactText(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (depth >= 4) {
    return '[max depth]';
  }
  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const result: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>).slice(0, 50);
    for (const [key, child] of entries) {
      if (SENSITIVE_KEY.test(key) && typeof child === 'string') {
        result[key] = child === REDACTED ? REDACTED : REDACTED;
      } else {
        result[key] = sanitizeValue(child, depth + 1);
      }
    }
    return result;
  }
  return '[unsupported value]';
}

/** Return a bounded copy with secret-like keys and values removed. */
export function sanitizeEvidence(value: Record<string, unknown>): Record<string, unknown> {
  return sanitizeValue(value, 0) as Record<string, unknown>;
}

/** Remove control characters from text before it is logged or stored. */
export function stripControlCharacters(input: string): string {
  return input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

export function sanitizeText(input: string, maxLength = 2000): string {
  return redactText(stripControlCharacters(input), maxLength);
}
