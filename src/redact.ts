export interface SecretMatchInfo {
  line: number;
  rule: string;
}

const OPENAI_SECRET_PATTERN = /\bsk-[A-Za-z0-9_-]{10,}\b/g;
const COMMON_TOKEN_PATTERN = /\b(?:sk-ant-[A-Za-z0-9_-]{10,}|gh[opsru]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9_-]{20,})\b/g;
const BEARER_TOKEN_PATTERN = /\b(Authorization[ \t]*:[ \t]*Bearer[ \t]+)[A-Za-z0-9._~+/=-]{12,}/gi;
const CLI_TOKEN_PATTERN = /((?:\bngrok[ \t]+config[ \t]+add-authtoken|\bcloudflared[ \t]+service[ \t]+install|--(?:token|access-token|auth-token|api[_-]?key|authtoken))(?:=|[ \t]+))[A-Za-z0-9._~+/=-]{8,}/gi;
const QUERY_TOKEN_PATTERN = /([?&](?:codexpro_token|token|access_token|auth_token|api[_-]?key)=)[^&\s"'`<>]{8,}/gi;
const CODEXPRO_TOKEN_ASSIGNMENT_PATTERN = /\b(codexpro_token[ \t]*=[ \t]*)(?:"[^"\r\n]{8,512}"|'[^'\r\n]{8,512}'|`[^`\r\n]{8,512}`|[A-Za-z0-9_./+=-]{8,512})/gi;
const CODEXPRO_TOKEN_FIELD_PATTERN = /(["']?codexpro_token["']?[ \t]*:[ \t]*)(?:"[^"\r\n]{8,512}"|'[^'\r\n]{8,512}'|`[^`\r\n]{8,512}`|[A-Za-z0-9_./+=-]{8,512})/gi;
const SECRET_ASSIGNMENT_PATTERN = /\b([A-Za-z0-9_]{0,64}(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY)[A-Za-z0-9_]{0,64})([ \t]*=[ \t]*)("[^"\r\n]{12,512}"|'[^'\r\n]{12,512}'|`[^`\r\n]{12,512}`|[A-Za-z0-9_./+=-]{20,512})/gi;
const SECRET_FIELD_PATTERN = /((["']?)([A-Za-z0-9_]{0,64}(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY)[A-Za-z0-9_]{0,64})\2[ \t]*:[ \t]*)("[^"\r\n]{12,512}"|'[^'\r\n]{12,512}'|`[^`\r\n]{12,512}`|[A-Za-z0-9_./+=-]{20,512})/gi;

const INLINE_KNOWN_SECRET_PATTERN = /\b(?:sk-[A-Za-z0-9_-]{10,}|sk-ant-[A-Za-z0-9_-]{10,}|gh[opsru]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9_-]{20,})\b/;
const TEMPLATE_PLACEHOLDER_PATTERN = /\$\{\{?[^}\r\n]+\}?\}/;
const ANGLE_PLACEHOLDER_PATTERN = /^<[A-Za-z0-9_.\s-]{2,64}>$/;
const CODE_MEMBER_CHAIN_PATTERN = /^[A-Za-z_][A-Za-z_]*(?:\d)?(?:\.[A-Za-z_][A-Za-z_]*(?:\d)?)+$/;
const PASCAL_CASE_TYPE_PATTERN = /^[A-Z][a-z]{2,}(?:[A-Z][a-z]{2,})+(?:[A-Z][a-z]{1,})?$/;
const CAMEL_CASE_IDENT_PATTERN = /^[a-z]{2,}(?:[A-Z][a-z]{2,})+(?:[A-Z][a-z]{1,})?$/;
const SCREAMING_SNAKE_CONST_PATTERN = /^[A-Z]{2,}(?:_[A-Z]{2,})+$/;
const NON_ASCII_PATTERN = /[^\x20-\x7E]/;
const FILE_PATH_VALUE_PATTERN = /^(?:~\/|\.\.?\/|\/(?:etc|var|usr|home|Users|tmp|opt|srv|run|app)\/)[^\s"'`]+$/;

const NON_SECRET_SUFFIX_WORDS = new Set([
  // LLM token metering, budgeting, encoding, truncation
  "budget", "budgets",
  "count", "counts", "counter", "counters", "counting",
  "limit", "limits", "window", "quota",
  "estimate", "estimates", "estimator", "estimators", "estimation",
  "usage", "cost", "costs", "price", "pricing", "rate", "ratio",
  "metric", "metrics", "stats", "stat", "summary",
  "trim", "trimming", "truncate", "truncation", "overflow",
  "chunk", "chunks", "size", "length", "bytes",
  "encoding", "encodings", "encoder", "decoder",
  "reserve", "reserved", "overhead", "margin",
  "allocation", "allocated", "used", "remaining", "available", "total",
  "threshold", "cap", "unit", "units",
  // Metadata, policy, naming, paths, docs, redaction
  "strategy", "policy", "policies", "mode", "modes",
  "guard", "check", "checker", "validator", "validation",
  "scope", "scopes", "type", "types", "kind", "role", "roles",
  "permission", "permissions", "format", "prefix", "suffix",
  "header", "headers", "field", "fields", "name", "names",
  "env", "envvar", "varname", "variable",
  "path", "paths", "file", "files", "dir", "directory",
  "url", "uri", "endpoint", "issuer", "audience",
  "pattern", "patterns", "regex", "regexp", "matcher",
  "label", "labels", "hint", "hints", "placeholder", "placeholders",
  "description", "title", "message", "error", "warning", "prompt",
  "ttl", "expiry", "expires", "timeout", "lifetime", "duration", "interval",
  "algorithm", "alg", "method", "provider", "source",
  "storage", "store", "cache",
  "redaction", "redactor", "redact", "mask", "masking", "sanitize", "sanitizer", "filter",
  "schema", "spec", "specs", "metadata", "status", "state", "reason", "namespace"
]);

interface SecretRule {
  name: string;
  pattern: RegExp;
  isMatch?: (match: RegExpExecArray) => boolean;
}

const SECRET_RULES: SecretRule[] = [
  { name: "openai_key", pattern: OPENAI_SECRET_PATTERN },
  { name: "common_token", pattern: COMMON_TOKEN_PATTERN },
  { name: "bearer_token", pattern: BEARER_TOKEN_PATTERN },
  { name: "cli_token", pattern: CLI_TOKEN_PATTERN },
  { name: "query_token", pattern: QUERY_TOKEN_PATTERN },
  { name: "codexpro_token_assignment", pattern: CODEXPRO_TOKEN_ASSIGNMENT_PATTERN },
  { name: "codexpro_token_field", pattern: CODEXPRO_TOKEN_FIELD_PATTERN },
  { name: "secret_assignment", pattern: SECRET_ASSIGNMENT_PATTERN, isMatch: (match) => isSecretKeyValueMatch(match[0], match[1], match[3]) },
  { name: "secret_field", pattern: SECRET_FIELD_PATTERN, isMatch: (match) => isSecretKeyValueMatch(match[0], match[3], match[4]) }
];

function splitIdentifierWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function findCredentialKeywordEndIndex(words: string[]): number {
  let lastEnd = -1;
  for (let i = 0; i < words.length; i += 1) {
    const base = words[i].replace(/\d+$/, "");
    const nextBase = words[i + 1]?.replace(/\d+$/, "");
    if (
      base === "token" ||
      base === "secret" ||
      base === "password" ||
      base === "passwd" ||
      base === "apikey" ||
      base === "privatekey" ||
      (base.length > 5 &&
        (base.endsWith("token") ||
          base.endsWith("secret") ||
          base.endsWith("password") ||
          base.endsWith("apikey") ||
          base.endsWith("privatekey")))
    ) {
      lastEnd = i;
      continue;
    }
    if ((base === "api" || base === "private") && nextBase === "key") {
      lastEnd = i + 1;
      i += 1;
    }
  }
  return lastEnd;
}

function isCredentialKeyName(key: string): boolean {
  const words = splitIdentifierWords(key);
  const keywordEnd = findCredentialKeywordEndIndex(words);
  if (keywordEnd < 0) return false;
  const trailingWords = words.slice(keywordEnd + 1);
  if (trailingWords.some((word) => NON_SECRET_SUFFIX_WORDS.has(word))) {
    return false;
  }
  return true;
}

function isBenignSecretValue(rawValue: string): boolean {
  const isQuoted =
    (rawValue.startsWith('"') && rawValue.endsWith('"')) ||
    (rawValue.startsWith("'") && rawValue.endsWith("'")) ||
    (rawValue.startsWith("`") && rawValue.endsWith("`"));
  const inner = isQuoted ? rawValue.slice(1, -1) : rawValue;
  const trimmed = inner.trim();

  if (TEMPLATE_PLACEHOLDER_PATTERN.test(trimmed)) return true;
  if (ANGLE_PLACEHOLDER_PATTERN.test(trimmed)) return true;

  if (isQuoted) {
    if (/-----BEGIN\b/i.test(trimmed)) return false;
    if (/\bBearer[ \t]+[A-Za-z0-9._~+/=-]{12,}/i.test(trimmed)) return false;
    if (INLINE_KNOWN_SECRET_PATTERN.test(trimmed)) return false;
    if (NON_ASCII_PATTERN.test(trimmed)) return true;
    const spaceGroups = trimmed.match(/[ \t]+/g);
    if (spaceGroups && spaceGroups.length >= 2) return true;
    if (FILE_PATH_VALUE_PATTERN.test(trimmed)) return true;
    return false;
  }

  if (trimmed.startsWith("eyJ") && trimmed.split(".").length === 3) return false;
  if (CODE_MEMBER_CHAIN_PATTERN.test(trimmed)) return true;
  if (PASCAL_CASE_TYPE_PATTERN.test(trimmed)) return true;
  if (CAMEL_CASE_IDENT_PATTERN.test(trimmed)) return true;
  if (SCREAMING_SNAKE_CONST_PATTERN.test(trimmed)) return true;
  return false;
}

function isSecretKeyValueMatch(fullMatch: string, key: string, rawValue: string): boolean {
  if (isPlaceholderSecret(fullMatch)) return false;
  if (!isCredentialKeyName(key)) return false;
  if (isBenignSecretValue(rawValue)) return false;
  return true;
}

function findSecretRuleInText(text: string): string | null {
  for (const rule of SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.pattern.exec(text)) !== null) {
      const matched = rule.isMatch ? rule.isMatch(match) : !isPlaceholderSecret(match[0]);
      if (matched) return rule.name;
    }
  }
  return null;
}

export function hasSecretValue(text: string): boolean {
  return findSecretRuleInText(text) !== null;
}

export function findSecretValue(text: string): SecretMatchInfo | null {
  if (!hasSecretValue(text)) return null;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const rule = findSecretRuleInText(lines[i]);
    if (rule) return { line: i + 1, rule };
  }
  return null;
}

/**
 * Allow edits to files containing pre-existing secret-looking lines without
 * admitting any new secret-looking lines. Compare exact line occurrences so
 * copying an existing secret line cannot bypass the write guard.
 *
 * The existing secret patterns are all single-line; keep this invariant when
 * adding new patterns or this check must be upgraded accordingly.
 */
export function findIntroducedSecretValue(before: string, after: string): SecretMatchInfo | null {
  if (!hasSecretValue(after)) return null;

  const existing = new Map<string, number>();
  for (const line of before.split(/\r?\n/)) {
    if (!hasSecretValue(line)) continue;
    existing.set(line, (existing.get(line) ?? 0) + 1);
  }

  const afterLines = after.split(/\r?\n/);
  for (let i = 0; i < afterLines.length; i += 1) {
    const line = afterLines[i];
    const rule = findSecretRuleInText(line);
    if (!rule) continue;
    const remaining = existing.get(line) ?? 0;
    if (remaining === 0) return { line: i + 1, rule };
    existing.set(line, remaining - 1);
  }
  return null;
}

export function introducesSecretValue(before: string, after: string): boolean {
  return findIntroducedSecretValue(before, after) !== null;
}

export function redactSensitiveText(text: string): string {
  return text
    .replace(CODEXPRO_TOKEN_ASSIGNMENT_PATTERN, (match, prefix) => isPlaceholderSecret(match) ? match : `${prefix}[REDACTED_SECRET]`)
    .replace(CODEXPRO_TOKEN_FIELD_PATTERN, (match, prefix) => isPlaceholderSecret(match) ? match : `${prefix}[REDACTED_SECRET]`)
    .replace(CLI_TOKEN_PATTERN, (match, prefix) => isPlaceholderSecret(match) ? match : `${prefix}[REDACTED_SECRET]`)
    .replace(SECRET_ASSIGNMENT_PATTERN, (match, key, _sep, value) => isSecretKeyValueMatch(match, key, value) ? redactSecretAssignment(match) : match)
    .replace(SECRET_FIELD_PATTERN, (match, prefix, _quote, key, value) => isSecretKeyValueMatch(match, key, value) ? `${prefix}[REDACTED_SECRET]` : match)
    .replace(BEARER_TOKEN_PATTERN, (match, prefix) => isPlaceholderSecret(match) ? match : `${prefix}[REDACTED_SECRET]`)
    .replace(QUERY_TOKEN_PATTERN, (match, prefix) => isPlaceholderSecret(match) ? match : `${prefix}[REDACTED_SECRET]`)
    .replace(OPENAI_SECRET_PATTERN, (match) => isPlaceholderSecret(match) ? match : "[REDACTED_SECRET]")
    .replace(COMMON_TOKEN_PATTERN, (match) => isPlaceholderSecret(match) ? match : "[REDACTED_SECRET]");
}

export function redactStructured<T>(value: T, depth = 0): T {
  if (depth > 8) return value;
  if (typeof value === "string") return redactSensitiveText(value) as T;
  if (!value || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redactStructured(item, depth + 1)) as T;

  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    out[key] = redactStructured(item, depth + 1);
  }
  return out as T;
}

function isPlaceholderSecret(value: string): boolean {
  if (TEMPLATE_PLACEHOLDER_PATTERN.test(value)) return true;
  const normalized = value.toLowerCase();
  return (
    normalized.includes("[redacted_secret]") ||
    normalized.includes("replace-me") ||
    normalized.includes("replace-with-long-random-token") ||
    normalized.includes("keep-this-codexpro-token-stable") ||
    normalized.includes("keep-this-stable-token") ||
    normalized.includes("your-ngrok-token") ||
    normalized.includes("your-token") ||
    normalized.includes("your-api-key-here") ||
    normalized.includes("<openai_api_key>") ||
    normalized.includes("process.env.") ||
    normalized.includes("import.meta.env.") ||
    normalized.includes("os.environ") ||
    normalized.includes("getenv(") ||
    normalized === "sk-..." ||
    normalized.endsWith("=sk-...")
  );
}

function redactSecretAssignment(value: string): string {
  const index = value.indexOf("=");
  if (index < 0) return "[REDACTED_SECRET]";
  return `${value.slice(0, index).trimEnd()}= [REDACTED_SECRET]`;
}
