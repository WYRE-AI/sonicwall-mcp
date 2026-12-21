/**
 * Output hygiene for anything returned to the model or written to logs.
 * The API key, secret and access token in use are removed by exact match;
 * bearer tokens and JWTs are removed by shape; values under credential-named
 * JSON keys (case-insensitive, separators ignored; includes pwd, auth/IKE/MD5
 * keys, key data, hashes, bind passwords, certificates, cookies, sessions and
 * an exact `key`) are removed by name. Any string holding a PEM private key
 * block is replaced whole.
 *
 * Order matters: redact first, then escape or truncate, so a secret that
 * contains & < > or straddles a cut can never survive in part.
 */

export const REDACTED = '[REDACTED]';

const SECRET_FIELD = /(?<!by)pass|pwd|secret|psk|preshared|sharedkey|privatekey|privkey|sslkey|seckey|keyfile|pem|x509|token|authcode|authkey|encryptionkey|enckey|ikekey|keydata|md5|hash(?:es)?$|bindpw|cert|cookie|session(?!s)|recovery|apikey|accesscode|authorization|community|credential|otp|radius|mfa/i;

/**
 * Exact (normalized) names of harmless certificate and session metadata that
 * the broad `cert` and `session` matches would otherwise drop. Anchored at both
 * ends, so a name that adds anything else (certificateExpiryKey, sessionTimeoutToken)
 * is still treated as secret.
 */
const SAFE_METADATA = /^(?:ssl|server|client|ca)?(?:cert|certificate|session)(?:expiry|expiration|expires|expiresat|expirydate|timeout|idletimeout|lifetime|duration|count|status|enabled|type|algorithm|validfrom|validto|notbefore|notafter|issuer|subject)$/i;

/** A PEM private key header anywhere in a string: five dashes, BEGIN, an optional type such as RSA or EC, PRIVATE KEY, five dashes. */
const PEM_PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----/;

/**
 * True when a key names a secret. Case-insensitive; separators such as _ and - are ignored.
 * `session` matches session, sessionId, sessionKey and the like, but not a plural
 * collection name such as ssl_vpn_sessions, so session listings keep their rows.
 * `hash` matches only as the whole name or a suffix (hash, passwordHash, ntHashes),
 * so hashAlgorithm survives. `pass` does not match the `pass` inside `bypass`
 * (bypassPassword still matches through its own `pass`).
 */
export function isSecretField(key: string): boolean {
  const normalized = key.replace(/[^A-Za-z0-9]/g, '');
  if (normalized.toLowerCase() === 'key') return true;
  if (SAFE_METADATA.test(normalized)) return false;
  return SECRET_FIELD.test(normalized);
}

/** True when a string carries a PEM private key block. */
export function containsPrivateKey(value: string): boolean {
  return value.includes('PRIVATE KEY') && PEM_PRIVATE_KEY.test(value);
}

/**
 * Per-tool exemption: return true to keep a field that isSecretField would drop.
 * Tools use it for narrow, shape-checked cases only.
 */
export type KeepField = (key: string, value: unknown) => boolean;

export function projectFields(value: unknown, keep?: KeepField, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (typeof value === 'string') return containsPrivateKey(value) ? REDACTED : value;
  if (Array.isArray(value)) return value.map((item) => projectFields(item, keep, depth + 1));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value)
      .filter(([key, item]) => !isSecretField(key) || (keep?.(key, item) ?? false))
      .map(([key, item]) => [key, projectFields(item, keep, depth + 1)]));
  }
  return value;
}

export function redactValue(value: unknown, knownSecrets: readonly string[]): unknown {
  if (typeof value === 'string') return redactText(value, knownSecrets);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, knownSecrets));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      redactText(key, knownSecrets), redactValue(item, knownSecrets),
    ]));
  }
  return value;
}

const CREDENTIAL_LABEL = /\b(?:access[-_]?code|code|(?:x[-_](?:sonicwall[-_])?)?api[-_]?key)["']?[ \t]*[:=][ \t]*(?:"(?:\\[\s\S]|[^"\\])*"?|'(?:\\[\s\S]|[^'\\])*'?|[^\s,;}"'&]+)/gi;

const BEARER = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;

const DOT = 0x2e;

/** Base64url characters plus "." : [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Spans [start, end) of JWT-shaped tokens: three dot-separated segments of
 * [A-Za-z0-9_-]. The first holds an "eyJ" with at least 8 more characters
 * after it, the second has at least 3 characters (e30 for {}), the third any length. The
 * span runs from that "eyJ" to the end of the third segment. No word boundary
 * is required, so a token glued to other text, or to another token, is still
 * found.
 *
 * One forward pass, O(n). Each segment is searched for "eyJ" once, inside its
 * own bounds, and only the last three segments of a run are remembered. The
 * regex this replaces (eyJ, 8+ chars, dot, 8+ chars, dot, then any chars,
 * behind a word boundary) was quadratic on input such as "-eyJ" repeated.
 */
function jwtSpans(text: string): number[] {
  const spans: number[] = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    // One maximal run of token characters, walked a segment at a time.
    // [aStart, aEnd) and [bStart, bEnd) are the two segments before the current one.
    let aStart = -1;
    let aEnd = -1;
    let bStart = -1;
    let bEnd = -1;
    let segStart = i;
    for (; ; i++) {
      const c = i < n ? text.charCodeAt(i) : -1;
      if (c !== -1 && c !== DOT && isTokenChar(c)) continue;
      // The segment [segStart, i) just ended.
      if (aStart >= 0) {
        const at = findEyJ(text, aStart, aEnd);
        if (at >= 0 && aEnd - at >= 11 && bEnd - bStart >= 3) spans.push(at, i);
      }
      aStart = bStart;
      aEnd = bEnd;
      bStart = segStart;
      bEnd = i;
      if (c !== DOT) break;
      segStart = i + 1;
    }
  }
  return spans;
}

/** Replaces spans stored as consecutive start/end pairs. Starts increase and spans may overlap. */
function applySpans(text: string, spans: readonly number[]): string {
  const parts: string[] = [];
  let copied = 0;
  for (let i = 0; i < spans.length; i += 2) {
    const start = spans[i];
    const end = spans[i + 1];
    if (start >= copied) parts.push(text.slice(copied, start), REDACTED);
    copied = Math.max(copied, end);
  }
  parts.push(text.slice(copied));
  return parts.join('');
}

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  if (containsPrivateKey(text)) return REDACTED;
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && out.includes(secret)) out = out.split(secret).join(REDACTED);
  }
  out = out.replace(BEARER, REDACTED);
  if (/code|key/i.test(out)) out = out.replace(CREDENTIAL_LABEL, REDACTED);
  return applySpans(out, jwtSpans(out));
}
