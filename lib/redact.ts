/**
 * Credential redaction for text that is persisted at rest.
 *
 * This is the TypeScript twin of `Service._redact_credentials` in
 * `ad_vapt/log.py` (the engines' own sanitiser for their on-disk logs). It
 * exists because PhaseRun.rawOutput is stored in SQLite in plaintext: the
 * engines redact their *log files*, but the terminal stream the dashboard
 * captures (stdout+stderr) never went through that pipeline, so a command
 * echo like `-U admin%Password1@dc01` or `password=Summer2024!` landed in the
 * database verbatim.
 *
 * Faithful-port notes:
 *  - pattern ORDER matters and matches log.py exactly (flag spellings first,
 *    then host-anchored URL forms, then tokens);
 *  - the host-anchored form (`user:pass@host`) is deliberately lazy up to a
 *    trailing IPv4/dotted-hostname anchor — precision comes from the anchor,
 *    not a length floor, so passwords containing '@' or 2-char passes are
 *    caught where the older `[^:@\s]{6,}` class missed them;
 *  - `+` (lazy dot = no newline crossing) mirrors Python without re.DOTALL,
 *    so redaction stays line-scoped;
 *  - replacement is idempotent — re-running redactText over an already
 *    redacted buffer is a no-op, which protects double-writes in finish().
 */

export const REDACTED = '[REDACTED]';
export const HASH_REDACTED = '[HASH-REDACTED]';
export const BASE64_REDACTED = '[BASE64-REDACTED]';

/** Mirrors log.py `_strip_ansi` — \\x1b sequences are lost on DB readback. */
export function stripAnsi(text: string): string {
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

/**
 * impacket "user:pass@host" / "user%pass@host". The tail must look like an
 * IPv4 address or a dotted hostname, so prose like "ratio 3:2@example in the
 * docs" is left alone. `[\w.\\-]` keeps impacket's domain\\user spellings.
 */
const HOST = String.raw`(?:(?:\d{1,3}\.){3}\d{1,3}|[\w-]+(?:\.[\w-]+)+)`;

const RULES: ReadonlyArray<readonly [RegExp, string]> = [
  // -p <secret> and --password=<secret> (tool-flag spellings)
  [/(-p\s+)['"]?([^'"\s]+)['"]?/g, '$1' + REDACTED],
  [/(--password[=\s]+)['"]?([^'"\s]+)['"]?/g, '$1' + REDACTED],
  // key=value spellings (PASSED as URI cookie-style env dumps, PS literals)
  [/(\bpassword[=:]\s*)['"]?([^'"\s]+)['"]?/gi, '$1' + REDACTED],
  [/(\bpass[=:]\s*)['"]?([^'"\s]+)['"]?/gi, '$1' + REDACTED],
  // user:pass@host and user%pass@host (impacket house style)
  [new RegExp(`([\\w.\\\\-]+)[:%](.+?)@(${HOST})`, 'g'), '$1:' + REDACTED + '@$3'],
  // -U user%pass (no trailing host)
  [/(-U\s+["']?[\w.\\-]+)%([^"'\s]+)/g, '$1%' + REDACTED],
  // NT hashes / 32-hex secrets
  [/\b[a-fA-F0-9]{32}\b/g, HASH_REDACTED],
  // long base64 blobs (tickets, auth headers) — engine parity, as in log.py
  [/[A-Za-z0-9+/]{40,}={0,2}/g, BASE64_REDACTED],
];

/**
 * Redact credential-bearing text. Order-sensitive, idempotent, line-scoped.
 */
export function redactText(text: string): string {
  let out = text;
  for (const [pattern, replacement] of RULES) out = out.replace(pattern, replacement);
  return out;
}
