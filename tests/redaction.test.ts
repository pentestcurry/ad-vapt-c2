import { describe, it, expect } from 'vitest';
import { redactText, stripAnsi, REDACTED, HASH_REDACTED, BASE64_REDACTED } from '@/lib/redact';

describe('redactText — flag spellings', () => {
  it('redacts -p <secret> (keeps the flag)', () => {
    expect(redactText('smbclient //dc/c -p hunter2')).toBe(`smbclient //dc/c -p ${REDACTED}`);
  });

  it('redacts --password= and --password <secret>', () => {
    expect(redactText('getST.py --password=Sup3rSecret dc.corp')).toBe(`getST.py --password=${REDACTED} dc.corp`);
    expect(redactText('--password Sup3rSecret')).toBe(`--password ${REDACTED}`);
  });

  it('redacts password= / pass= key-value spellings (case-insensitive)', () => {
    expect(redactText('password=letmein12345')).toBe(`password=${REDACTED}`);
    expect(redactText('PASS:  hunter2')).toBe(`PASS:  ${REDACTED}`);
    expect(redactText("Password='Winter2025!'")).toBe(`Password=${REDACTED}`);
  });

  it('leaves unrelated words like past= / compassion alone', () => {
    // 'past' matches \bpass? No — \bpass[=:] requires 'pass' immediately
    // followed by '=' or ':'; 'past=' has 't' in between.
    expect(redactText('past=year scope=wide')).toBe('past=year scope=wide');
  });
});

describe('redactText — impacket URL forms', () => {
  it('redacts user:pass@host (including a password containing @)', () => {
    // The old [^:@\s]{6,} class could not match this at all; the host anchor can.
    expect(redactText('psexec.py corp.admin:Pass@w0rd@10.0.0.5 -c cmd')).toBe(
      `psexec.py corp.admin:${REDACTED}@10.0.0.5 -c cmd`,
    );
  });

  it('redacts user%pass@host (separator becomes ":" — log.py parity)', () => {
    // Python's replacement is `\1:[REDACTED]@\3`: the % separator is normalised
    // to ':' in the redacted copy. What matters is that the secret is gone.
    expect(redactText('secretsdump.py administrator%Summer2024@DC01.corp.local')).toBe(
      `secretsdump.py administrator:${REDACTED}@DC01.corp.local`,
    );
  });

  it('redacts -U user%pass without a trailing host', () => {
    expect(redactText('crackmapexec smb -U admin%P@ssword1')).toBe(
      `crackmapexec smb -U admin%${REDACTED}`,
    );
  });

  it('leaves prose without a dotted-host tail alone', () => {
    // The host anchor is what gives the URL rule its precision; without a
    // dotted hostname or IPv4 after the '@' there is no match at all.
    expect(redactText('ratio 2:3 downstream @4x')).toBe('ratio 2:3 downstream @4x');
    expect(redactText('scope: dc01.corp.local')).toBe('scope: dc01.corp.local');
  });
});

describe('redactText — token classes', () => {
  it('redacts 32-hex NT hashes', () => {
    expect(redactText('NTLM: 31d6cfe0d16ae931b73c59d7e0c089c0')).toBe(`NTLM: ${HASH_REDACTED}`);
  });

  it('redacts long base64 blobs', () => {
    const b64 = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3l6MTIzNDU2';
    expect(redactText(`ticket=${b64}`)).toBe(`ticket=${BASE64_REDACTED}`);
  });
});

describe('redactText — robustness', () => {
  it('is idempotent (double-write in finish() stays clean)', () => {
    const once = redactText('--password=hunter2');
    expect(redactText(once)).toBe(once);
  });

  it('survives ANSI codes split across the line (stripAnsi first)', () => {
    const ansi = '\x1b[31m[CMD]\x1b[0m --password \x1b[1mhunter2\x1b[0m';
    expect(redactText(stripAnsi(ansi))).toBe(`[CMD] --password ${REDACTED}`);
  });

  it('keeps line-scoping: a password never swallows the next line', () => {
    // Lazy dot does not cross newlines (Python re.sub parity): the first line's
    // cred shape needs the '@host' ON THE SAME LINE to fire, so a wrapped
    // output stays structurally intact.
    const two = 'user:pass\n10.0.0.9 host';
    expect(redactText(two)).toBe('user:pass\n10.0.0.9 host');
    expect(redactText('user:pass@10.0.0.9 next').split('\n')).toHaveLength(1);
  });
});
