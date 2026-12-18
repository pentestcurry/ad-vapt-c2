/**
 * ansiToHtml parity tests.
 *
 * The implementation was rewritten from a per-character loop to a
 * slice-based scan (multi-MB buffers froze the UI). These cases pin the
 * exact behaviour both versions must share, so any future "cleanup" of the
 * tokenizer has a contract to break loudly.
 */

import { describe, it, expect } from 'vitest';
import { ansiToHtml } from '@/lib/utils';

describe('ansiToHtml', () => {
  it('passes plain text through unchanged', () => {
    expect(ansiToHtml('hello world')).toBe('hello world');
    expect(ansiToHtml('')).toBe('');
  });

  it('escapes HTML entities but not quotes', () => {
    expect(ansiToHtml('<script>alert("x") & more')).toBe(
      '&lt;script&gt;alert("x") &amp; more',
    );
  });

  it('renders a foreground colour span', () => {
    expect(ansiToHtml('\x1b[31mred\x1b[0m')).toBe(
      '<span style="color:#f87171">red</span>',
    );
  });

  it('renders bold', () => {
    expect(ansiToHtml('\x1b[1mbold')).toBe(
      '<span style="font-weight:bold">bold</span>',
    );
  });

  it('renders combined bold + colour in that order', () => {
    expect(ansiToHtml('\x1b[1;32mx\x1b[0m')).toBe(
      '<span style="color:#4ade80;font-weight:bold">x</span>',
    );
  });

  it('closes the previous span when the colour changes', () => {
    expect(ansiToHtml('\x1b[31ma\x1b[32mb')).toBe(
      '<span style="color:#f87171">a</span><span style="color:#4ade80">b</span>',
    );
  });

  it('closes the previous span on an unknown SGR code', () => {
    // 38;5;196 (256-colour red) is not in the palette: the old span closes,
    // nothing reopens, and the text renders in the default colour.
    expect(ansiToHtml('\x1b[31ma\x1b[38;5;196mb')).toBe(
      '<span style="color:#f87171">a</span>b',
    );
  });

  it('drops non-SGR CSI sequences entirely', () => {
    expect(ansiToHtml('a\x1b[2Kb')).toBe('ab');
    expect(ansiToHtml('a\x1b[?25lb')).toBe('ab');
  });

  it('skips a stray ESC byte but keeps the surrounding text', () => {
    expect(ansiToHtml('a\x1b b')).toBe('a b');
  });

  it('drops an unterminated CSI tail', () => {
    expect(ansiToHtml('a\x1b[31')).toBe('a');
  });

  it('treats an empty SGR parameter list as a reset', () => {
    expect(ansiToHtml('a\x1b[mb')).toBe('ab');
  });

  it('applies params within one SGR sequence left to right', () => {
    expect(ansiToHtml('\x1b[0;31mx')).toBe(
      '<span style="color:#f87171">x</span>',
    );
  });

  it('a new SGR closes bold too (closeSpan resets both)', () => {
    expect(ansiToHtml('\x1b[1ma\x1b[32mb')).toBe(
      '<span style="font-weight:bold">a</span><span style="color:#4ade80">b</span>',
    );
  });
});
