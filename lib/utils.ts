import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Format bytes to human-readable string */
export function formatBytes(bytes: number, decimals = 2): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`;
}

/** Strip ANSI escape codes from terminal output */
export function stripAnsi(str: string): string {
  // eslint-disable-next-line no-control-regex
  return str
    .replace(/\x1B\[[0-9;]*[a-zA-Z]/g, '')
    .replace(/\x1B\][^\x07\x1B]*[\x07\x1B]/g, '')
    .replace(/\x1B[()][AB012]/g, '')
    .replace(/\x1B[@-_]/g, '')
    .replace(/[\x00-\x08\x0B-\x0C\x0E-\x1F]/g, '');
}

/** Convert ANSI colour codes → safe HTML with inline colour spans */
export function ansiToHtml(raw: string): string {
  // ANSI SGR colour palette (terminal dark theme)
  const FG: Record<number, string> = {
    30: '#4a4a4a', 31: '#f87171', 32: '#4ade80', 33: '#fbbf24',
    34: '#60a5fa', 35: '#c084fc', 36: '#22d3ee', 37: '#d4d4d4',
    90: '#6b7280', 91: '#ef4444', 92: '#22c55e', 93: '#facc15',
    94: '#3b82f6', 95: '#a855f7', 96: '#06b6d4', 97: '#ffffff',
  };

  // Escape HTML entities first
  const escaped = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  // Slice-based scan: runs of plain text between escape sequences are copied
  // with `slice` instead of per-character concatenation — the old char loop
  // was a visible freeze on multi-MB terminal buffers. Output is identical:
  //   • ESC [ … m  → close the open span, apply bold / fg colour, reopen
  //   • any other CSI (ESC [ … letter) → dropped whole
  //   • a stray ESC → skipped, the rest of the text continues
  let result = '';
  let bold = false;
  let color = '';
  let i = 0;
  const n = escaped.length;

  const closeSpan = () => {
    if (color || bold) { result += '</span>'; color = ''; bold = false; }
  };

  while (i < n) {
    const esc = escaped.indexOf('\x1b', i);
    if (esc === -1) { result += escaped.slice(i); break; }
    result += escaped.slice(i, esc);
    i = esc;

    if (escaped[i + 1] === '[') {
      // find closing letter
      let j = i + 2;
      while (j < n && !/[A-Za-z]/.test(escaped[j])) j++;
      if (j >= n) { i = n; break; } // unterminated CSI — drop the tail
      if (escaped[j] === 'm') {
        const params = escaped.slice(i + 2, j).split(';').map(Number);
        // Close any open span first
        closeSpan();
        for (const p of params) {
          if (p === 0) { /* reset — already closed above */ }
          else if (p === 1) bold = true;
          else if (FG[p]) color = FG[p];
        }
        if (color || bold) {
          const s = [color ? `color:${color}` : '', bold ? 'font-weight:bold' : ''].filter(Boolean).join(';');
          result += `<span style="${s}">`;
        }
      }
      i = j + 1;
    } else {
      // Stray ESC — skip just the byte, like the old loop did.
      i++;
    }
  }

  closeSpan();
  return result;
}

/** Map JobStatus to a Tailwind colour class */
export function statusColor(status: string): string {
  switch (status) {
    case 'RUNNING':   return 'text-yellow-400';
    case 'COMPLETED': return 'text-terminal-400';
    case 'FAILED':    return 'text-red-400';
    case 'ABORTED':   return 'text-orange-400';
    default:          return 'text-gray-400';
  }
}

/** Map severity to badge variant */
export function severityVariant(severity: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  switch (severity?.toLowerCase()) {
    case 'critical': return 'critical';
    case 'high':     return 'high';
    case 'medium':   return 'medium';
    case 'low':      return 'low';
    default:         return 'info';
  }
}
