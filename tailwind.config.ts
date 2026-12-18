import type { Config } from 'tailwindcss';
import animatePlugin from 'tailwindcss-animate';

// VSCode blue accent scale — used for UI chrome (nav active, buttons, focus)
const accentScale = {
  50:  '#eff6ff',
  100: '#dbeafe',
  200: '#bfdbfe',
  300: '#93c5fd',
  400: '#60a5fa',   // primary interactive accent
  500: '#3b82f6',
  600: '#2563eb',
  700: '#1d4ed8',
  800: '#1e40af',
  900: '#1e3a8a',
};

const config: Config = {
  darkMode: 'class',
  content: [
    './pages/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    './app/**/*.{ts,tsx}',
    './contexts/**/*.{ts,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        terminal: accentScale,
        arc:      accentScale,
        // ── VSCode dark background scale ──────────────────────────────────────
        surface: {
          950: '#1e1e1e',
          900: '#252526',
          800: '#2d2d2d',
          700: '#3c3c3c',
          600: '#535353',
          500: '#6d6d6d',
        },
        // ── Console neutrals ──────────────────────────────────────────────────
        // These are overridden by CSS custom properties in globals.css (see the
        // .bg-surface-* / .text-ink alias block), so these literals are only the
        // pre-hydration / no-CSS fallback. Kept in the same neutral family as the
        // tokens so there is no flash of a different hue.
        abyss: '#0d0f12',
        void:  '#121519',
        pit:   '#171a1f',
        cave:  '#0a0c0f',
        wire:  '#262a31',
        fence: '#3d444e',
        ink:   '#e8eaed',
        mist:  '#a2a9b4',
        ghost: '#767e8a',
        // ── Status signals — the only colour that carries meaning ─────────────
        signal: {
          green:  '#4ade80',   // done / succeeded
          yellow: '#fbbf24',   // running
          red:    '#f87171',   // failed / compromised
          orange: '#fb923c',   // warning
        },
      },
      fontSize: {
        '2xs': ['0.65rem', { lineHeight: '1rem' }],
      },
      fontFamily: {
        mono: ['Consolas', '"Courier New"', 'monospace'],
        sans: ['-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'Roboto', '"Helvetica Neue"', 'Arial', 'sans-serif'],
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4,0,0.6,1) infinite',
        'blink':      'blink 1s step-end infinite',
        'slide-up':   'slideUp 0.15s ease-out',
      },
      keyframes: {
        blink:   { '0%,100%': { opacity: '1' }, '50%': { opacity: '0' } },
        slideUp: { '0%': { transform: 'translateY(4px)', opacity: '0' }, '100%': { transform: 'translateY(0)', opacity: '1' } },
      },
    },
  },
  plugins: [animatePlugin],
};

export default config;
