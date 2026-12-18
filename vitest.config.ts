import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
  resolve: {
    alias: {
      // The app uses the "@/..." convention throughout; mirror it so the
      // modules under test can be imported exactly as production code does.
      '@': path.resolve(__dirname, '.'),
    },
  },
});
