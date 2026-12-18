import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // Next.js 15: Prisma client must run in Node.js runtime, not Edge
  serverExternalPackages: ['@prisma/client', 'prisma'],

  // Prevent static optimisation of streaming API routes
  output: 'standalone',

  // All API routes that use child_process or fs must explicitly declare
  // export const runtime = 'nodejs' — this config is a belt-and-suspenders guard.
  experimental: {
    // Turbopack is default in Next.js 15 dev; no extra config needed
  },
};

export default nextConfig;
