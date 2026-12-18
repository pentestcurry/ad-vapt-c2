import { PrismaClient } from '@prisma/client';

const globalForPrisma = globalThis as unknown as { prisma: PrismaClient };

function createClient() {
  return new PrismaClient({
    // No 'query' logging: every statement would be serialised and printed in
    // dev — measurable overhead on hot paths (status rollups, list loads) for
    // noise the browser Network tab already covers.
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });
}

export const prisma = globalForPrisma.prisma ?? createClient();

if (process.env.NODE_ENV !== 'production') globalForPrisma.prisma = prisma;

export default prisma;
