/**
 * settings.ts — singleton loader with lazy init
 *
 * Replaces the pattern of prisma.settings.upsert({ where: { id: 'singleton' }, create: {}, update: {} })
 * scattered across API routes. That pattern issues a write on every read, which is wasteful.
 *
 * getSettings() does a cheap findUnique first. Only if the row is missing (first boot) does it
 * upsert to create it. After the first request, all subsequent calls are pure reads.
 */

import prisma from '@/lib/prisma';

export async function getSettings() {
  const existing = await prisma.settings.findUnique({ where: { id: 'singleton' } });
  if (existing) return existing;

  // First boot: create the singleton row with defaults
  return prisma.settings.upsert({
    where:  { id: 'singleton' },
    create: {},
    update: {},
  });
}
