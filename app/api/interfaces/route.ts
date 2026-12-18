/**
 * GET /api/interfaces
 * Returns all non-loopback network interfaces with their IPv4 addresses.
 * Used to populate the --iface dropdown on phase pages.
 */

import { NextRequest, NextResponse } from 'next/server';
import { networkInterfaces } from 'os';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

export interface NetworkIface {
  name:    string;
  address: string;
  label:   string; // "tun0 · 10.10.14.5"
}

export async function GET(_req: NextRequest) {
  const deny = await assertSession(_req);
  if (deny) return deny;
  const raw = networkInterfaces();
  const result: NetworkIface[] = [];

  for (const [name, addrs] of Object.entries(raw ?? {})) {
    for (const addr of addrs ?? []) {
      if (addr.family === 'IPv4' && !addr.internal) {
        result.push({ name, address: addr.address, label: `${name} · ${addr.address}` });
      }
    }
  }

  // Always include tun0/tun1 as options even if not up (common in VPN pentesting)
  const existing = new Set(result.map((r) => r.name));
  for (const vpn of ['tun0', 'tun1', 'tap0']) {
    if (!existing.has(vpn)) {
      result.push({ name: vpn, address: '', label: `${vpn} (not active)` });
    }
  }

  return NextResponse.json(result);
}
