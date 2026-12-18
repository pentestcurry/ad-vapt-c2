/**
 * GET /api/filesystem?type=recon|attack
 * ─────────────────────────────────────
 * Lists output directories created by the Python scripts so that
 * Phase 2A/2B forms can populate their directory selector dropdowns.
 *
 * type=recon   → lists subdirs of Settings.outputBaseDir   (recon_output/)
 * type=attack  → lists subdirs of <outputBaseDir>/../attack_output/
 * type=state   → recursively finds attack_state.json files for --state-file
 */

import { NextRequest, NextResponse } from 'next/server';
import { readdirSync, statSync, existsSync } from 'fs';
import { join, resolve } from 'path';
import { getSettings } from '@/lib/settings';
import { isWithinAny, outputBases } from '@/lib/safe-path';
import { assertSession } from '@/lib/auth';

export const runtime = 'nodejs';

function listDirs(base: string): string[] {
  if (!existsSync(base)) return [];
  try {
    return readdirSync(base)
      .filter((entry) => {
        try { return statSync(join(base, entry)).isDirectory(); } catch { return false; }
      })
      .map((entry) => join(base, entry))
      .sort()
      .reverse(); // newest first (timestamp dirs)
  } catch {
    return [];
  }
}

function findStateFiles(base: string): string[] {
  if (!existsSync(base)) return [];
  const results: string[] = [];
  try {
    for (const dir of readdirSync(base)) {
      const stateFile = join(base, dir, 'attack_state.json');
      if (existsSync(stateFile)) results.push(stateFile);
    }
  } catch { /* ignore */ }
  return results.sort().reverse();
}

/**
 * POST /api/filesystem
 * Body: { path: string }
 * Reads a file or concatenates all .txt/.log files in a directory.
 */
export async function POST(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  let body: { path?: string };
  try { body = await req.json(); } catch { return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 }); }

  const rawPath = body.path?.trim();
  if (!rawPath) return NextResponse.json({ error: 'path is required' }, { status: 400 });

  const { readFileSync } = await import('fs');
  const { extname } = await import('path');

  const resolved = resolve(rawPath);

  // Path traversal guard — only allow access within configured output dirs
  const settings = await getSettings();
  const { outputBase, attackBase } = outputBases(settings.outputBaseDir);
  if (!isWithinAny(resolved, [outputBase, attackBase])) {
    return NextResponse.json({ error: 'Access denied' }, { status: 403 });
  }

  if (!existsSync(resolved)) {
    return NextResponse.json({ error: `Path not found: ${resolved}` }, { status: 404 });
  }

  try {
    const stat = statSync(resolved);

    if (stat.isFile()) {
      const content = readFileSync(resolved, 'utf-8');
      return NextResponse.json({ content, path: resolved });
    }

    if (stat.isDirectory()) {
      // Concatenate all readable text files in the directory (non-recursive)
      const textExts = new Set(['.txt', '.log', '.out', '.json', '']);
      const entries = readdirSync(resolved)
        .filter(f => {
          const ext = extname(f).toLowerCase();
          return textExts.has(ext);
        })
        .sort();

      const parts: string[] = [];
      for (const entry of entries) {
        const filePath = join(resolved, entry);
        try {
          if (statSync(filePath).isFile()) {
            parts.push(`\n=== ${entry} ===\n` + readFileSync(filePath, 'utf-8'));
          }
        } catch { /* skip unreadable */ }
      }

      if (parts.length === 0) {
        return NextResponse.json({ error: 'No readable text files found in directory' }, { status: 404 });
      }

      return NextResponse.json({ content: parts.join('\n'), path: resolved });
    }

    return NextResponse.json({ error: 'Path is neither a file nor directory' }, { status: 400 });
  } catch (err: unknown) {
    return NextResponse.json({ error: (err as Error).message }, { status: 500 });
  }
}

export async function GET(req: NextRequest) {
  const deny = await assertSession(req);
  if (deny) return deny;
  const type = req.nextUrl.searchParams.get('type') ?? 'recon';

  const settings = await getSettings();
  const { outputBase, attackBase } = outputBases(settings.outputBaseDir);

  if (type === 'recon') {
    const dirs = listDirs(outputBase);
    return NextResponse.json({ dirs, base: outputBase });
  }

  if (type === 'attack') {
    const dirs = listDirs(attackBase);
    return NextResponse.json({ dirs, base: attackBase });
  }

  if (type === 'state') {
    const files = findStateFiles(attackBase);
    return NextResponse.json({ files, base: attackBase });
  }

  return NextResponse.json({ error: 'Invalid type' }, { status: 400 });
}
