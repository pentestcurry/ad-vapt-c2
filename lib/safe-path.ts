/**
 * safe-path.ts
 * ────────────
 * One implementation of "is this path inside one of those directories?", shared
 * by the filesystem and bloodhound routes.
 *
 * The subtlety this exists to fix: `child.startsWith(base)` is NOT containment.
 * Given base `…/output`, a sibling directory named `…/output_evil` shares the
 * string prefix and would sail straight through. Requiring the separator after
 * the base is what makes it actual containment.
 */

import { resolve } from 'path';

/** True when `candidate` is `base` itself or sits underneath it. */
export function isWithin(candidate: string, base: string): boolean {
  const c = resolve(candidate);
  const b = resolve(base);
  if (c === b) return true;
  return c.startsWith(b + '/') || c.startsWith(b + '\\');
}

/** True when `candidate` is inside at least one of `bases`. */
export function isWithinAny(candidate: string, bases: string[]): boolean {
  return bases.some(b => isWithin(candidate, b));
}

/**
 * The only two directories the dashboard may read engagement artifacts from:
 * the configured output base (recon_output/) and its attack_output/ sibling.
 */
export function outputBases(outputBaseDir: string): { outputBase: string; attackBase: string } {
  const outputBase = resolve(outputBaseDir);
  const attackBase = resolve(outputBase, '..', 'attack_output');
  return { outputBase, attackBase };
}
