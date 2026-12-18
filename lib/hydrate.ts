/**
 * hydrate.ts
 * SQLite stores JSON columns as TEXT. These helpers parse them back to objects
 * so callers always receive the typed shape instead of raw strings.
 * Single source of truth — import here instead of duplicating in every route.
 */

function parseIfString<T>(value: unknown): T {
  if (typeof value === 'string') return JSON.parse(value) as T;
  return value as T;
}

export function hydrateReview(r: Record<string, unknown>): Record<string, unknown> {
  return {
    ...r,
    criticalFindings: parseIfString(r.criticalFindings),
    nextSteps:        parseIfString(r.nextSteps),
  };
}

export function hydrateRun(run: Record<string, unknown>): Record<string, unknown> {
  return {
    ...run,
    cliArgs:  parseIfString(run.cliArgs),
    aiReview: run.aiReview ? hydrateReview(run.aiReview as Record<string, unknown>) : null,
  };
}
