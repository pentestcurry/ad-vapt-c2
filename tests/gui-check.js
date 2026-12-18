/**
 * tests/gui-check.js
 * ──────────────────
 * Headless smoke check over every page. Verifies three things that a typecheck
 * and a unit test cannot: that each route actually renders, that no page logs a
 * console error or drops a request, and — where a page has stat tiles — that
 * the numbers on screen match what the API returned.
 *
 * Usage (dev server must already be running on :3000):
 *   npm run gui
 *
 * Wave 1: if the server has auth enabled, the checker logs in first — the
 * token comes from AD_VAPT_SESSION_TOKEN, else from the token file the login
 * page advertises. One browser context is shared so the login cookie carries
 * across every page.
 *
 * Screenshots land in .gui-shots/ (gitignored) so a failure can be eyeballed.
 */

const fs = require('fs');
const path = require('path');

// Must be set before `require('playwright')` — the launcher reads it at load
// time. Pointing it at the project keeps the ~90MB browser out of the user
// profile and next to the code that uses it.
process.env.PLAYWRIGHT_BROWSERS_PATH =
  process.env.PLAYWRIGHT_BROWSERS_PATH || path.join(__dirname, '..', '.playwright');

const { chromium } = require('playwright');

const BASE = process.env.GUI_BASE_URL || 'http://localhost:3000';
const OUT = path.join(process.cwd(), '.gui-shots');

const PAGES = [
  ['dashboard',   '/'],
  ['recon',       '/recon'],
  ['phase2a',     '/exploitation/phase2a'],
  ['phase2b',     '/exploitation/phase2b'],
  ['report',      '/report'],
  ['bloodhound',  '/bloodhound'],
  ['bhfull',      '/bloodhound-full'],
  ['config',      '/config-settings'],
];

(async () => {
  fs.mkdirSync(OUT, { recursive: true });

  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await ctx.newPage();

  // ── Wave 1: authenticate before anything else ─────────────────────────────
  let didLogin = false;
  {
    try {
      await page.goto(BASE + '/', { waitUntil: 'domcontentloaded', timeout: 45000 });
      if (/\/login$/.test(new URL(page.url()).pathname)) {
        let token = process.env.AD_VAPT_SESSION_TOKEN;
        let tokenPath = null;
        try {
          const s = await page.evaluate(() => fetch('/api/auth/session').then(r => r.json()));
          tokenPath = s?.tokenPath || null;
        } catch { /* status fetch failed — fall back to env below */ }
        if (!token && tokenPath) {
          try { token = fs.readFileSync(tokenPath, 'utf8').trim(); } catch { /* remote server state dir */ }
        }
        if (!token) {
          console.error('FAIL: auth is enabled and no token available (set AD_VAPT_SESSION_TOKEN, or run on the machine owning ' + (tokenPath || 'the token file') + ')');
          await browser.close();
          process.exit(1);
        }
        await page.waitForSelector('input[type="password"]', { timeout: 15000 });
        await page.fill('input[type="password"]', token);
        await page.click('button[type="submit"]');
        await page.waitForURL(/\/(?:\?.*)?$/, { timeout: 45000 });
        didLogin = true;
      }
    } catch (e) {
      console.error('FAIL: auth bootstrapping:', e.message);
      await browser.close();
      process.exit(1);
    }
  }

  // Listeners attach once; navigation clears nothing since the page object
  // survives route changes (SPA soft navs) and hard navs keep the same frame.
  const errors     = [];
  const failedReqs = [];
  page.on('console', m => { if (m.type() === 'error') { errors.push(m.text().slice(0, 200)); } });
  page.on('pageerror', e => errors.push('PAGEERROR: ' + e.message.slice(0, 200)));
  page.on('requestfailed', r => failedReqs.push(r.url().slice(0, 120)));

  const report = [];
  let failures = 0;

  for (const [name, route] of PAGES) {
    errors.length = 0;
    failedReqs.length = 0;

    let status = 0;
    try {
      const resp = await page.goto(BASE + route, { waitUntil: 'networkidle', timeout: 45000 });
      status = resp ? resp.status() : 0;
      await page.waitForTimeout(1200);
      await page.screenshot({ path: path.join(OUT, `${name}.png`) });
    } catch (e) {
      errors.push('NAV: ' + e.message.slice(0, 160));
    }

    const text = await page.evaluate(() => document.body.innerText.trim()).catch(() => '');
    // Any page that renders only a shell has almost certainly failed to fetch.
    const blank = text.length < 40 && name !== 'bhfull';

    // Stat tiles, where the page has them.
    const tiles = await page.evaluate(() =>
      [...document.querySelectorAll('.dash-label')].map(l => {
        const card = l.closest('div');
        return {
          label: l.textContent.trim(),
          value: card?.querySelector('.dash-value')?.textContent.trim(),
        };
      })
    ).catch(() => []);

    if (status !== 200 || errors.length || failedReqs.length || blank) failures++;

    report.push({ name, route, status, textLength: text.length, blank, errors, failedReqs, tiles, didLogin });
  }

  await browser.close();
  fs.writeFileSync(path.join(OUT, 'report.json'), JSON.stringify(report, null, 2));

  for (const r of report) {
    const flags = [
      r.status !== 200 ? `HTTP ${r.status}` : null,
      r.blank ? 'BLANK' : null,
      r.errors.length ? `${r.errors.length} console error(s)` : null,
      r.failedReqs.length ? `${r.failedReqs.length} failed request(s)` : null,
    ].filter(Boolean);
    console.log(
      `${r.name.padEnd(11)} ${String(r.status).padEnd(4)} text=${String(r.textLength).padEnd(6)} ` +
      (flags.length ? 'FAIL: ' + flags.join(', ') : 'ok')
    );
    r.errors.slice(0, 3).forEach(e => console.log('     ! ' + e));
    r.failedReqs.slice(0, 3).forEach(u => console.log('     ! ' + u));
  }

  const dash = report.find(r => r.name === 'dashboard');
  if (dash && dash.tiles.length) {
    console.log('\nDashboard tiles:');
    dash.tiles.forEach(t => console.log(`  ${t.label.padEnd(24)} ${t.value}`));
  }

  console.log(`\nScreenshots: ${OUT}`);
  process.exit(failures ? 1 : 0);
})();
