import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import { isPrivateIp, resolveCertificateCaa, sanitizeHostname } from '../api/fetch-cert';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = resolve(__dirname, '..', 'public', 'fixtures');

async function waitForEngineReady(page: Page) {
  await expect(page.locator('header')).toContainText('Offline Engine Ready', { timeout: 60_000 });
  await expect(page.locator('header')).toContainText('6,295 CAs', { timeout: 60_000 });
  await expect(page.locator('main h2').first()).toBeVisible({ timeout: 30_000 });
}

test.describe('BadHop Editorial UI & Live/Offline E2E Verification', () => {
  test('verifies all 5 real examples, Developer Details RFC codes, live /api/fetch-cert check, 0-byte offline private PEM audit, and 3-tab navigation with zero errors', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    const consoleErrors: string[] = [];

    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.goto('/');
    await waitForEngineReady(page);

    const main = page.locator('main');

    // -----------------------------------------------------------------------
    // 1. Example 1: neo4j.com (default Mar 15, 2027)
    // -----------------------------------------------------------------------
    await expect(main).toContainText('neo4j.com');
    await expect(main).toContainText('Current cert expires Mar 6, 2027');
    await expect(main.locator('h2').first()).toHaveText(
      'Renewal Warning: Chain Fails Mar 15, 2027 Policy'
    );
    await expect(main).toContainText(
      'passes the February 23, 2027 P-256 root policy.'
    );
    await expect(main).toContainText('If the renewal still chains through a P-256 CA');
    await expect(main).toContainText('Policy Projection');
    await expect(main).toContainText('Blocked Mar 15');
    await expect(main).toContainText('Candidate Clean Issuers');

    // Open Developer & Relate Graph Details to verify RFC 5280 codes
    await page.getByRole('button', { name: /Developer & Relate Graph Details/i }).click();
    await expect(main).toContainText('CHROME_MAR2027_P256_CA_DISTRUST');
    await expect(main).toContainText('LEAF_REISSUANCE_MANDATORY');
    await expect(main).toContainText('ZERO_DNS_CHANGE_MIGRATION');
    // Close Developer Details again
    await page.getByRole('button', { name: /Developer & Relate Graph Details/i }).click();

    // Toggle Check Date -> Today
    await page.getByRole('button', { name: 'Today', exact: true }).click();
    await expect(main.locator('h2').first()).toHaveText('Your Website Looks Good');

    // -----------------------------------------------------------------------
    // 2. Example 2: signal.org
    // -----------------------------------------------------------------------
    await page.getByRole('button', { name: 'signal.org', exact: true }).click();
    await expect(main).toContainText('Current cert expires Jan 31, 2027');
    await expect(main.locator('h2').first()).toHaveText(
      'Renewal Warning: Chain Fails Mar 15, 2027 Policy'
    );
    await expect(main).toContainText('Candidate Clean Issuers');

    // -----------------------------------------------------------------------
    // 3. Example 3: Easy Chain Swap (SSL.com Cross-Sign)
    // -----------------------------------------------------------------------
    await page.getByRole('button', { name: 'Easy Chain Swap', exact: true }).click();
    await expect(main.locator('h2').first()).toHaveText('Easy Fix: Swap Your Chain File');
    await expect(main).toContainText('Swap Your Server’s Chain File');

    // -----------------------------------------------------------------------
    // 4. Example 4: Hacked CA in Docker (Oct 2026 eMudhra)
    // -----------------------------------------------------------------------
    await page.getByRole('button', { name: 'Hacked CA in Docker', exact: true }).click();
    await expect(main.locator('h2').first()).toHaveText(
      'Hacked Authority Trusted by Docker Container'
    );
    await expect(main).toContainText('Docker / Server');
    await expect(main).toContainText('Exposed');

    // -----------------------------------------------------------------------
    // 5. Example 5: Missing Certificate (Firefox vs Chrome split-brain)
    // -----------------------------------------------------------------------
    await page.getByRole('button', { name: 'Missing Certificate', exact: true }).click();
    await expect(main.locator('h2').first()).toHaveText(
      'Missing Certificate File on Your Server'
    );
    await expect(main).toContainText('Fragile');

    // -----------------------------------------------------------------------
    // 6. Strict Offline Privacy Proof: ZERO outgoing HTTP requests on private PEM audit
    // -----------------------------------------------------------------------
    const outgoingRequests: string[] = [];
    const reqListener = (req: import('@playwright/test').Request) => {
      const url = req.url();
      if (url.startsWith('http://') || url.startsWith('https://')) {
        outgoingRequests.push(`${req.method()} ${url}`);
      }
    };
    page.on('request', reqListener);

    const privateChainPem = readFileSync(
      resolve(FIXTURES_DIR, 'google_we1_p256_intermediate.pem'),
      'utf-8'
    );

    await page
      .getByRole('button', { name: /Audit a Private Server \/ Docker File/i })
      .click();
    await expect(page.getByText('Audit a Private Server or Docker File')).toBeVisible();

    await page.getByPlaceholder('e.g. api.example.com').fill('signal.org');
    await page.getByPlaceholder('e.g. pki.goog, letsencrypt.org').fill('pki.goog');
    await page
      .getByPlaceholder('Paste fullchain.pem, tls.crt, or raw openssl s_client stdout...')
      .fill(privateChainPem);

    await page.getByRole('button', { name: /Run Offline Audit/i }).click();
    await expect(main.locator('h2').first()).toHaveText('Your Website Looks Good');

    await page.getByRole('button', { name: 'Mar 15, 2027', exact: true }).click();
    await expect(main.locator('h2').first()).toHaveText(
      'Renewal Warning: Chain Fails Mar 15, 2027 Policy'
    );

    // Assert ZERO outgoing HTTP requests during the entire offline private PEM audit
    expect(
      outgoingRequests,
      `Unexpected outgoing HTTP requests during offline audit: ${outgoingRequests.join(', ')}`
    ).toEqual([]);
    page.off('request', reqListener);

    // -----------------------------------------------------------------------
    // 7. Live Website Check via /api/fetch-cert
    // -----------------------------------------------------------------------
    const fetchCertResponsePromise = page.waitForResponse(
      (res) => res.url().includes('/api/fetch-cert') && res.status() === 200,
      { timeout: 25_000 }
    );
    await page
      .getByPlaceholder('Paste or type any website (e.g. github.com, openai.com)...')
      .fill('github.com');
    await page.getByRole('button', { name: 'Check Website', exact: true }).click();
    const fetchResp = await fetchCertResponsePromise;
    expect(fetchResp.ok()).toBeTruthy();

    await expect(main).toContainText('github.com', { timeout: 25_000 });
    await expect(main).toContainText('Live Check');
    await expect(main).toContainText(
      'Reflects the chain served to this TLS connection; CDNs can serve different chains to different clients.'
    );
    await expect(main.locator('[data-graph-node="true"]').first()).toBeVisible();

    // -----------------------------------------------------------------------
    // 8. 3-Tab Navigation: Check a Website -> Worldwide Impact -> How It Works
    // -----------------------------------------------------------------------
    await page.getByRole('button', { name: 'Worldwide Impact', exact: true }).click();
    await expect(
      page.getByText('How the 2027 Certificate Changes Affect the Whole Web')
    ).toBeVisible();
    await expect(
      page.getByText('What If a Certificate Authority Gets Hacked?')
    ).toBeVisible();

    await page.getByRole('button', { name: 'How It Works', exact: true }).click();
    await expect(
      page.getByText('How HTTPS Trust Works — Without the Jargon')
    ).toBeVisible();
    await page.getByRole('button', { name: /Check a Website Now/i }).click();
    await expect(
      page.getByText('Check if your website’s HTTPS certificates are ready for 2027')
    ).toBeVisible();

    // Zero console or uncaught page errors across the entire run
    expect(pageErrors, `Uncaught page errors: ${pageErrors.join(' | ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join(' | ')}`).toEqual([]);
  });
});

test('the browser replaces the previous PASS with an input error for incomplete PEM', async ({ page }) => {
  await page.goto('/');
  await waitForEngineReady(page);
  await page.getByRole('button', { name: 'Today', exact: true }).click();
  const main = page.locator('main');
  await expect(main.getByRole('heading', { name: 'Your Website Looks Good' })).toBeVisible();

  const chain = readFileSync(resolve(FIXTURES_DIR, 'neo4j_com_live.pem'), 'utf8');
  const roots = readFileSync(resolve(FIXTURES_DIR, 'legacy_container_ca_bundle.crt'), 'utf8');
  const truncated = '\n-----BEGIN CERTIFICATE-----\n';

  await page.getByRole('button', { name: /Audit a Private Server \/ Docker File/i }).click();
  await page.getByPlaceholder('Paste fullchain.pem, tls.crt, or raw openssl s_client stdout...').fill(chain + truncated);
  await page.getByRole('button', { name: /Run Offline Audit/i }).click();
  await expect(main.getByRole('alert')).toContainText('Certificate chain: Truncated');
  await expect(main.getByRole('heading', { name: 'Your Website Looks Good' })).toHaveCount(0);

  await page.getByRole('button', { name: /Audit a Private Server \/ Docker File/i }).click();
  await page.getByPlaceholder('Paste fullchain.pem, tls.crt, or raw openssl s_client stdout...').fill(chain);
  await page.getByPlaceholder('Optional: paste /etc/ssl/certs/ca-certificates.crt to check Docker container exposure...').fill(roots + truncated);
  await page.getByRole('button', { name: /Run Offline Audit/i }).click();
  await expect(main.getByRole('alert')).toContainText('Custom root bundle: Truncated');
});

test('live CAA candidates stay attached to the audit across date changes', async ({ page }) => {
  const chain = readFileSync(resolve(FIXTURES_DIR, 'neo4j_com_live.pem'), 'utf8');
  const caa = await resolveCertificateCaa(['neo4j.com', '*.neo4j.com'], async () => [
    { critical: 0, issue: 'pki.goog' },
    { critical: 0, issue: 'letsencrypt.org' },
    { critical: 0, issuewild: 'pki.goog' },
  ]);
  await page.route(/\/api\/fetch-cert\?host=neo4j\.com$/, (route) => route.fulfill({
    json: { host: 'neo4j.com', pem_chain: chain, ...caa },
  }));

  await page.goto('/');
  await waitForEngineReady(page);
  await page.getByRole('textbox', { name: 'Website domain to check' }).fill('neo4j.com');
  await page.getByRole('button', { name: 'Check Website', exact: true }).click();
  const main = page.locator('main');
  const liveCandidates = main.getByRole('heading', { name: 'Candidate Clean Issuers Match Live DNS CAA' });
  await expect(liveCandidates).toBeVisible();

  await page.getByRole('button', { name: 'Today', exact: true }).click();
  await expect(main.getByRole('heading', { name: 'Live DNS CAA Verified' })).toBeVisible();
  await expect(main).toContainText('Live DNS CAA verified — authorized issuer(s): pki.goog');
  await page.getByRole('button', { name: 'Mar 15, 2027', exact: true }).click();
  await expect(liveCandidates).toBeVisible();
});

test('fetch-cert hardens sanitizeHostname, IPv6 SSRF ranges, and mixed-SAN CAA resolution', async () => {
  // Bug #9: '@' in path or query string must not be treated as userinfo
  expect(sanitizeHostname('https://medium.com/@author/post')).toBe('medium.com');
  expect(sanitizeHostname('https://github.com/?email=foo@evil.com')).toBe('github.com');

  // Bug #4A: IPv6 SSRF ranges (hex-mapped, NAT64, IPv4-compat, 6to4, Teredo, site-local, non-canonical loopback)
  for (const blockedIp of [
    '127.0.0.1',
    '169.254.169.254',
    '::1',
    '0:0:0:0:0:0:0:1',
    '::ffff:7f00:1',
    '::ffff:a9fe:a9fe',
    '::7f00:1',
    '64:ff9b::169.254.169.254',
    '64:ff9b:1::1',
    '2002:7f00:0001::1',
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
    'fec0::1',
  ]) {
    expect(isPrivateIp(blockedIp), `Expected ${blockedIp} to be blocked`).toBe(true);
  }
  expect(isPrivateIp('1.1.1.1')).toBe(false);
  expect(isPrivateIp('2606:4700:4700::1111')).toBe(false);

  // Bug #4B: One unsupported/internal SAN must not fail CAA resolution for a valid host
  const caa = await resolveCertificateCaa(
    ['example.com', '_internal.example.com', 'service.local'],
    async (host) => (host === 'example.com' ? [{ critical: 0, issue: 'letsencrypt.org' }] : [])
  );
  expect(caa.caa_status).toBe('found');
  expect(caa.caa_policy).toBe('restricted');
  expect(caa.caa_domains).toEqual(['letsencrypt.org']);
});

test.describe('phone layout', () => {
  test.use({ viewport: { width: 320, height: 720 }, isMobile: true, hasTouch: true });

  test('navigation, trust chain, and offline dialog fit a narrow phone', async ({ page }) => {
    const expectNoPageOverflow = () => expect.poll(() => page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    )).toBeLessThanOrEqual(0);

    await page.goto('/');
    await expect(page.getByText('One bad hop breaks HTTPS. Find it before your users do.', { exact: true })).toBeVisible();
    await expect(page.locator('main h2').first()).toBeVisible();
    await expectNoPageOverflow();

    const certificates = page.locator('[aria-label="Graph certificates"]');
    await certificates.getByRole('button').first().tap();
    await page.getByRole('button', { name: 'Close certificate details' }).tap();
    await page.getByRole('button', { name: /Audit a Private Server \/ Docker File/i }).tap();
    const dialog = page.getByRole('dialog', { name: 'Audit a Private Server or Docker File' });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('button', { name: /Run Offline Audit/i })).toBeInViewport();
    await dialog.getByRole('button', { name: 'Close offline audit modal' }).tap();

    const nav = page.getByRole('navigation', { name: 'Primary Navigation' });
    await nav.getByRole('button', { name: 'Worldwide Impact' }).tap();
    await expect(page.getByRole('region', { name: 'Cross-signed authorities table' })).toBeVisible();
    await expectNoPageOverflow();
    await nav.getByRole('button', { name: 'How It Works' }).tap();
    await expect(page.getByText('How HTTPS Trust Works — Without the Jargon')).toBeVisible();
    await expectNoPageOverflow();
  });
});
