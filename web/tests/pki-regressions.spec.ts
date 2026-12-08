import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import { resolveCertificateCaa } from '../api/fetch-cert';
import { parsePemCertClient } from '../src/crypto/pemParser';

test('the browser PEM parser reads DNS and IP name constraints from a real CA', async () => {
  // AgID CA1 from CCADB's yearly certificate PEM archive.
  const pem = readFileSync(new URL('./fixtures/agid-ca1.pem', import.meta.url), 'utf8');
  const { meta } = await parsePemCertClient(pem);

  expect(meta.sha256).toBe('404a2b23b25200446ca7213e1af56635cb93ddf7bef0d87664ba411b7f4c8e56');
  expect(meta.permitted_dns).toHaveLength(14);
  expect(meta.permitted_dns).toContain('gov.it');
  expect(meta.excluded_ip).toEqual(['0.0.0.0/0', '::/0']);
});

test('a failed child CAA lookup never falls back to a permissive parent', async () => {
  const queried: string[] = [];
  const result = await resolveCertificateCaa(['www.example.net'], async (host) => {
    queried.push(host);
    if (host === 'www.example.net') throw Object.assign(new Error('timeout'), { code: 'ETIMEOUT' });
    return [{ critical: 0, issue: 'pki.goog' }];
  });

  expect(queried).toEqual(['www.example.net']);
  expect(result.caa_status).toBe('unavailable');
  expect(result.caa_domains).toEqual([]);
});

test('CAA matches issue and issuewild against the names on the certificate', async () => {
  const lookup = async () => [
    { critical: 0, issue: 'pki.goog' },
    { critical: 0, issue: 'letsencrypt.org; validationmethods=dns-01' },
    { critical: 0, issuewild: 'letsencrypt.org; accounturi=https://example.net/account/1' },
    { critical: 0, issuewild: 'digicert.com' },
  ];

  const ordinary = await resolveCertificateCaa(['example.net'], lookup);
  const wildcard = await resolveCertificateCaa(['*.example.net'], lookup);
  const mixed = await resolveCertificateCaa(['example.net', '*.example.net'], lookup);

  expect(ordinary.caa_domains).toEqual(['pki.goog', 'letsencrypt.org']);
  expect(wildcard.caa_domains).toEqual(['letsencrypt.org', 'digicert.com']);
  expect(mixed.caa_domains).toEqual(['letsencrypt.org']);
  expect(mixed.caa_records).toContainEqual(expect.objectContaining({
    tag: 'issuewild',
    domain: 'letsencrypt.org',
    parameters: 'accounturi=https://example.net/account/1',
  }));
});

test('CAA inherits through the top-level domain and honors an empty wildcard issuer property', async () => {
  const atTld = await resolveCertificateCaa(['www.example.net'], async (host) =>
    host === 'net' ? [{ critical: 0, issue: 'pki.goog' }] : []
  );
  expect(atTld.caa_domains).toEqual(['pki.goog']);

  const blocked = await resolveCertificateCaa(['example.net', '*.example.net'], async () => [
    { critical: 0, issue: 'pki.goog' },
    { critical: 0, issuewild: ';' },
  ]);
  expect(blocked.caa_policy).toBe('blocked');
  expect(blocked.caa_domains).toEqual([]);
});

test('an unknown critical CAA property stops the check at the first RRset', async () => {
  const queried: string[] = [];
  const result = await resolveCertificateCaa(['www.example.net'], async (host) => {
    queried.push(host);
    return host === 'www.example.net'
      ? [{ critical: 0x80, futuretag: 'property-value' }]
      : [{ critical: 0, issue: 'pki.goog' }];
  });

  expect(queried).toEqual(['www.example.net']);
  expect(result.caa_status).toBe('unavailable');
  expect(result.caa_domains).toEqual([]);
});
