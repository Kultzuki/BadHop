export interface CaseStudyPreset {
  id: string;
  shortTitle: string;
  tag: string;
  dotColor: 'emerald' | 'rose' | 'amber' | 'sky' | 'indigo';
  chainFixture: string;
  customBundleFixture?: string;
  defaultHostname: string;
  defaultCaa: string;
  defaultSimDate: string;
  storyLine: string;
  description: string;
}

export const CASE_STUDIES: CaseStudyPreset[] = [
  {
    id: 'neo4j-live',
    shortTitle: 'neo4j.com',
    tag: 'Live Example',
    dotColor: 'rose',
    chainFixture: './fixtures/neo4j_com_live.pem',
    defaultHostname: 'neo4j.com',
    defaultCaa:
      'pki.goog, letsencrypt.org, digicert.com, amazon.com, globalsign.com, sectigo.com, ssl.com',
    defaultSimDate: '2027-03-15',
    storyLine:
      'This captured neo4j.com certificate expires March 6, 2027. Renewal through WE1 or another P-256 CA would fail the March 15 Chrome and Edge policy.',
    description:
      'Real TLS chain captured live from neo4j.com showing the March 15, 2027 Chrome/Edge P-256 authority cutoff.',
  },
  {
    id: 'gts-we1',
    shortTitle: 'signal.org',
    tag: 'Re-Issue Needed',
    dotColor: 'rose',
    chainFixture: './fixtures/google_we1_p256_intermediate.pem',
    defaultHostname: 'signal.org',
    defaultCaa: 'pki.goog',
    defaultSimDate: '2027-03-15',
    storyLine:
      'This captured signal.org certificate uses the P-256 issuer WE1. The sample CAA identifiers help find candidates for a renewal under a different chain.',
    description:
      'Real signal.org certificate via Google Trust Services WE1 (ECDSA P-256 intermediate → GTS Root R4).',
  },
  {
    id: 'clean-swap',
    shortTitle: 'Easy Chain Swap',
    tag: 'File Swap Only',
    dotColor: 'emerald',
    chainFixture: './fixtures/clean_intermediate_cross_sign_swap.pem',
    defaultHostname: 'example.com',
    defaultCaa: 'ssl.com',
    defaultSimDate: '2027-03-15',
    storyLine:
      'A healthy issuer accidentally routed through an expiring older root — BadHop finds a clean alternate route so you can fix it by swapping one server file with no new certificate needed.',
    description:
      'Clean P-384 intermediate (SSL.com TLS Issuing ECC CA R2) chained through a Trustwave P-256 cross-sign, fixable via Mode B chain swap.',
  },
  {
    id: 'emudhra-docker',
    shortTitle: 'Hacked CA in Docker',
    tag: 'Docker Risk',
    dotColor: 'amber',
    chainFixture: './fixtures/emudhra_oct2026_container_exposure.pem',
    customBundleFixture: './fixtures/legacy_container_ca_bundle.crt',
    defaultHostname: 'api.internal.example',
    defaultCaa: '',
    defaultSimDate: '2026-12-08',
    storyLine:
      'Real October 2026 weak-key incident: major browsers block this compromised authority immediately, but an unpatched Docker or Linux container bundle still trusts its cross-signed copy.',
    description:
      'Real Oct 2026 weak-key compromised eMudhra authority cross-signed by Sectigo still trusted by an unpatched container bundle.',
  },
  {
    id: 'missing-inter',
    shortTitle: 'Missing Certificate',
    tag: 'Server Config',
    dotColor: 'sky',
    chainFixture: './fixtures/firefox_vs_chrome_missing_intermediate.pem',
    defaultHostname: 'signal.org',
    defaultCaa: 'pki.goog',
    defaultSimDate: '2026-12-08',
    storyLine:
      'This server forgot to send its middle certificate file: Firefox quietly fills it in from its built-in cache, while Chrome, Windows, and Safari fail to connect.',
    description:
      'Real signal.org leaf served without its WE1 intermediate — Firefox masks the misconfiguration while other browsers fail.',
  },
];
