export type ClientProfile =
  | 'chrome_edge'
  | 'windows_schannel'
  | 'firefox'
  | 'apple'
  | 'custom_bundle';

export const ALL_PROFILES: ClientProfile[] = [
  'chrome_edge',
  'windows_schannel',
  'firefox',
  'apple',
  'custom_bundle',
];

export interface CertMetadata {
  sha256: string;
  spki_sha256: string;
  spki_der_b64?: string | null;
  subject_dn_hash: string;
  issuer_dn_hash: string;
  display_name: string;
  subject_cn: string;
  issuer_cn: string;
  serial_hex: string;
  ca_owner: string;
  record_type: 'Leaf' | 'Intermediate' | 'Root' | string;
  key_alg: string;
  key_curve: string | null;
  key_bits: number | null;
  is_p256_key?: boolean;
  is_p256_ca: boolean;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  has_key_usage?: boolean;
  key_cert_sign?: boolean;
  path_len_constraint: number | null;
  ekus: string[];
  permitted_dns: string[];
  excluded_dns: string[];
  permitted_ip?: string[];
  excluded_ip?: string[];
  san_dns?: string[];
  san_ips?: string[];
  ski_hex: string | null;
  aki_hex: string | null;
  aki_serial_pinned?: boolean;
  aki_serial_hex?: string | null;
  sig_alg?: string;
  trust_chrome: boolean;
  trust_mozilla: boolean;
  trust_apple: boolean;
  trust_microsoft: boolean;
  chrome_distrust_after: string | null;
  mozilla_distrust_after: string | null;
  apple_distrust_after: string | null;
  ms_distrust_after: string | null;
  revoked: boolean;
  revoked_global?: boolean;
  chrome_revoked?: boolean;
  windows_revoked?: boolean;
  apple_revoked?: boolean;
  revocation_reason: string | null;
  in_mozilla_onecrl: boolean;
  in_firefox_preload: boolean;
  is_emudhra_oct2026: boolean;
  emudhra_weak_key_compromised: boolean;
  in_ccadb?: boolean;
}

export interface VerifiedLocalEdge {
  child_sha256: string;
  parent_sha256: string;
  status: 'VALID' | 'DN_MISMATCH' | 'INVALID_SIGNATURE' | 'UNSUPPORTED_SIG_ALG';
  detail?: string;
}

export interface ParsedBundlePayload {
  leaf: CertMetadata;
  leaf_raw_b64?: string;
  sent_intermediates: CertMetadata[];
  custom_roots: CertMetadata[];
  verified_edges: VerifiedLocalEdge[];
  sig_errors: string[];
  unsupported_sig_alg: boolean;
}

export interface CaaRecord {
  tag: string;
  domain: string;
  parameters: string;
  critical: boolean;
  raw: string;
}

export interface LiveCaaLookup {
  caa_status: 'found' | 'none' | 'unavailable';
  caa_policy: 'restricted' | 'unrestricted' | 'blocked' | 'unknown';
  caa_records: CaaRecord[];
  caa_domains: string[];
}

export interface WhatIfDistrustRule {
  ca_owner?: string;
  ca_owners?: string[];
  spki_sha256?: string;
  cert_sha256?: string;
  effective_date?: string;
  label?: string;
}

export interface StoreResult {
  profile: ClientProfile;
  verdict: 'PASS' | 'FAIL' | 'SKIPPED';
  reason_code: string;
  reason_detail: string;
  failing_hop_index: number | null;
  failing_cert: string | null;
  used_firefox_preload: boolean;
  fragility_warning?: string;
  selected_path: CertMetadata[];
  candidate_paths_checked: number;
}

export interface AlternateCrossCert {
  sha256: string;
  display_name: string;
  issuer_cn: string;
  ca_owner: string;
  key_alg: string;
  key_curve: string | null;
  not_after?: string;
  stores_fixed?: string[];
  stores_passing?: string[];
  chain?: CertMetadata[];
}

export interface CaaMigrationOption {
  caa_domain: string;
  ca_owner: string;
  sha256?: string;
  display_name: string;
  key_alg: string;
  key_curve: string | null;
  key_bits: number | null;
  not_after?: string;
  root_name?: string;
}

export interface CaaMigrationReadiness {
  status: 'ZERO_DNS_CHANGE_MIGRATION' | 'CAA_LOCK_IN_WARNING' | 'CAA_NOT_PROVIDED';
  caa_source?: 'live_dns' | 'preset_example' | 'user_supplied';
  queried_caa_domains: string[];
  explanation?: string;
  authorized_clean_intermediates: CaaMigrationOption[];
  recommended_alternatives: CaaMigrationOption[];
}

export interface RemediationResult {
  verdict: 'CHAIN_SWAP_POSSIBLE' | 'LEAF_REISSUANCE_MANDATORY';
  subtype?: string;
  reason_code?: string;
  explanation: string;
  alternate_cross_certs: AlternateCrossCert[];
  caa_migration: CaaMigrationReadiness | null;
}

export interface GraphEdge {
  source: string;
  target: string;
  type: 'VERIFIED_SIGNED_BY' | 'SIGNED_BY_PRELOAD' | 'MODE_B_SWAP';
}

export interface CypherExecutionRecord {
  label: string;
  query: string;
  params: Record<string, unknown> | null;
  elapsed_ms: number;
  row_count: number;
}

export interface AuditResult {
  sim_date: string;
  hostname: string | null;
  overall_verdict: 'PASS' | 'FAIL' | 'WARN_MISSING_INTERMEDIATE_FRAGILE';
  is_policy_projection?: boolean;
  custom_bundle_root_shas?: string[];
  leaf: CertMetadata;
  server_sent_intermediates: CertMetadata[];
  stores: Record<ClientProfile, StoreResult>;
  remediation: RemediationResult | null;
  graph: {
    nodes: CertMetadata[];
    edges: GraphEdge[];
  };
  cypher_log: CypherExecutionRecord[];
  compromised_spki_alert?: CompromisedSpkiReport | null;
}

export interface CompromisedSpkiCertReport {
  sha256: string;
  display_name: string;
  ca_owner: string;
  issuer_cn: string;
  in_mozilla_onecrl: boolean;
  revoked: boolean;
  emudhra_weak_key_compromised: boolean;
  roots: string[];
  exposed_in_custom_bundle: boolean;
  exposed_bundle_roots: string[];
}

export interface CompromisedSpkiEntry {
  spki_sha256: string;
  subject_cn: string;
  key_alg: string;
  key_curve: string | null;
  owners: string[];
  certificates: CompromisedSpkiCertReport[];
}

export interface CompromisedSpkiReport {
  total_cross_owner_compromised_spkis: number;
  custom_bundle_checked: boolean;
  custom_bundle_root_count: number;
  custom_bundle_exposed: boolean;
  exposed_chain_count: number;
  leaked_spkis: CompromisedSpkiEntry[];
}

export interface GlobalBlastRadiusStats {
  total_certs: number;
  total_spkis: number;
  total_owners: number;
  total_caa_domains: number;
  total_edges: number;
  windows_feb23_p256_roots: number;
  trusted_p256_roots: number;
  active_tls_p256_intermediates: number;
  chrome_mar15_p256_cas: number;
  multi_owner_spki_count: number;
  emudhra_oct2026_cross_signs: number;
  emudhra_oct2026_compromised_total: number;
  emudhra_compromised_spki_count: number;
  firefox_preloaded_count: number;
  onecrl_count: number;
  hydrate_ms: number;
  top_ca_owners: string[];
  all_ca_owners: string[];
}

export interface OwnerP256Count {
  owner: string;
  count: number;
}

export interface MultiOwnerSpkiRow {
  spki_sha256: string;
  subject_cn: string;
  key_alg: string;
  key_curve: string | null;
  key_bits: number | null;
  is_p256_ca: boolean;
  p256_chain_impacted: boolean;
  owners: string[];
  emudhra_weak: boolean;
  in_onecrl: boolean;
}

export interface CaKillSwitchResult {
  ca_owner: string;
  active_roots_count: number;
  downstream_intermediates_impacted: number;
  surviving_cross_signed_spkis: number;
  container_exposed_cross_spkis: number;
  surviving_owners: string[];
  sample_graph: SpkiDiamondGraph;
  elapsed_ms: number;
}

export interface ExplorerData {
  top_p256_owners: OwnerP256Count[];
  multi_owner_spkis: MultiOwnerSpkiRow[];
  elapsed_ms: number;
}

export interface SpkiDiamondGraph {
  spki_sha256: string;
  subject_cn: string;
  owners: string[];
  nodes: CertMetadata[];
  edges: GraphEdge[];
  elapsed_ms: number;
}

export interface CustomCypherResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  elapsed_ms: number;
  error: string | null;
  stats?: Record<string, number>;
}
