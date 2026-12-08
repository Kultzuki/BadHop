"""
Comprehensive pytest suite for BadHop deterministic core analysis engine.

Covers:
  - All 5 real PKI fixture bundles in data/fixtures/
  - Mode A strict client-view simulation across all 5 policy profiles + What-If Custom Distrust
  - Mode B remediation discovery (LEAF_REISSUANCE_MANDATORY vs CHAIN_SWAP_POSSIBLE)
  - CAA Migration Readiness (ZERO_DNS_CHANGE_MIGRATION vs CAA_LOCK_IN_WARNING)
  - Cross-owner compromised SPKI leakage (Oct 2026 eMudhra / Sectigo + container exposure)
  - Cycle guards (mutual cross-sign in Relate Cypher + validate_path SPKI cycle rejection)
  - RFC 5280 Name Constraints (permitted_dns / excluded_dns suffix matching)
  - RFC 5280 pathLenConstraint enforcement
  - AKI authorityCertSerialNumber pinning forcing LEAF_REISSUANCE_MANDATORY
  - ECDSA P-256 leaf key PASSING on March 15, 2027 under a clean RSA/P-384 CA chain
  - Graceful UNSUPPORTED_SIG_ALG handling
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from cli.badhop_engine import (
    BadHopEngine,
    dns_matches_constraint,
    parse_pem_cert,
)

FIXTURES_DIR = ROOT_DIR / "data" / "fixtures"


@pytest.fixture(scope="module")
def engine() -> BadHopEngine:
    eng = BadHopEngine(ROOT_DIR / "data" / "badhop.rl")
    yield eng
    eng.close()


@pytest.fixture(scope="module")
def legacy_bundle_pem() -> str:
    return (FIXTURES_DIR / "legacy_container_ca_bundle.crt").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Fixture 1: Google Trust Services WE1 (P-256 Intermediate -> GTS Root R4)
# ---------------------------------------------------------------------------


def test_fixture1_we1_p256_intermediate_timeline_and_mode_b(engine: BadHopEngine) -> None:
    chain_pem = (FIXTURES_DIR / "google_we1_p256_intermediate.pem").read_text(encoding="utf-8")

    # Today (2026-12-08): PASS across all 4 browser stores
    res_today = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="signal.org",
        sim_date="2026-12-08",
        caa_domains=["pki.goog"],
    )
    assert res_today["overall_verdict"] == "PASS"
    for store in ("chrome_edge", "windows_schannel", "firefox", "apple"):
        assert res_today["stores"][store]["verdict"] == "PASS"
    assert res_today["remediation"] is None

    # Feb 23, 2027: Windows removes P-256 ROOTS ONLY; WE1 is a P-256 intermediate under
    # GTS Root R4 (P-384), so Windows MUST STILL PASS!
    res_feb23 = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="signal.org",
        sim_date="2027-02-23",
        caa_domains=["pki.goog"],
    )
    assert res_feb23["stores"]["windows_schannel"]["verdict"] == "PASS"
    assert res_feb23["stores"]["chrome_edge"]["verdict"] == "PASS"

    # March 15, 2027: Chrome/Edge bans ANY P-256 CA (root or intermediate, zero grandfathering).
    # Mode B MUST return LEAF_REISSUANCE_MANDATORY + ZERO_DNS_CHANGE_MIGRATION via pki.goog!
    res_mar15 = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="signal.org",
        sim_date="2027-03-15",
        caa_domains=["pki.goog"],
    )
    assert res_mar15["overall_verdict"] == "FAIL"
    assert res_mar15["stores"]["chrome_edge"]["verdict"] == "FAIL"
    assert res_mar15["stores"]["chrome_edge"]["reason_code"] == "CHROME_MAR2027_P256_CA_DISTRUST"
    assert res_mar15["stores"]["windows_schannel"]["verdict"] == "PASS"

    rem = res_mar15["remediation"]
    assert rem is not None
    assert rem["verdict"] == "LEAF_REISSUANCE_MANDATORY"
    assert rem["caa_migration"]["status"] == "ZERO_DNS_CHANGE_MIGRATION"
    assert len(rem["caa_migration"]["authorized_clean_intermediates"]) > 0
    for opt in rem["caa_migration"]["authorized_clean_intermediates"]:
        assert opt["caa_domain"] == "pki.goog"
        assert not (opt["key_alg"] == "ECDSA" and opt["key_curve"] == "P-256")


def test_caa_lock_in_warning(engine: BadHopEngine) -> None:
    # A non-existent or locked-in CAA domain should trigger CAA_LOCK_IN_WARNING
    caa = engine.check_caa_migration_readiness(["nonexistent-p256-only-ca.invalid"], "2027-03-15")
    assert caa["status"] == "CAA_LOCK_IN_WARNING"
    assert len(caa["recommended_alternatives"]) > 0


# ---------------------------------------------------------------------------
# 2. Fixture 2: Clean P-384 Intermediate under P-256 Cross-Signed Root -> CHAIN_SWAP_POSSIBLE
# ---------------------------------------------------------------------------


def test_fixture2_clean_intermediate_cross_sign_swap(engine: BadHopEngine) -> None:
    chain_pem = (FIXTURES_DIR / "clean_intermediate_cross_sign_swap.pem").read_text(encoding="utf-8")

    # On Feb 23, 2027, Windows removes Trustwave Global ECC P256 Certification Authority (P-256 root).
    # Chrome also fails in Mode A because Chrome does not trust Trustwave P-256 and Mode A NEVER
    # injects unsent CCADB cross-certs.
    res = engine.audit_chain(leaf_pem=chain_pem, sim_date="2027-02-23")
    assert res["stores"]["windows_schannel"]["verdict"] == "FAIL"
    assert res["stores"]["windows_schannel"]["reason_code"] == "WINDOWS_FEB2027_P256_ROOT_REMOVAL"
    assert res["stores"]["chrome_edge"]["verdict"] == "FAIL"

    # Mode B discovers clean alternate cross-certs for SSL.com TLS ECC Root CA 2022 (same SPKI)
    rem = res["remediation"]
    assert rem is not None
    assert rem["verdict"] == "CHAIN_SWAP_POSSIBLE"
    assert len(rem["alternate_cross_certs"]) >= 1
    best = rem["alternate_cross_certs"][0]
    assert "windows_schannel" in best["stores_fixed"]
    assert "chrome_edge" in best["stores_fixed"]


# ---------------------------------------------------------------------------
# 3. Fixture 3: Oct 2026 Compromised eMudhra + Sectigo Cross-Sign Container Exposure
# ---------------------------------------------------------------------------


def test_fixture3_emudhra_oct2026_container_exposure(
    engine: BadHopEngine, legacy_bundle_pem: str
) -> None:
    chain_pem = (FIXTURES_DIR / "emudhra_oct2026_container_exposure.pem").read_text(encoding="utf-8")

    res = engine.audit_chain(
        leaf_pem=chain_pem,
        custom_roots_pem=legacy_bundle_pem,
        sim_date="2026-12-08",
    )
    # All 4 browser stores MUST block the compromised Oct 2026 eMudhra/Sectigo cross-sign
    assert res["stores"]["chrome_edge"]["verdict"] == "FAIL"
    assert res["stores"]["windows_schannel"]["verdict"] == "FAIL"
    assert res["stores"]["windows_schannel"]["reason_code"] == "WINDOWS_CTL_REVOKED"
    assert res["stores"]["firefox"]["verdict"] == "FAIL"
    assert res["stores"]["firefox"]["reason_code"] == "MOZILLA_ONECRL_REVOKED"
    assert res["stores"]["apple"]["verdict"] == "FAIL"
    assert res["stores"]["apple"]["reason_code"] == "APPLE_REVOKED"

    # Legacy Linux/Docker custom_bundle has NO OneCRL/CRLSet emergency blocks -> STILL TRUSTS IT!
    assert res["stores"]["custom_bundle"]["verdict"] == "PASS"

    # Cross-owner compromised-SPKI leakage query confirms Sectigo cross-sign exposure
    leak = engine.audit_compromised_spki(custom_roots_pem=legacy_bundle_pem)
    assert leak["total_cross_owner_compromised_spkis"] >= 6
    assert leak["custom_bundle_exposed"] is True
    assert leak["exposed_chain_count"] >= 6
    owners_seen = {o for item in leak["leaked_spkis"] for o in item["owners"]}
    assert "Sectigo" in owners_seen
    assert "eMudhra Technologies Limited" in owners_seen


# ---------------------------------------------------------------------------
# 4. Fixture 4: Firefox Preload Masking vs Chrome/Windows/Apple/Bundle Failure
# ---------------------------------------------------------------------------


def test_fixture4_firefox_vs_chrome_missing_intermediate(
    engine: BadHopEngine, legacy_bundle_pem: str
) -> None:
    leaf_only_pem = (FIXTURES_DIR / "firefox_vs_chrome_missing_intermediate.pem").read_text(
        encoding="utf-8"
    )

    res = engine.audit_chain(
        leaf_pem=leaf_only_pem,
        custom_roots_pem=legacy_bundle_pem,
        sim_date="2026-12-08",
    )
    assert res["overall_verdict"] == "WARN_MISSING_INTERMEDIATE_FRAGILE"
    assert res["stores"]["firefox"]["verdict"] == "PASS"
    assert res["stores"]["firefox"]["used_firefox_preload"] is True
    for strict_store in ("chrome_edge", "windows_schannel", "apple", "custom_bundle"):
        assert res["stores"][strict_store]["verdict"] == "FAIL"
        assert res["stores"][strict_store]["reason_code"] == "MISSING_INTERMEDIATE"


# ---------------------------------------------------------------------------
# 5. Fixture 5: Live neo4j.com TLS Chain
# ---------------------------------------------------------------------------


def test_fixture5_neo4j_com_live(engine: BadHopEngine) -> None:
    chain_pem = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")

    res_today = engine.audit_chain(leaf_pem=chain_pem, hostname="neo4j.com", sim_date="2026-12-08")
    assert res_today["overall_verdict"] == "PASS"
    assert res_today["leaf"]["subject_cn"] == "neo4j.com"
    assert len(res_today["graph"]["nodes"]) >= 3
    assert len(res_today["graph"]["edges"]) >= 2

    # neo4j.com currently uses GTS WE1 (P-256 intermediate) -> fails Chrome/Edge on Mar 15, 2027
    res_mar15 = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="neo4j.com",
        sim_date="2027-03-15",
        caa_domains=["pki.goog"],
    )
    assert res_mar15["stores"]["chrome_edge"]["verdict"] == "FAIL"
    assert res_mar15["stores"]["chrome_edge"]["reason_code"] == "CHROME_MAR2027_P256_CA_DISTRUST"
    assert res_mar15["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"


# ---------------------------------------------------------------------------
# 6. What-If Custom Distrust Toggle
# ---------------------------------------------------------------------------


def test_what_if_custom_distrust(engine: BadHopEngine) -> None:
    chain_pem = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")

    # Before effective date -> still PASS
    res_before = engine.audit_chain(
        leaf_pem=chain_pem,
        sim_date="2026-12-08",
        what_if_distrust={"ca_owner": "Google Trust Services", "effective_date": "2027-01-01"},
    )
    assert res_before["stores"]["chrome_edge"]["verdict"] == "PASS"

    # On/after effective date -> FAIL with WHAT_IF_CUSTOM_DISTRUST
    res_after = engine.audit_chain(
        leaf_pem=chain_pem,
        sim_date="2027-01-15",
        what_if_distrust={"ca_owner": "Google Trust Services", "effective_date": "2027-01-01"},
    )
    assert res_after["stores"]["chrome_edge"]["verdict"] == "FAIL"
    assert res_after["stores"]["chrome_edge"]["reason_code"] == "WHAT_IF_CUSTOM_DISTRUST"


# ---------------------------------------------------------------------------
# 7. Cycle Guard (Mutual Cross-Sign in Relate + validate_path SPKI Guard)
# ---------------------------------------------------------------------------


def test_cycle_guard_in_cypher_and_validator(engine: BadHopEngine) -> None:
    # GlobalSign ECC Root CA - R4 has 2 mutually cross-signing certs sharing the exact same SPKI.
    # _query_relate_paths_from_sha MUST terminate cleanly and never repeat an SPKI in any path.
    we1_r4_sha = "a287ffab762cc69a26d482037edf701f653ce899025c62a7e5cb88bb9b419cbb"
    paths = engine._query_relate_paths_from_sha(we1_r4_sha, [we1_r4_sha], allow_firefox_preload=False)
    assert len(paths) >= 1
    for p in paths:
        spkis = [n["spki_sha256"] for n in p]
        assert len(spkis) == len(set(spkis)), "Duplicate SPKI found in Relate path!"

    # Also test validate_path rejects a synthetic cyclic path directly
    leaf = _make_dummy_node("leaf", "spki-leaf", is_ca=False, record_type="Leaf")
    ca1 = _make_dummy_node("ca1", "spki-dup", is_ca=True, record_type="Intermediate")
    root = _make_dummy_node("root", "spki-dup", is_ca=True, record_type="Root", trust_chrome=True)
    res = engine.validate_path([leaf, ca1, root], profile="chrome_edge", sim_date="2026-12-08")
    assert res["valid"] is False
    assert res["reason_code"] == "CYCLE_DETECTED"


# ---------------------------------------------------------------------------
# 8. RFC 5280 Name Constraints Rejection
# ---------------------------------------------------------------------------


def test_name_constraints_rfc5280_matching_and_rejection(engine: BadHopEngine) -> None:
    assert dns_matches_constraint("example.com", "example.com") is True
    assert dns_matches_constraint("sub.example.com", "example.com") is True
    assert dns_matches_constraint("notexample.com", "example.com") is False
    assert dns_matches_constraint("sub.example.com", ".example.com") is True
    assert dns_matches_constraint("example.com", ".example.com") is False

    leaf = _make_dummy_node("leaf", "spki-0", is_ca=False, record_type="Leaf")
    inter = _make_dummy_node(
        "inter",
        "spki-1",
        is_ca=True,
        record_type="Intermediate",
        permitted_dns=["corp.example"],
        excluded_dns=["secret.corp.example"],
    )
    root = _make_dummy_node("root", "spki-2", is_ca=True, record_type="Root", trust_chrome=True)

    # Permitted subdomain passes
    ok = engine.validate_path([leaf, inter, root], "chrome_edge", "2026-12-08", hostname="app.corp.example")
    assert ok["valid"] is True

    # Outside permitted_dns fails
    not_perm = engine.validate_path([leaf, inter, root], "chrome_edge", "2026-12-08", hostname="evilcorp.example")
    assert not_perm["valid"] is False
    assert not_perm["reason_code"] == "NAME_CONSTRAINT_NOT_PERMITTED"

    # Inside excluded_dns fails
    excl = engine.validate_path([leaf, inter, root], "chrome_edge", "2026-12-08", hostname="api.secret.corp.example")
    assert excl["valid"] is False
    assert excl["reason_code"] == "NAME_CONSTRAINT_EXCLUDED"


# ---------------------------------------------------------------------------
# 9. RFC 5280 pathLenConstraint Rejection
# ---------------------------------------------------------------------------


def test_path_len_constraint_rejection(engine: BadHopEngine) -> None:
    leaf = _make_dummy_node("leaf", "spki-0", is_ca=False, record_type="Leaf")
    i1 = _make_dummy_node("i1", "spki-1", is_ca=True, record_type="Intermediate", path_len_constraint=0)
    i2 = _make_dummy_node("i2", "spki-2", is_ca=True, record_type="Intermediate", path_len_constraint=0)
    root = _make_dummy_node("root", "spki-3", is_ca=True, record_type="Root", trust_chrome=True)

    # [Leaf, I1(pathLen=0), Root] -> 0 intermediates below I1 -> PASS
    ok = engine.validate_path([leaf, i1, root], "chrome_edge", "2026-12-08")
    assert ok["valid"] is True

    # [Leaf, I1, I2(pathLen=0), Root] -> 1 intermediate (I1) below I2 -> FAIL!
    fail = engine.validate_path([leaf, i1, i2, root], "chrome_edge", "2026-12-08")
    assert fail["valid"] is False
    assert fail["reason_code"] == "PATH_LEN_CONSTRAINT_VIOLATED"
    assert fail["failing_hop_index"] == 2


# ---------------------------------------------------------------------------
# 10. AKI Serial Pinning + P-256 Leaf Key PASSING on Mar 15, 2027
# ---------------------------------------------------------------------------


def test_p256_leaf_key_passes_mar15_2027_and_aki_serial_pinning(engine: BadHopEngine) -> None:
    """
    Build an ephemeral in-memory RSA-2048 Root -> RSA-2048 Intermediate -> ECDSA P-256 Leaf
    test harness to verify:
      1) ECDSA P-256 LEAF key PASSES on March 15, 2027 (only P-256 CAs are banned!).
      2) Setting AKI authorityCertSerialNumber on the leaf sets aki_serial_pinned=True and
         forces Mode B to return LEAF_REISSUANCE_MANDATORY if a store fails.
    """
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    later = datetime(2028, 1, 1, tzinfo=timezone.utc)

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_p256_key = ec.generate_private_key(ec.SECP256R1())

    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UnitTest RSA Root")])
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UnitTest RSA Intermediate")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p256-leaf.example.test")])

    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1001)
        .not_valid_before(now)
        .not_valid_after(later)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(2002)
        .not_valid_before(now)
        .not_valid_after(later)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(inter_name)
        .public_key(leaf_p256_key.public_key())
        .serial_number(3003)
        .not_valid_before(now)
        .not_valid_after(later)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()).digest,
                authority_cert_issuer=[x509.DirectoryName(root_name)],
                authority_cert_serial_number=inter_cert.serial_number,
            ),
            critical=False,
        )
        .sign(inter_key, hashes.SHA256())
    )

    root_pem = root_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    inter_pem = inter_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    # 1) P-256 leaf under clean RSA CA MUST PASS on March 15, 2027 in chrome_edge policy!
    leaf_meta = parse_pem_cert(leaf_pem, role="Leaf").meta
    inter_meta = parse_pem_cert(inter_pem, role="Intermediate").meta
    root_meta = parse_pem_cert(root_pem, role="Root").meta
    root_meta["trust_chrome"] = True
    assert leaf_meta["is_p256_key"] is True
    assert leaf_meta["is_p256_ca"] is False
    assert leaf_meta["aki_serial_pinned"] is True

    vres = engine.validate_path([leaf_meta, inter_meta, root_meta], "chrome_edge", "2027-03-15")
    assert vres["valid"] is True

    # 2) Full audit_chain: custom_bundle PASSES on 2027-03-15, chrome_edge FAILS (untrusted test root),
    # and because aki_serial_pinned == True, Mode B MUST return LEAF_REISSUANCE_MANDATORY (AKI_SERIAL_PINNED)!
    res = engine.audit_chain(
        leaf_pem=leaf_pem,
        intermediates_pem=[inter_pem],
        custom_roots_pem=root_pem,
        sim_date="2027-03-15",
        profiles=["chrome_edge", "custom_bundle"],
    )
    assert res["leaf"]["is_p256_key"] is True
    assert res["leaf"]["aki_serial_pinned"] is True
    assert res["stores"]["custom_bundle"]["verdict"] == "PASS"
    assert res["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"
    assert res["remediation"]["reason_code"] == "AKI_SERIAL_PINNED"


# ---------------------------------------------------------------------------
# Security & RFC Audit Regression Tests (RFC 9525, RFC 5280, Fail-Closed)
# ---------------------------------------------------------------------------


def test_rfc9525_leaf_hostname_san_mismatch(engine: BadHopEngine) -> None:
    """Auditing neo4j.com against an unrelated hostname must FAIL all 4 browsers with LEAF_HOSTNAME_MISMATCH."""
    chain_pem = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")

    # Valid hostname passes today
    ok = engine.audit_chain(leaf_pem=chain_pem, hostname="neo4j.com", sim_date="2026-12-08")
    assert ok["overall_verdict"] == "PASS"
    for profile in ("chrome_edge", "windows_schannel", "firefox", "apple"):
        assert ok["stores"][profile]["verdict"] == "PASS"

    # Unrelated hostname fails all 4 browser stores with LEAF_HOSTNAME_MISMATCH
    bad = engine.audit_chain(
        leaf_pem=chain_pem, hostname="unrelated.example.com", sim_date="2026-12-08"
    )
    assert bad["overall_verdict"] == "FAIL"
    for profile in ("chrome_edge", "windows_schannel", "firefox", "apple"):
        assert bad["stores"][profile]["verdict"] == "FAIL"
        assert bad["stores"][profile]["reason_code"] == "LEAF_HOSTNAME_MISMATCH"
        assert "unrelated.example.com" in bad["stores"][profile]["reason_detail"]
    assert bad["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"


def test_firefox_preload_rejects_forged_leaf_and_mode_b_full_chain_check(
    engine: BadHopEngine,
) -> None:
    """
    1) A forged leaf with matching IssuerDN + AKI to WE1 (signed by a rogue key) MUST be rejected
       by Firefox preload cryptographic signature verification.
    2) Real firefox_vs_chrome_missing_intermediate.pem returns CHAIN_SWAP_POSSIBLE on 2026-12-08
       and LEAF_REISSUANCE_MANDATORY on 2027-03-15 (because WE1 itself is P-256 banned by Chrome).
    """
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    # Grab real WE1 cert from fixture 1 to steal its exact SubjectDN and SKI
    we1_chain = (FIXTURES_DIR / "google_we1_p256_intermediate.pem").read_text(encoding="utf-8")
    from cli.badhop_engine import split_pem_blocks

    we1_cert = x509.load_pem_x509_certificate(split_pem_blocks(we1_chain)[1].encode("utf-8"))
    we1_ski = we1_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest

    rogue_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    forged_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "forged.example.com")]))
        .issuer_name(we1_cert.subject)
        .public_key(rogue_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("forged.example.com")]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=we1_ski,
                authority_cert_issuer=None,
                authority_cert_serial_number=None,
            ),
            critical=False,
        )
        .sign(rogue_key, hashes.SHA256())
    )
    forged_pem = forged_leaf.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    forged_res = engine.audit_chain(
        leaf_pem=forged_pem, hostname="forged.example.com", sim_date="2026-12-08"
    )
    assert forged_res["stores"]["firefox"]["verdict"] == "FAIL"
    assert forged_res["stores"]["firefox"]["used_firefox_preload"] is False

    # Part 2: real missing-intermediate fixture across Today vs Mar 15, 2027
    leaf_only_pem = (FIXTURES_DIR / "firefox_vs_chrome_missing_intermediate.pem").read_text(
        encoding="utf-8"
    )
    res_today = engine.audit_chain(leaf_pem=leaf_only_pem, sim_date="2026-12-08")
    assert res_today["remediation"]["verdict"] == "CHAIN_SWAP_POSSIBLE"

    res_mar15 = engine.audit_chain(
        leaf_pem=leaf_only_pem, sim_date="2027-03-15", caa_domains=["pki.goog"]
    )
    assert res_mar15["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"
    assert res_mar15["remediation"]["reason_code"] == "MISSING_INTERMEDIATE_AND_TAINTED"


def test_fail_closed_db_open_and_concurrent_readers(tmp_path: Path) -> None:
    """Missing DB raises FileNotFoundError (no empty file created) and concurrent readers succeed."""
    missing = tmp_path / "does_not_exist.rl"
    with pytest.raises(FileNotFoundError):
        BadHopEngine(missing)
    assert not missing.exists()

    # Concurrent read-only readers against data/badhop.rl must both succeed without storage lock errors
    with BadHopEngine() as e1, BadHopEngine() as e2:
        r1 = e1.db.execute("MATCH (c:CACert) RETURN count(c) AS n").fetchone()
        r2 = e2.db.execute("MATCH (c:CACert) RETURN count(c) AS n").fetchone()
        assert int(r1["n"]) > 0
        assert int(r1["n"]) == int(r2["n"])


def test_fail_closed_bundle_audit_on_corrupted_or_partial_bundles(engine: BadHopEngine) -> None:
    """Corrupted/empty PEM bundles must return INVALID_BUNDLE or INCOMPLETE_AUDIT, NEVER CLEAN."""
    from cli.badhop_cli import run_bundle_audit

    # 1) Completely corrupted / 0 parsed certs -> INVALID_BUNDLE
    bad_only = "-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n"
    res_invalid = run_bundle_audit(engine, bundle_pem=bad_only, sim_date="2027-03-15")
    assert res_invalid["verdict"] == "INVALID_BUNDLE"
    assert res_invalid["total_certificates_in_bundle"] == 0
    assert res_invalid["parse_errors"] >= 1

    # 2) Valid clean cert + corrupted PEM block -> INCOMPLETE_AUDIT (never CLEAN!)
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    clean_root = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Clean Test Root")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Clean Test Root")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    partial_bundle = (
        clean_root.public_bytes(serialization.Encoding.PEM).decode("utf-8") + "\n" + bad_only
    )
    res_partial = run_bundle_audit(engine, bundle_pem=partial_bundle, sim_date="2027-03-15")
    assert res_partial["verdict"] == "INCOMPLETE_AUDIT"
    assert res_partial["total_certificates_in_bundle"] == 1
    assert res_partial["parse_errors"] == 1


def test_mode_b_preserves_strict_leaf_expiry(engine: BadHopEngine) -> None:
    """Auditing neo4j_com_live.pem with strict_leaf_expiry=True past expiry must return LEAF_REISSUANCE_MANDATORY."""
    chain_pem = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")
    res = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="neo4j.com",
        sim_date="2027-03-07",
        strict_leaf_expiry=True,
    )
    assert res["overall_verdict"] == "FAIL"
    assert res["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"
    assert res["remediation"]["reason_code"] == "LEAF_EXPIRED"


def test_date_aware_bundle_exposure_year_2100(
    engine: BadHopEngine, legacy_bundle_pem: str
) -> None:
    """Auditing legacy_container_ca_bundle.crt on 2100-01-01 must report 0 active exposed chains."""
    res_future = engine.audit_compromised_spki(
        custom_roots_pem=legacy_bundle_pem,
        sim_date="2100-01-01",
    )
    assert res_future["custom_bundle_exposed"] is False
    assert res_future["exposed_chain_count"] == 0


def test_mozilla_onecrl_only_isolated_from_windows_and_apple(engine: BadHopEngine) -> None:
    """A Mozilla-OneCRL-only revoked cert fails firefox without falsely failing Windows or Apple."""
    leaf = _make_dummy_node("leaf", "spki-0", is_ca=False, record_type="Leaf")
    inter = _make_dummy_node("onecrl-inter", "spki-1", is_ca=True, record_type="Intermediate")
    inter["in_mozilla_onecrl"] = True
    inter["revoked"] = False
    inter["revoked_global"] = False
    inter["windows_revoked"] = False
    inter["apple_revoked"] = False
    inter["chrome_revoked"] = False
    inter["emudhra_weak_key_compromised"] = False

    root = _make_dummy_node("root", "spki-2", is_ca=True, record_type="Root", trust_chrome=True)
    root["trust_mozilla"] = True
    root["trust_microsoft"] = True
    root["trust_apple"] = True

    ff = engine.validate_path([leaf, inter, root], "firefox", "2026-12-08")
    assert ff["valid"] is False
    assert ff["reason_code"] == "MOZILLA_ONECRL_REVOKED"

    win = engine.validate_path([leaf, inter, root], "windows_schannel", "2026-12-08")
    assert win["valid"] is True

    apple = engine.validate_path([leaf, inter, root], "apple", "2026-12-08")
    assert apple["valid"] is True


def test_intermediate_missing_key_cert_sign_and_san_name_constraints_without_hostname(
    engine: BadHopEngine,
) -> None:
    """
    1) Intermediate with KeyUsage present and keyCertSign=False fails with MISSING_KEY_CERT_SIGN.
    2) Leaf whose SAN contains a forbidden dNSName fails NAME_CONSTRAINT_VIOLATION even when hostname=None.
    """
    leaf = _make_dummy_node("leaf", "spki-0", is_ca=False, record_type="Leaf")
    leaf["san_dns"] = ["app.corp.example"]
    root = _make_dummy_node("root", "spki-2", is_ca=True, record_type="Root", trust_chrome=True)

    # 1) Missing keyCertSign on intermediate
    bad_ku_inter = _make_dummy_node("no-kcs", "spki-1", is_ca=True, record_type="Intermediate")
    bad_ku_inter["has_key_usage"] = True
    bad_ku_inter["key_cert_sign"] = False
    kcs_res = engine.validate_path([leaf, bad_ku_inter, root], "chrome_edge", "2026-12-08")
    assert kcs_res["valid"] is False
    assert kcs_res["reason_code"] == "MISSING_KEY_CERT_SIGN"

    # 2) Forbidden SAN dNSName triggers NAME_CONSTRAINT_VIOLATION even with hostname=None
    leaf_bad_san = _make_dummy_node("leaf-bad", "spki-0", is_ca=False, record_type="Leaf")
    leaf_bad_san["san_dns"] = ["app.corp.example", "secret.corp.example"]
    nc_inter = _make_dummy_node(
        "nc-inter",
        "spki-1",
        is_ca=True,
        record_type="Intermediate",
        permitted_dns=["corp.example"],
        excluded_dns=["secret.corp.example"],
    )
    nc_res = engine.validate_path([leaf_bad_san, nc_inter, root], "chrome_edge", "2026-12-08", hostname=None)
    assert nc_res["valid"] is False
    assert nc_res["reason_code"] == "NAME_CONSTRAINT_VIOLATION"


def test_truncated_unclosed_pem_block_returns_incomplete_audit(engine: BadHopEngine) -> None:
    """[valid root PEM] + [truncated BEGIN CERTIFICATE without END] must return INCOMPLETE_AUDIT, NEVER CLEAN."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from cli.badhop_cli import run_bundle_audit

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    clean_root = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Clean Trunc Test Root")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Clean Trunc Test Root")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    truncated_tail = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A_TRUNCATED"
    bundle_pem = (
        clean_root.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        + "\n"
        + truncated_tail
    )

    res = run_bundle_audit(engine, bundle_pem=bundle_pem, sim_date="2027-03-15")
    assert res["verdict"] == "INCOMPLETE_AUDIT"
    assert res["verdict"] != "CLEAN"
    assert res["total_certificates_in_bundle"] == 1
    assert res["parse_errors"] >= 1


def test_ip_name_constraints_and_subordinate_ca_san_name_constraints(engine: BadHopEngine) -> None:
    """
    1) Ancestor CA IP excluded_ip / permitted_ip constraints reject a leaf with a forbidden IP SAN.
    2) Ancestor CA DNS excluded_dns / permitted_dns constraints reject a chain when a subordinate
       intermediate CA carries a violating DNS SAN (even if the leaf itself matches!).
    """
    # 1) IP Name Constraints (permitted_ip & excluded_ip)
    leaf_ip = _make_dummy_node("leaf-ip", "spki-0", is_ca=False, record_type="Leaf")
    leaf_ip["san_dns"] = ["ok.corp.example"]
    leaf_ip["san_ips"] = ["192.0.2.42"]

    ip_constrained_ca = _make_dummy_node("ip-ca", "spki-1", is_ca=True, record_type="Intermediate")
    ip_constrained_ca["permitted_ip"] = ["198.51.100.0/24"]
    ip_constrained_ca["excluded_ip"] = ["192.0.2.0/24"]

    root = _make_dummy_node("root", "spki-2", is_ca=True, record_type="Root", trust_chrome=True)

    ip_fail = engine.validate_path([leaf_ip, ip_constrained_ca, root], "chrome_edge", "2026-12-08")
    assert ip_fail["valid"] is False
    assert ip_fail["reason_code"] == "NAME_CONSTRAINT_VIOLATION"

    # Permitted IP passes
    leaf_ip_ok = _make_dummy_node("leaf-ip-ok", "spki-0b", is_ca=False, record_type="Leaf")
    leaf_ip_ok["san_dns"] = ["ok.corp.example"]
    leaf_ip_ok["san_ips"] = ["198.51.100.10"]
    ip_ok = engine.validate_path([leaf_ip_ok, ip_constrained_ca, root], "chrome_edge", "2026-12-08")
    assert ip_ok["valid"] is True

    # 2) Subordinate intermediate CA carrying a violating DNS SAN while leaf itself is clean!
    clean_leaf = _make_dummy_node("clean-leaf", "spki-l", is_ca=False, record_type="Leaf")
    clean_leaf["san_dns"] = ["app.corp.example"]

    sub_inter = _make_dummy_node("sub-inter", "spki-i1", is_ca=True, record_type="Intermediate")
    sub_inter["san_dns"] = ["forbidden.evil.example"]

    parent_ca = _make_dummy_node(
        "parent-ca",
        "spki-i2",
        is_ca=True,
        record_type="Intermediate",
        permitted_dns=["corp.example"],
        excluded_dns=["forbidden.evil.example"],
    )
    root2 = _make_dummy_node("root2", "spki-r2", is_ca=True, record_type="Root", trust_chrome=True)

    sub_fail = engine.validate_path(
        [clean_leaf, sub_inter, parent_ca, root2],
        "chrome_edge",
        "2026-12-08",
        hostname="app.corp.example",
    )
    assert sub_fail["valid"] is False
    assert sub_fail["reason_code"] == "NAME_CONSTRAINT_VIOLATION"


def test_chain_audit_rejects_incomplete_pem(engine: BadHopEngine, legacy_bundle_pem: str) -> None:
    from cli.badhop_engine import PemInputError

    chain = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")
    truncated = "\n-----BEGIN CERTIFICATE-----\n"
    with pytest.raises(PemInputError, match="Certificate chain:.*missing END CERTIFICATE"):
        engine.audit_chain(chain + truncated)
    with pytest.raises(PemInputError, match="Intermediate certificates:.*missing END CERTIFICATE"):
        engine.audit_chain(chain, intermediates_pem=[truncated])
    with pytest.raises(PemInputError, match="Custom root bundle:.*missing END CERTIFICATE"):
        engine.audit_chain(chain, custom_roots_pem=legacy_bundle_pem + truncated)
    with pytest.raises(PemInputError, match="Custom root bundle: could not parse certificate"):
        engine.audit_chain(chain, custom_roots_pem=legacy_bundle_pem + truncated + "-----END CERTIFICATE-----\n")


def test_cli_json_rejects_incomplete_chain(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import json

    from cli.badhop_cli import main

    chain = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")
    path = tmp_path / "incomplete.pem"
    path.write_text(chain + "\n-----BEGIN CERTIFICATE-----\n", encoding="utf-8")

    assert main(["audit", "--pem", str(path), "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert "missing END CERTIFICATE" in result["error"]
    assert "overall_verdict" not in result


def test_cli_distinguishes_renewal_projection_from_expiry(engine: BadHopEngine) -> None:
    from cli.badhop_cli import build_plain_english_verdict, compute_policy_projection

    chain = (FIXTURES_DIR / "neo4j_com_live.pem").read_text(encoding="utf-8")
    date = "2027-03-15"
    strict = engine.audit_chain(chain, hostname="neo4j.com", sim_date=date, strict_leaf_expiry=True)
    strict_projection = compute_policy_projection(strict, date)
    assert strict["stores"]["chrome_edge"]["reason_code"] == "CERT_EXPIRED"
    assert strict_projection["active"] is False
    assert build_plain_english_verdict(strict, strict_projection)["headline"] is None

    projected = engine.audit_chain(chain, hostname="neo4j.com", sim_date=date)
    projection = compute_policy_projection(projected, date)
    assert projected["stores"]["chrome_edge"]["reason_code"] == "CHROME_MAR2027_P256_CA_DISTRUST"
    assert projection["active"] is True
    summary = build_plain_english_verdict(projected, projection)["summary"]
    assert summary is not None
    assert "expires Mar 6, 2027" in summary
    assert "If the renewal still chains through a P-256 CA" in summary


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _make_dummy_node(
    name: str,
    spki: str,
    is_ca: bool,
    record_type: str,
    trust_chrome: bool = False,
    path_len_constraint: int | None = None,
    permitted_dns: list[str] | None = None,
    excluded_dns: list[str] | None = None,
) -> dict:
    return {
        "sha256": f"sha-{name}",
        "spki_sha256": spki,
        "subject_dn_hash": f"dn-{name}",
        "issuer_dn_hash": f"iss-{name}",
        "display_name": name,
        "subject_cn": name,
        "issuer_cn": "Issuer",
        "serial_hex": "01",
        "ca_owner": "UnitTest CA",
        "record_type": record_type,
        "key_alg": "RSA",
        "key_curve": None,
        "key_bits": 2048,
        "is_p256_ca": False,
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2030-01-01T00:00:00Z",
        "is_ca": is_ca,
        "path_len_constraint": path_len_constraint,
        "ekus": ["serverAuth"],
        "permitted_dns": permitted_dns or [],
        "excluded_dns": excluded_dns or [],
        "trust_chrome": trust_chrome,
        "trust_mozilla": False,
        "trust_apple": False,
        "trust_microsoft": False,
        "chrome_distrust_after": None,
        "mozilla_distrust_after": None,
        "apple_distrust_after": None,
        "ms_distrust_after": None,
        "revoked": False,
        "revocation_reason": None,
        "in_mozilla_onecrl": False,
        "in_firefox_preload": False,
        "is_emudhra_oct2026": False,
        "emudhra_weak_key_compromised": False,
    }


# ---------------------------------------------------------------------------
# Regression Tests for Full Repo Audit Fixes (Bugs #1, #2, #3, #6, #7, #11, #12, #13)
# ---------------------------------------------------------------------------


def test_direct_ca_audit_enforces_p256_and_what_if_distrust(engine: BadHopEngine) -> None:
    """Bug #1: Direct CA audits must preserve is_p256_ca, record_type, and What-If distrust."""
    from cli.badhop_engine import parse_pem_cert, split_pem_blocks

    blocks = split_pem_blocks((FIXTURES_DIR / "google_we1_p256_intermediate.pem").read_text(encoding="utf-8"))
    we1_pem = blocks[1]

    parsed_we1 = parse_pem_cert(we1_pem, role="Leaf")
    assert parsed_we1.meta["is_ca"] is True
    assert parsed_we1.meta["is_p256_ca"] is True
    assert parsed_we1.meta["record_type"] == "Intermediate"

    res = engine.audit_chain(leaf_pem=we1_pem, sim_date="2027-03-15")
    assert res["leaf"]["is_ca"] is True
    assert res["overall_verdict"] == "FAIL"
    assert res["stores"]["chrome_edge"]["verdict"] == "FAIL"
    assert res["stores"]["chrome_edge"]["reason_code"] == "CHROME_MAR2027_P256_CA_DISTRUST"

    # What-If distrust targeting WE1 directly must also fail on 2026-12-08
    wif_res = engine.audit_chain(
        leaf_pem=we1_pem,
        sim_date="2026-12-08",
        what_if_distrust={"cert_sha256": res["leaf"]["sha256"]},
    )
    assert wif_res["overall_verdict"] == "FAIL"
    assert wif_res["stores"]["chrome_edge"]["reason_code"] == "WHAT_IF_CUSTOM_DISTRUST"


def test_any_extended_key_usage_normalized_in_db(engine: BadHopEngine) -> None:
    """Bug #2: 2.5.29.37.0 must be stored as 'anyExtendedKeyUsage' in data/badhop.rl."""
    raw_oid_rows = engine.db.execute(
        "MATCH (c:CACert) WHERE '2.5.29.37.0' IN c.ekus RETURN count(c) AS n"
    ).fetchone()
    assert raw_oid_rows["n"] == 0

    any_eku_rows = engine.db.execute(
        "MATCH (c:CACert) WHERE 'anyExtendedKeyUsage' IN c.ekus RETURN c.display_name AS name"
    ).fetchall()
    names = {r["name"] for r in any_eku_rows}
    assert "Trustwave Global Certification Authority" in names


def test_wildcard_san_dns_name_constraints() -> None:
    """Bug #3: Wildcard SANs must be evaluated as DNS subtrees, not stripped to bare parent."""
    from cli.badhop_engine import (
        dns_san_excluded_by_constraint,
        dns_san_permitted_by_constraint,
    )

    # Permitted: *.example.com is permitted by .example.com and example.com, NOT by sub.example.com
    assert dns_san_permitted_by_constraint("*.example.com", ".example.com") is True
    assert dns_san_permitted_by_constraint("*.example.com", "example.com") is True
    assert dns_san_permitted_by_constraint("*.example.com", "sub.example.com") is False
    assert dns_san_permitted_by_constraint("*.example.com", ".sub.example.com") is False
    assert dns_san_permitted_by_constraint("*.example.com", "notexample.com") is False

    # Excluded: *.example.com MUST be blocked by .example.com, example.com, AND sub.example.com
    assert dns_san_excluded_by_constraint("*.example.com", ".example.com") is True
    assert dns_san_excluded_by_constraint("*.example.com", "example.com") is True
    assert dns_san_excluded_by_constraint("*.example.com", "sub.example.com") is True
    assert dns_san_excluded_by_constraint("*.example.com", "other.com") is False
    assert dns_san_excluded_by_constraint("*.example.com", "notexample.com") is False


def test_path_len_constraint_excludes_self_issued_and_counts_direct_ca(engine: BadHopEngine) -> None:
    """Bug #11: RFC 5280 §6.1.4(l) excludes self-issued CAs and counts path[0] when auditing a CA."""
    root = {
        "sha256": "r1",
        "spki_sha256": "sr1",
        "subject_dn_hash": "dn_r",
        "issuer_dn_hash": "dn_r",
        "display_name": "Root",
        "record_type": "Root",
        "is_ca": True,
        "is_p256_ca": False,
        "has_key_usage": True,
        "key_cert_sign": True,
        "path_len_constraint": 0,
        "ekus": [],
        "not_before": "2020-01-01T00:00:00Z",
        "not_after": "2035-01-01T00:00:00Z",
        "trust_chrome": True,
        "revoked": False,
        "revoked_global": False,
        "chrome_revoked": False,
        "in_mozilla_onecrl": False,
        "emudhra_weak_key_compromised": False,
    }
    self_issued_ca = {
        **root,
        "sha256": "i_self",
        "spki_sha256": "si_self",
        "subject_dn_hash": "dn_i",
        "issuer_dn_hash": "dn_i",
        "display_name": "SelfIssuedInter",
        "record_type": "Intermediate",
        "path_len_constraint": None,
        "trust_chrome": False,
    }
    normal_ca = {
        **self_issued_ca,
        "sha256": "i_norm",
        "spki_sha256": "si_norm",
        "subject_dn_hash": "dn_norm",
        "issuer_dn_hash": "dn_r",
        "display_name": "NormalInter",
    }
    leaf = {
        **self_issued_ca,
        "sha256": "l1",
        "spki_sha256": "sl1",
        "subject_dn_hash": "dn_l",
        "issuer_dn_hash": "dn_i",
        "display_name": "leaf.example.com",
        "record_type": "Leaf",
        "is_ca": False,
        "ekus": ["serverAuth"],
        "san_dns": ["leaf.example.com"],
    }

    # Self-issued intermediate under pathLenConstraint=0 MUST pass
    res_self = engine.validate_path([leaf, self_issued_ca, root], "chrome_edge", "2026-12-08")
    assert res_self["valid"] is True

    # Direct CA audit of normal_ca under pathLenConstraint=0 MUST fail (1 non-self-issued CA below root)
    res_direct = engine.validate_path([normal_ca, root], "chrome_edge", "2026-12-08")
    assert res_direct["valid"] is False
    assert res_direct["reason_code"] == "PATH_LEN_CONSTRAINT_VIOLATED"


def test_mode_b_expired_leaf_default_and_caa_source(engine: BadHopEngine) -> None:
    """Bugs #12 & #13: Expired/not-yet-valid leaf with check_leaf_expiry=None returns LEAF_EXPIRED/LEAF_NOT_YET_VALID & preserves caa_source."""
    from datetime import datetime, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Inter")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.example.com")])

    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    expired_leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(inter_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("expired.example.com")]), critical=False)
        .sign(inter_key, hashes.SHA256())
    )

    to_pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    chain_pem = to_pem(expired_leaf) + "\n" + to_pem(inter_cert)
    res = engine.audit_chain(
        leaf_pem=chain_pem,
        hostname="expired.example.com",
        custom_roots_pem=to_pem(root_cert),
        sim_date="2026-12-08",
        caa_domains=["pki.goog"],
        caa_source="live_dns",
    )
    assert res["overall_verdict"] == "FAIL"
    assert res["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"
    assert res["remediation"]["reason_code"] == "LEAF_EXPIRED"
    assert res["remediation"]["caa_migration"]["caa_source"] == "live_dns"

    # Also verify Case 2 (tainted direct issuer) preserves caa_source='live_dns'
    fix1_pem = (FIXTURES_DIR / "google_we1_p256_intermediate.pem").read_text(encoding="utf-8")
    res_we1 = engine.audit_chain(
        leaf_pem=fix1_pem,
        hostname="signal.org",
        sim_date="2027-03-15",
        caa_domains=["pki.goog"],
        caa_source="live_dns",
    )
    assert res_we1["remediation"]["caa_migration"]["caa_source"] == "live_dns"


def test_cli_parse_host_port_and_openssl_flag_rejection() -> None:
    """Bug #7: parse_host_port handles bare/bracketed IPv6 and rejects invalid ports & leading '-'."""
    from cli.badhop_cli import _fetch_chain_via_openssl, parse_host_port

    assert parse_host_port("example.com") == ("example.com", 443)
    assert parse_host_port("https://example.com:8443/path?a=1") == ("example.com", 8443)
    assert parse_host_port("[::1]:8443") == ("::1", 8443)
    assert parse_host_port("2001:4860:4860::8888") == ("2001:4860:4860::8888", 443)

    for bad in ("example.com:abc", "example.com:99999", "example.com:0", "-servername", ""):
        with pytest.raises(ValueError):
            parse_host_port(bad)

    assert _fetch_chain_via_openssl("-proxy", 443, 1.0) == []


def test_audit_bug_regressions(engine: BadHopEngine, legacy_bundle_pem: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Regressions for audit findings #1, #2, #3, #4, #5, #6, #14, #16, #23."""
    from cli.badhop_cli import main
    from cli.badhop_engine import (
        _check_what_if,
        hostname_matches_leaf_san,
        split_pem_blocks,
        split_pem_blocks_strict,
    )
    from cli.badhop_mcp import WRITE_CYPHER_RE, _strip_cypher_literals

    # #2: Chrome distrust_after populated from ChromeTLSServerAuthenticationCSV
    row = engine.db.execute(
        "MATCH (c:CACert) WHERE c.chrome_distrust_after IS NOT NULL RETURN count(c) AS n"
    ).fetchone()
    assert int(row["n"]) > 0

    # #3: Pasting a trusted root alone (GTS Root R4 / ISRG Root X1) PASSES all 4 browser stores
    bundle_blocks = split_pem_blocks(legacy_bundle_pem)
    gts_r4_pem = bundle_blocks[2]
    isrg_x1_pem = bundle_blocks[5]
    for root_pem in (gts_r4_pem, isrg_x1_pem):
        res_root = engine.audit_chain(leaf_pem=root_pem, sim_date="2026-12-08")
        assert res_root["overall_verdict"] == "PASS"
        for st in ("chrome_edge", "windows_schannel", "firefox", "apple"):
            assert res_root["stores"][st]["verdict"] == "PASS"

    # #4: Unknown cert_sha256 in audit_compromised_spki returns empty result (not eMudhra fallback)
    res_unknown = engine.audit_compromised_spki(cert_sha256="00" * 32)
    assert res_unknown["found"] is False
    assert res_unknown["total_cross_owner_compromised_spkis"] == 0
    assert res_unknown["leaked_spkis"] == []

    # #5: BADHOP_DB_PATH env var is honored when --db is not passed
    missing_db = tmp_path / "nonexistent_env.rl"
    monkeypatch.setenv("BADHOP_DB_PATH", str(missing_db))
    assert main(["blast-radius", "--json"]) == 1
    monkeypatch.delenv("BADHOP_DB_PATH", raising=False)

    # #6: Mixed-quote Cypher write-filter bypass is blocked
    bypass = "MATCH (n) WHERE n.x = \"a'b\" CREATE (m:Fake) SET m.y = 'c' RETURN m"
    assert WRITE_CYPHER_RE.search(_strip_cypher_literals(bypass)) is not None

    # #14: IDNA normalization in hostname_matches_leaf_san
    assert hostname_matches_leaf_san("bücher.example", ["xn--bcher-kva.example"]) is True
    assert hostname_matches_leaf_san("sub.bücher.example", ["*.xn--bcher-kva.example"]) is True

    # #16: BEGIN TRUSTED CERTIFICATE PEM blocks are parsed cleanly
    trusted_pem = gts_r4_pem.replace("BEGIN CERTIFICATE", "BEGIN TRUSTED CERTIFICATE").replace(
        "END CERTIFICATE", "END TRUSTED CERTIFICATE"
    )
    t_blocks, t_errs = split_pem_blocks_strict(trusted_pem)
    assert len(t_blocks) == 1 and not t_errs
    assert parse_pem_cert(t_blocks[0], role="Root").meta["sha256"] == parse_pem_cert(gts_r4_pem, role="Root").meta["sha256"]

    # #23: What-If owner matching does not false-positive on substring ("Trust" vs Entrust/Trustwave/IdenTrust)
    for unrelated in ("Entrust", "Trustwave", "IdenTrust"):
        assert _check_what_if({"record_type": "Root", "is_ca": True, "ca_owner": unrelated}, "2026-12-08", [{"ca_owner": "Trust"}]) is None
    assert _check_what_if({"record_type": "Root", "is_ca": True, "ca_owner": "Google Trust Services LLC"}, "2026-12-08", [{"ca_owner": "Google Trust Services"}]) is not None


