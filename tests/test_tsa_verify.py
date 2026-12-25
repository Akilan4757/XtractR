import subprocess

from xtractr_verify import verify_rfc3161_token
from core.tsa import TSAClient
import hashlib
from core.verification import _parse_ts_query


def test_tsa_requires_external_trust_bundle(tmp_path):
    ok, message = verify_rfc3161_token(b"token", b"seal", None)
    assert not ok
    assert "CA bundle is required" in message


def test_tsa_requires_revocation_data(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("dummy")
    ok, message = verify_rfc3161_token(b"token", b"seal", str(ca), query=b"query")
    assert not ok
    assert "CRL is required" in message


def test_unsupported_digest_policy_fails_closed(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("not parsed because digest policy rejects first")
    ok, message = verify_rfc3161_token(b"token", b"seal", str(ca), query=b"request",
                                       digest_policy="sha1")
    assert not ok
    assert "Unsupported" in message


def test_timestamp_request_contains_secure_nonce_integer():
    query = TSAClient()._build_timestamp_request(b"x" * 32, 0x801234)
    assert b"\x02\x04\x00\x80\x12\x34" in query


def test_request_imprint_and_nonce_are_required_and_bound():
    data = b"original seal bytes"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 123456)
    assert _parse_ts_query(query, data) == 123456
    try:
        _parse_ts_query(query, data + b"tamper")
        assert False, "incorrect imprint accepted"
    except ValueError as exc:
        assert "imprint" in str(exc)
    # Query without nonce is not eligible for verification.
    no_nonce = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest())
    try:
        _parse_ts_query(no_nonce, data)
        assert False, "missing nonce accepted"
    except ValueError as exc:
        assert "nonce" in str(exc)


def test_tsa_verification_uses_ca_and_policy(monkeypatch, tmp_path):
    ca = tmp_path / "roots.pem"
    crl = tmp_path / "tsa.crl"
    ca.write_text("test trust anchor")
    crl.write_text("test crl")
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[-1] == "version":
            return subprocess.CompletedProcess(command, 0, "OpenSSL test", "")
        if command[1:4] == ["ts", "-reply", "-in"] and "-text" in command:
            return subprocess.CompletedProcess(command, 0, "Policy OID: 1.2.3.4", "")
        if "-token_out" in command:
            open(command[command.index("-out") + 1], "wb").write(b"cms")
            return subprocess.CompletedProcess(command, 0, "", "")
        if "-cmsout" in command:
            return subprocess.CompletedProcess(command, 0,
                "signerInfos:\n digestAlgorithm:\n  algorithm: sha256\n signatureAlgorithm:\n  algorithm: rsaEncryption", "")
        if "pkcs7" in command:
            open(command[command.index("-out") + 1], "w").write(
                "-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----\n")
            return subprocess.CompletedProcess(command, 0, "", "")
        if "verify" in command:
            return subprocess.CompletedProcess(command, 0, "tsa-signer.pem: OK", "")
        return subprocess.CompletedProcess(command, 0, "Verification: OK", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    data = b"seal"
    query = TSAClient()._build_timestamp_request(__import__("hashlib").sha256(data).digest(), 1234)
    ok, detail = verify_rfc3161_token(b"token", data, str(ca), "1.2.3.4", query=query,
                                      crl_file=str(crl))
    assert ok and "Verification: OK" in detail
    verify_cmd = next(command for command, _ in calls if command[1:3] == ["ts", "-verify"])
    assert "-CAfile" in verify_cmd and str(ca) in verify_cmd
    assert verify_cmd[-2:] == ["-policy", "1.2.3.4"]
    assert "-queryfile" in verify_cmd and "-data" not in verify_cmd
    chain_cmd = next(command for command, _ in calls if command[1] == "verify")
    assert "-CRLfile" in chain_cmd and "-crl_check_all" in chain_cmd
