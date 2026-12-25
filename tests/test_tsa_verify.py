import subprocess

from xtractr_verify import verify_rfc3161_token
from core.tsa import TSAClient


def test_tsa_requires_external_trust_bundle(tmp_path):
    ok, message = verify_rfc3161_token(b"token", b"seal", None)
    assert not ok
    assert "CA bundle is required" in message


def test_timestamp_request_contains_secure_nonce_integer():
    query = TSAClient()._build_timestamp_request(b"x" * 32, 0x801234)
    assert b"\x02\x04\x00\x80\x12\x34" in query


def test_tsa_verification_uses_ca_and_policy(monkeypatch, tmp_path):
    ca = tmp_path / "roots.pem"
    ca.write_text("test trust anchor")
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "Verification: OK", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    ok, detail = verify_rfc3161_token(b"token", b"seal", str(ca), "1.2.3.4", query=b"query")
    assert ok and "Verification: OK" in detail
    assert "-CAfile" in calls[0][0] and str(ca) in calls[0][0]
    assert calls[0][0][-2:] == ["-policy", "1.2.3.4"]
