"""Real RFC 3161 fixtures generated and checked by the installed OpenSSL binary."""
import hashlib
import os
import shutil
import subprocess

import pytest

from core.tsa import TSAClient
from core.verification import verify_rfc3161_token


def _run(binary, *args, check=True):
    result = subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=30)
    if check and result.returncode:
        pytest.fail(f"OpenSSL command failed: {result.args}\n{result.stdout}\n{result.stderr}")
    return result


@pytest.fixture(scope="module")
def openssl_fixture(tmp_path_factory):
    binary = os.environ.get("XTRACTR_OPENSSL") or shutil.which("openssl")
    if not binary:
        pytest.skip("OpenSSL executable is required for RFC 3161 integration fixtures")
    root = tmp_path_factory.mktemp("real-tsa")
    key, cert = root / "tsa.key", root / "tsa.crt"
    _run(binary, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-days", "2", "-subj", "/CN=XtractR Test TSA", "-keyout", key,
         "-out", cert, "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
         "-addext", "extendedKeyUsage=critical,timeStamping")
    config = root / "tsa.cnf"
    config.write_text(f"""[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
dir = {root.as_posix()}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4
other_policies = 1.2.3.5
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
""", encoding="utf-8")
    (root / "serial").write_text("01\n", encoding="ascii")
    return binary, root, cert, config


def _token(openssl_fixture, query, token_path):
    binary, root, _, config = openssl_fixture
    _run(binary, "ts", "-reply", "-config", config, "-queryfile", query, "-out", token_path)
    return token_path.read_bytes()


def test_real_openssl_valid_token_nonce_imprint_policy_and_trust(openssl_fixture):
    binary, root, cert, _ = openssl_fixture
    data = b"canonical seal test fixture"
    client = TSAClient()
    query = client._build_timestamp_request(hashlib.sha256(data).digest(), 0x1A2B3C)
    query_path, token_path = root / "valid.tsq", root / "valid.tsr"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, token_path)
    ok, reason = verify_rfc3161_token(token, data, str(cert), "1.2.3.4", query=query, openssl=binary)
    assert ok, reason


def test_real_openssl_rejects_wrong_policy_imprint_nonce_and_signature(openssl_fixture):
    binary, root, cert, _ = openssl_fixture
    data = b"seal for rejection tests"
    good_query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 1234)
    query_path, token_path = root / "reject.tsq", root / "reject.tsr"
    query_path.write_bytes(good_query)
    token = _token(openssl_fixture, query_path, token_path)
    assert not verify_rfc3161_token(token, data, str(cert), "1.2.3.5", query=good_query, openssl=binary)[0]
    assert not verify_rfc3161_token(token, data + b"!", str(cert), query=good_query, openssl=binary)[0]
    replay_query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 5678)
    assert not verify_rfc3161_token(token, data, str(cert), query=replay_query, openssl=binary)[0]
    damaged = bytearray(token)
    damaged[-8] ^= 1
    assert not verify_rfc3161_token(bytes(damaged), data, str(cert), query=good_query, openssl=binary)[0]


def test_real_openssl_rejects_untrusted_and_malformed_inputs(openssl_fixture, tmp_path):
    binary, root, cert, _ = openssl_fixture
    data = b"untrusted fixture"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 998877)
    query_path = root / "untrusted.tsq"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, root / "untrusted.tsr")
    other_ca = tmp_path / "other-ca.pem"
    _run(binary, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Not trusted", "-keyout", tmp_path / "other.key", "-out", other_ca)
    assert not verify_rfc3161_token(token, data, str(other_ca), query=query, openssl=binary)[0]
    assert not verify_rfc3161_token(b"not DER", data, str(cert), query=query, openssl=binary)[0]
    assert not verify_rfc3161_token(token, data, str(cert), query=b"bad DER", openssl=binary)[0]
