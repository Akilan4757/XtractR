"""Real RFC 3161 fixtures generated and checked by the installed OpenSSL binary."""
import hashlib
import os
import shutil
import subprocess
import time
import datetime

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
    key, cert = root / "root.key", root / "root.crt"
    _run(binary, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-days", "2", "-subj", "/CN=XtractR Test Root", "-keyout", key,
         "-out", cert, "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    signer_key, signer_cert = _make_leaf(binary, root, cert, key, "tsa-signer", "timeStamping")
    config = root / "tsa.cnf"
    config.write_text(f"""[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
dir = {root.as_posix()}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/{signer_cert.name}
signer_key = $dir/{signer_key.name}
signer_digest = sha256
default_policy = 1.2.3.4
other_policies = 1.2.3.5
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
[ ca ]
default_ca = ca_default
[ ca_default ]
dir = {root.as_posix()}
database = $dir/index.txt
new_certs_dir = $dir
certificate = $dir/root.crt
private_key = $dir/root.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 2
default_crl_days = 2
policy = policy_any
[ policy_any ]
commonName = supplied
""", encoding="utf-8")
    (root / "serial").write_text("01\n", encoding="ascii")
    (root / "crlnumber").write_text("01\n", encoding="ascii")
    (root / "index.txt").write_text("", encoding="ascii")
    crl = root / "tsa.crl"
    _run(binary, "ca", "-gencrl", "-config", config, "-out", crl)
    return binary, root, cert, signer_cert, signer_key, config, crl


def _token(openssl_fixture, query, token_path, config=None):
    binary, root, _, _, _, default_config, _ = openssl_fixture
    config = config or default_config
    _run(binary, "ts", "-reply", "-config", config, "-queryfile", query, "-out", token_path)
    return token_path.read_bytes()


def _make_leaf(binary, root, root_cert, root_key, name, eku=None, days=2):
    key, csr = root / f"{name}.key", root / f"{name}.csr"
    cert, ext = root / f"{name}.crt", root / f"{name}.ext"
    _run(binary, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
         "-keyout", key, "-out", csr)
    lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature"]
    if eku:
        lines.append(f"extendedKeyUsage=critical,{eku}")
    ext.write_text("\n".join(lines) + "\n", encoding="ascii")
    if days == 0:
        config = root / f"{name}-ca.cnf"
        config.write_text(f"""[ ca ]
default_ca = ca_default
[ ca_default ]
dir = {root.as_posix()}
database = $dir/{name}.index
new_certs_dir = $dir
certificate = {root_cert.as_posix()}
private_key = {root_key.as_posix()}
serial = $dir/{name}.serial
default_md = sha256
policy = policy_any
[ policy_any ]
commonName = supplied
""", encoding="utf-8")
        (root / f"{name}.index").write_text("", encoding="ascii")
        (root / f"{name}.serial").write_text("90\n", encoding="ascii")
        ext.write_text("[ tsa_ext ]\n" + "\n".join(lines) + "\n", encoding="ascii")
        _run(binary, "ca", "-batch", "-config", config, "-in", csr, "-out", cert,
             "-startdate", "20200101000000Z", "-enddate", "20210101000000Z",
             "-extfile", ext, "-extensions", "tsa_ext")
    else:
        _run(binary, "x509", "-req", "-in", csr, "-CA", root_cert, "-CAkey", root_key,
             "-set_serial", "100", "-days", str(days), "-sha256", "-extfile", ext, "-out", cert)
    return key, cert


def test_real_openssl_valid_token_nonce_imprint_policy_and_trust(openssl_fixture):
    binary, root, cert, _, _, _, crl = openssl_fixture
    data = b"canonical seal test fixture"
    client = TSAClient()
    query = client._build_timestamp_request(hashlib.sha256(data).digest(), 0x1A2B3C)
    query_path, token_path = root / "valid.tsq", root / "valid.tsr"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, token_path)
    ok, reason = verify_rfc3161_token(token, data, str(cert), "1.2.3.4", query=query,
                                      openssl=binary, crl_file=str(crl))
    assert ok, reason


def test_real_openssl_rejects_wrong_policy_imprint_nonce_and_signature(openssl_fixture):
    binary, root, cert, _, _, _, crl = openssl_fixture
    data = b"seal for rejection tests"
    good_query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 1234)
    query_path, token_path = root / "reject.tsq", root / "reject.tsr"
    query_path.write_bytes(good_query)
    token = _token(openssl_fixture, query_path, token_path)
    assert not verify_rfc3161_token(token, data, str(cert), "1.2.3.5", query=good_query, openssl=binary, crl_file=str(crl))[0]
    assert not verify_rfc3161_token(token, data + b"!", str(cert), query=good_query, openssl=binary, crl_file=str(crl))[0]
    replay_query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 5678)
    assert not verify_rfc3161_token(token, data, str(cert), query=replay_query, openssl=binary, crl_file=str(crl))[0]
    damaged = bytearray(token)
    damaged[-8] ^= 1
    assert not verify_rfc3161_token(bytes(damaged), data, str(cert), query=good_query, openssl=binary, crl_file=str(crl))[0]


def test_real_openssl_rejects_untrusted_and_malformed_inputs(openssl_fixture, tmp_path):
    binary, root, cert, _, _, _, crl = openssl_fixture
    data = b"untrusted fixture"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 998877)
    query_path = root / "untrusted.tsq"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, root / "untrusted.tsr")
    other_ca = tmp_path / "other-ca.pem"
    _run(binary, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Not trusted", "-keyout", tmp_path / "other.key", "-out", other_ca)
    assert not verify_rfc3161_token(token, data, str(other_ca), query=query, openssl=binary, crl_file=str(crl))[0]
    assert not verify_rfc3161_token(b"not DER", data, str(cert), query=query, openssl=binary, crl_file=str(crl))[0]
    assert not verify_rfc3161_token(token, data, str(cert), query=b"bad DER", openssl=binary, crl_file=str(crl))[0]


def test_real_openssl_rejects_expired_tsa_certificate(openssl_fixture):
    binary, root, root_cert, _, _, config, crl = openssl_fixture
    root_key = root / "root.key"
    key, expired_cert = _make_leaf(binary, root, root_cert, root_key, "expired-tsa", "timeStamping", days=0)
    expired_config = root / "expired.cnf"
    expired_config.write_text(config.read_text(encoding="utf-8").replace(
        "$dir/tsa-signer.crt", f"$dir/{expired_cert.name}").replace("$dir/tsa-signer.key", f"$dir/{key.name}"), encoding="utf-8")
    data = b"expired certificate seal"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 555)
    query_path = root / "expired.tsq"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, root / "expired.tsr", expired_config)
    time.sleep(2)
    ok, reason = verify_rfc3161_token(token, data, str(root_cert), query=query,
                                      openssl=binary, crl_file=str(crl))
    assert not ok, reason


def test_real_openssl_rejects_tsa_certificate_without_timestamp_eku(openssl_fixture):
    binary, root, root_cert, _, _, config, crl = openssl_fixture
    root_key = root / "root.key"
    key, no_eku_cert = _make_leaf(binary, root, root_cert, root_key, "no-eku-tsa", eku=None)
    no_eku_config = root / "no-eku.cnf"
    no_eku_config.write_text(config.read_text(encoding="utf-8").replace(
        "$dir/tsa-signer.crt", f"$dir/{no_eku_cert.name}").replace("$dir/tsa-signer.key", f"$dir/{key.name}"), encoding="utf-8")
    data = b"missing timestamp EKU"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 556)
    query_path = root / "no-eku.tsq"
    query_path.write_bytes(query)
    rejected = _run(binary, "ts", "-reply", "-config", no_eku_config,
                    "-queryfile", query_path, "-out", root / "no-eku.tsr", check=False)
    assert rejected.returncode != 0
    assert "invalid signer certificate purpose" in rejected.stderr.lower()


def test_real_openssl_rejects_revoked_tsa_certificate(openssl_fixture):
    binary, root, root_cert, _, _, config, _ = openssl_fixture
    root_key = root / "root.key"
    leaf_key, csr = root / "revoked-tsa.key", root / "revoked-tsa.csr"
    leaf_cert = root / "revoked-tsa.crt"
    extension_file = root / "revoked-tsa.ext"
    extension_file.write_text("[tsa_ext]\nbasicConstraints=critical,CA:FALSE\n"
                              "keyUsage=critical,digitalSignature\n"
                              "extendedKeyUsage=critical,timeStamping\n", encoding="ascii")
    _run(binary, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=revoked-tsa",
         "-keyout", leaf_key, "-out", csr)
    revoked_config = root / "revoked-ca.cnf"
    content = config.read_text(encoding="utf-8")
    content = content.replace("$dir/index.txt", "$dir/revoked-index.txt")
    content = content.replace("$dir/serial", "$dir/revoked-serial")
    content = content.replace("$dir/crlnumber", "$dir/revoked-crlnumber")
    revoked_config.write_text(content, encoding="utf-8")
    (root / "revoked-index.txt").write_text("", encoding="ascii")
    (root / "revoked-serial").write_text("90\n", encoding="ascii")
    (root / "revoked-crlnumber").write_text("01\n", encoding="ascii")
    _run(binary, "ca", "-batch", "-config", revoked_config, "-in", csr,
         "-out", leaf_cert, "-extfile", extension_file, "-extensions", "tsa_ext")
    end_line = _run(binary, "x509", "-in", leaf_cert, "-noout", "-enddate").stdout.strip()
    end_date = datetime.datetime.strptime(end_line.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
    end_serial = end_date.strftime("%y%m%d%H%M%SZ")
    serial = _run(binary, "x509", "-in", leaf_cert, "-noout", "-serial").stdout.strip().split("=", 1)[1].lower()
    subject = _run(binary, "x509", "-in", leaf_cert, "-noout", "-subject", "-nameopt", "compat").stdout.strip().split("=", 1)[1].strip()
    _run(binary, "ca", "-config", revoked_config, "-revoke", leaf_cert,
         "-crl_reason", "keyCompromise")
    revoked_crl = root / "revoked.crl"
    _run(binary, "ca", "-gencrl", "-config", revoked_config, "-out", revoked_crl)
    tsa_config = root / "revoked-tsa.cnf"
    tsa_config.write_text(content.replace("$dir/tsa-signer.crt", f"$dir/{leaf_cert.name}")
                          .replace("$dir/tsa-signer.key", f"$dir/{leaf_key.name}"), encoding="utf-8")
    data = b"revoked TSA certificate seal"
    query = TSAClient()._build_timestamp_request(hashlib.sha256(data).digest(), 557)
    query_path = root / "revoked.tsq"
    query_path.write_bytes(query)
    token = _token(openssl_fixture, query_path, root / "revoked.tsr", tsa_config)
    ok, reason = verify_rfc3161_token(token, data, str(root_cert), query=query,
                                      openssl=binary, crl_file=str(revoked_crl))
    assert not ok, reason
