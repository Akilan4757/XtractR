"""Shared trust-sensitive verification helpers used by CLI and GUI."""
import hashlib
import os
import subprocess
import tempfile


def _der_item(data, offset):
    if offset + 2 > len(data):
        raise ValueError("truncated ASN.1 item")
    tag, first = data[offset], data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7f
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("invalid ASN.1 length")
        length = int.from_bytes(data[pos:pos + count], "big")
        if length < 0x80:
            raise ValueError("non-minimal ASN.1 length")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("ASN.1 item exceeds input")
    return tag, data[pos:end], end


def _parse_ts_query(query, stamped_data, required_digest="sha256"):
    tag, body, end = _der_item(query, 0)
    if tag != 0x30 or end != len(query):
        raise ValueError("timestamp request is not one DER SEQUENCE")
    tag, version, pos = _der_item(body, 0)
    if tag != 0x02 or version != b"\x01":
        raise ValueError("unsupported timestamp request version")
    tag, imprint, pos = _der_item(body, pos)
    if tag != 0x30:
        raise ValueError("messageImprint missing")
    tag, algorithm, apos = _der_item(imprint, 0)
    if tag != 0x30:
        raise ValueError("messageImprint algorithm missing")
    tag, oid, _ = _der_item(algorithm, 0)
    allowed = {"sha256": bytes.fromhex("608648016503040201")}
    if required_digest.lower() not in allowed or tag != 0x06 or oid != allowed[required_digest.lower()]:
        raise ValueError("unsupported or disallowed timestamp imprint digest")
    tag, digest, iend = _der_item(imprint, apos)
    if tag != 0x04 or iend != len(imprint) or len(digest) != 32:
        raise ValueError("malformed SHA-256 messageImprint")
    tag, nonce, pos = _der_item(body, pos)
    if tag != 0x02 or not nonce or nonce[0] & 0x80 or int.from_bytes(nonce, "big") == 0:
        raise ValueError("missing or malformed RFC 3161 nonce")
    if hashlib.sha256(stamped_data).digest() != digest:
        raise ValueError("timestamp request message imprint does not match seal.json")
    # Remaining request fields may only be certReq BOOLEAN and extensions [0].
    while pos < len(body):
        tag, _, pos = _der_item(body, pos)
        if tag not in (0x01, 0xa0):
            raise ValueError("unexpected timestamp request field")
    return int.from_bytes(nonce, "big")


def verify_rfc3161_token(token, stamped_data, ca_file, policy="", query=None,
                         digest_policy="sha256", openssl=None):
    """Verify request binding then RFC 3161 response using explicitly trusted CA roots.

    OpenSSL receives the request file only: -queryfile and -data are mutually
    exclusive in OpenSSL ts. The request imprint is independently bound to data above.
    """
    if not ca_file or not os.path.isfile(ca_file):
        return False, "A trusted TSA CA bundle is required."
    if not query:
        return False, "The signed RFC 3161 request record (including nonce) is missing."
    if digest_policy.lower() != "sha256":
        return False, f"Unsupported or disallowed imprint digest policy: {digest_policy}."
    try:
        _parse_ts_query(query, stamped_data, digest_policy)
    except ValueError as exc:
        return False, str(exc)
    executable = openssl or os.environ.get("XTRACTR_OPENSSL", "openssl")
    with tempfile.TemporaryDirectory(prefix="xtractr-tsa-") as temp:
        token_path = os.path.join(temp, "token.tsr")
        query_path = os.path.join(temp, "request.tsq")
        with open(token_path, "wb") as stream:
            stream.write(token)
        with open(query_path, "wb") as stream:
            stream.write(query)
        command = [executable, "ts", "-verify", "-in", token_path,
                   "-queryfile", query_path, "-CAfile", ca_file]
        if policy:
            command += ["-policy", policy]
        try:
            version_result = subprocess.run([executable, "version"], capture_output=True,
                                            text=True, timeout=10, check=False)
            version = (version_result.stdout or version_result.stderr).strip() or "OpenSSL version unknown"
            result = subprocess.run(command, capture_output=True, text=True,
                                    timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"OpenSSL verification could not complete: {exc}"
        detail = (result.stdout + " " + result.stderr).strip()
        detail = detail or ("RFC 3161 verification passed" if result.returncode == 0 else "OpenSSL verification failed")
        return result.returncode == 0, f"{version}; policy={policy or 'any trusted policy'}; digest={digest_policy}; {detail}"
