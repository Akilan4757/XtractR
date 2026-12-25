"""Shared trust-sensitive verification helpers used by CLI and GUI."""
import hashlib
import os
import re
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
                         digest_policy="sha256", openssl=None, crl_file=None,
                         allowed_signature_algorithms=None):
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
    if not crl_file or not os.path.isfile(crl_file):
        return False, "A trusted TSA CRL is required; revocation status is otherwise incomplete."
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
            ts_text = subprocess.run([executable, "ts", "-reply", "-in", token_path, "-text"],
                                     capture_output=True, text=True, timeout=10, check=False)
            if ts_text.returncode:
                return False, "Malformed timestamp response: " + (ts_text.stderr.strip() or "OpenSSL could not parse response")
            policy_match = re.search(r"^Policy OID:\s*(\S+)\s*$", ts_text.stdout, flags=re.MULTILINE)
            actual_policy = policy_match.group(1) if policy_match else ""
            if policy and actual_policy != policy:
                return False, f"TSA policy OID mismatch: expected {policy}, received {actual_policy or 'missing'}"
            cms_path = os.path.join(temp, "token.der")
            extract_result = subprocess.run([executable, "ts", "-reply", "-in", token_path,
                                             "-token_out", "-out", cms_path],
                                            capture_output=True, text=True, timeout=10, check=False)
            if extract_result.returncode:
                return False, "Malformed RFC 3161 token: " + (extract_result.stderr.strip() or "OpenSSL could not decode token")
            text_result = subprocess.run([executable, "cms", "-cmsout", "-print", "-inform", "DER", "-in", cms_path],
                                         capture_output=True, text=True, timeout=10, check=False)
            if text_result.returncode:
                return False, "Malformed RFC 3161 CMS token: " + (text_result.stderr.strip() or "OpenSSL could not decode CMS")
            signer_info = text_result.stdout.split("signerInfos:", 1)[-1]
            digest_match = re.search(r"digestAlgorithm:\s*\n\s*algorithm:\s*([^\s(]+)", signer_info)
            signature_match = re.search(r"signatureAlgorithm:\s*\n\s*algorithm:\s*([^\s(]+)", signer_info)
            digest_algorithm = digest_match.group(1) if digest_match else ""
            signature_algorithm = signature_match.group(1) if signature_match else ""
            signature_line = ("sha256WithRSAEncryption" if digest_algorithm.lower() == "sha256" and
                              signature_algorithm.lower() == "rsaencryption" else signature_algorithm)
            allowed = allowed_signature_algorithms or ("sha256WithRSAEncryption", "ecdsa-with-SHA256", "ED25519")
            if isinstance(allowed, str):
                allowed = tuple(item.strip() for item in allowed.split(",") if item.strip())
            if not signature_line or signature_line.lower() not in {item.lower() for item in allowed}:
                return False, f"Disallowed/unknown TSA signature algorithm: {signature_line or 'missing'}"
            certs_path = os.path.join(temp, "embedded-certs.pem")
            signer_path = os.path.join(temp, "tsa-signer.pem")
            chain_path = os.path.join(temp, "tsa-chain.pem")
            cert_result = subprocess.run([executable, "pkcs7", "-inform", "DER", "-in", cms_path,
                                          "-print_certs", "-out", certs_path],
                                         capture_output=True, text=True, timeout=10, check=False)
            if cert_result.returncode:
                return False, "Could not extract TSA certificates from CMS token: " + cert_result.stderr.strip()
            pem_text = open(certs_path, encoding="ascii").read()
            certificates = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                                      pem_text, flags=re.DOTALL)
            if not certificates:
                return False, "RFC 3161 token has no embedded TSA signer certificate"
            with open(signer_path, "w", encoding="ascii") as stream:
                stream.write(certificates[0] + "\n")
            if len(certificates) > 1:
                with open(chain_path, "w", encoding="ascii") as stream:
                    stream.write("\n".join(certificates[1:]) + "\n")
            chain_command = [executable, "verify", "-purpose", "timestampsign", "-CAfile", ca_file,
                             "-CRLfile", crl_file, "-crl_check_all"]
            if len(certificates) > 1:
                chain_command += ["-untrusted", chain_path]
            chain_command.append(signer_path)
            chain_result = subprocess.run(chain_command, capture_output=True, text=True,
                                          timeout=20, check=False)
            if chain_result.returncode:
                return False, "TSA certificate trust/EKU/validity/revocation failed: " + (chain_result.stderr.strip() or chain_result.stdout.strip())
            result = subprocess.run(command, capture_output=True, text=True,
                                    timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"OpenSSL verification could not complete: {exc}"
        detail = (result.stdout + " " + result.stderr).strip()
        detail = detail or ("RFC 3161 verification passed" if result.returncode == 0 else "OpenSSL verification failed")
        chain_detail = (chain_result.stdout + " " + chain_result.stderr).strip()
        return result.returncode == 0, f"{version}; policy={policy or 'any trusted policy'}; digest={digest_policy}; signature={signature_line}; revocation=CRL checked; cert={chain_detail}; {detail}"
