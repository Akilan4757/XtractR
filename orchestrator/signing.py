"""Legacy signing API backed by encrypted Ed25519 private-key files.

Pass a passphrase explicitly (or set XTRACTR_PASSPHRASE). New code should use
``core.crypto.IdentityManager``; this module remains for original integrations.
"""
import os
import stat

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def _password(passphrase):
    value = passphrase if passphrase is not None else os.environ.get("XTRACTR_PASSPHRASE")
    if isinstance(value, str):
        value = value.encode("utf-8")
    if not value or len(value) < 12:
        raise ValueError("A signing passphrase of at least 12 characters is required (argument or XTRACTR_PASSPHRASE)")
    return value


def generate_keys(key_dir, passphrase=None):
    """Generate a key pair; the private PEM is encrypted at rest."""
    password = _password(passphrase)
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    os.makedirs(key_dir, mode=0o700, exist_ok=True)
    priv_path = os.path.join(key_dir, "investigator_priv.pem")
    with open(priv_path, "wb") as stream:
        stream.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password),
        ))
    try:
        os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    with open(os.path.join(key_dir, "investigator_pub.pem"), "wb") as stream:
        stream.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return private_key, public_key


def load_keys(key_dir, passphrase=None):
    """Load an encrypted pair, creating one only when neither file exists."""
    priv_path = os.path.join(key_dir, "investigator_priv.pem")
    pub_path = os.path.join(key_dir, "investigator_pub.pem")
    if not os.path.exists(priv_path) and not os.path.exists(pub_path):
        return generate_keys(key_dir, passphrase)
    if not os.path.isfile(priv_path) or not os.path.isfile(pub_path):
        raise ValueError("Incomplete signing key pair; refusing to silently replace evidence identity")
    private_key = serialization.load_pem_private_key(
        open(priv_path, "rb").read(), password=_password(passphrase))
    public_key = serialization.load_pem_public_key(open(pub_path, "rb").read())
    derived = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    stored = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    if derived != stored:
        raise ValueError("Signing private/public keys do not match")
    return private_key, public_key


def sign_data(private_key, data):
    return private_key.sign(data)


def verify_signature(public_key, signature, data):
    try:
        public_key.verify(signature, data)
        return True
    except Exception:
        return False
