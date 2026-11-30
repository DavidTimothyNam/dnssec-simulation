# Local DNS records and key helpers for the authoritative simulation server.

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from shared import public_key_fingerprint


PRIVATE_KEY_PATH = Path(__file__).with_name("server_private_key.pem")

DNS_RECORDS = {
    "www.example.com": "192.168.1.10",
    "mail.example.com": "192.168.1.20",
}


# Find an A record's IPv4 address or report why the lookup failed.
def lookup_record(name, record_type):
    if record_type != "A":
        raise ValueError(f"Unsupported record type: {record_type}")

    # The local table contains only A records; unknown names are a separate error.
    try:
        return DNS_RECORDS[name]
    except KeyError:
        raise LookupError(f"Unknown domain name: {name}") from None


# Generate and save a 2048-bit RSA signing key without replacing an existing one.
def generate_and_save_key(key_path=PRIVATE_KEY_PATH):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Never replace a key: clients may already trust its public-key fingerprint.
    with open(key_path, "xb") as key_file:
        key_file.write(pem)
    return private_key


# Load the saved RSA signing key for use across server restarts.
def load_server_key(key_path=PRIVATE_KEY_PATH):
    with open(key_path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(key_file.read(), password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise ValueError("Server signing key must be RSA with at least 2048 bits")
    return private_key


# Export only the public key as a PEM string suitable for a JSON response.
def export_public_key(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


if __name__ == "__main__":
    # Share this fingerprint independently so clients can configure their trust anchor.
    print("Server public-key fingerprint:", public_key_fingerprint(load_server_key().public_key()))
