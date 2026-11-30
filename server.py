"""Local DNS records and lookup for the authoritative simulation server."""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


PRIVATE_KEY_PATH = Path(__file__).with_name("server_private_key.pem")

DNS_RECORDS = {
    "www.example.com": "192.168.1.10",
    "mail.example.com": "192.168.1.20",
}


def lookup_record(name, record_type):
    """Return an A record's IPv4 address or report why it cannot be found."""
    if record_type != "A":
        raise ValueError(f"Unsupported record type: {record_type}")

    # The local table contains only A records; unknown names are a separate error.
    try:
        return DNS_RECORDS[name]
    except KeyError:
        raise LookupError(f"Unknown domain name: {name}") from None


def generate_and_save_key(key_path=PRIVATE_KEY_PATH):
    """Generate a 2048-bit RSA signing key and save it as a private PEM file."""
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
