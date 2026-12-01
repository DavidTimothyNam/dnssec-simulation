import secrets
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


# Create a query with a new transaction ID and nonce for each request.
def create_query(domain, record_type="A"):
    return {
        "type": "DNS_QUERY",
        "transaction_id": str(uuid.uuid4()),
        "name": domain,
        "record_type": record_type,
        "nonce": secrets.token_hex(16),
    }


def create_success_response(query, *, record_data, ttl, key_id, public_key,
                            signature, inception, expiration):
    """Build a successful response from a query and an already signed record."""
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "name": query["name"],
        "record_type": query["record_type"],
        "record_data": record_data,
        "ttl": ttl,
        "key_id": key_id,
        "public_key": public_key,
        "signature": signature,
        "inception": inception,
        "expiration": expiration,
        "status": "SUCCESS",
    }


def canonicalize_record(response):
    """Encode the signed record fields in their fixed, pipe-delimited order."""
    text_fields = ("name", "record_type", "record_data", "key_id", "transaction_id", "nonce")
    time_fields = ("inception", "expiration")
    for field in text_fields:
        if not isinstance(response[field], str):
            raise ValueError(f"{field} must be a string")
    for field in time_fields:
        if type(response[field]) is not int:
            raise ValueError(f"{field} must be an integer")

    fields = [
        response["name"],
        response["record_type"],
        response["record_data"],
        response["key_id"],
        str(response["inception"]),
        str(response["expiration"]),
        response["transaction_id"],
        response["nonce"],
    ]
    if any("|" in field for field in fields):
        raise ValueError("Canonical record fields must not contain '|'")
    return "|".join(fields).encode("utf-8")


def sign_record(record, private_key):
    """Sign a canonical record with an RSA private key and SHA-256."""
    return private_key.sign(
        # canonicalize record into a byte string before signing
        canonicalize_record(record),
        # mgf1 (based on sha256), random salt with length equivalent to the hash digest
        # --> the same record twice will produce different signatures
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
        # select the sha256 hash for the record
        hashes.SHA256(),
    )


def verify_record(record, signature, public_key):
    """Return whether the signature matches the record and public key."""
    try:
        public_key.verify(
            signature,
            canonicalize_record(record),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return False
    return True


def public_key_fingerprint(public_key):
    """Return the SHA-256 fingerprint of a public key as hexadecimal."""
    key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key_bytes)
    return digest.finalize().hex()


def is_public_key_trusted(public_key, trusted_fingerprint):
    """Check a public key against an independently configured fingerprint."""
    return secrets.compare_digest(public_key_fingerprint(public_key), trusted_fingerprint)
