from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from shared import canonicalize_record, sign_record

# this temporary key exists only in memory for this demonstration.
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# record to sign
record = {
    "name": "www.example.com",
    "record_type": "A",
    "record_data": "192.168.1.10",
    "key_id": "demo-key",
    "inception": 1000000000,
    "expiration": 2000000000,
}

signature = sign_record(record, private_key)

private_key.public_key().verify(
    signature,
    canonicalize_record(record),
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
    hashes.SHA256(),
)

print("Signature verified for:", canonicalize_record(record))
