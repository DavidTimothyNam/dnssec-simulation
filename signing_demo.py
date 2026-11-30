from cryptography.hazmat.primitives.asymmetric import rsa

from client import validate_record_signature
from shared import (
    canonicalize_record,
    is_public_key_trusted,
    public_key_fingerprint,
    sign_record,
    verify_record,
)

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
    "transaction_id": "demo-transaction",
    "nonce": "demo-nonce",
}

signature = sign_record(record, private_key)

print("Canonical record:", canonicalize_record(record))
print("Signature valid:", verify_record(record, signature, private_key.public_key()))

# demonstrate the client accepting the original record's signature
print("Checking the original record with the client validation function:")
validate_record_signature(record, signature, private_key.public_key())
print("Accepted: record signature is valid")

# copy the original record and modify it for comparison.
modified_record = record.copy()

# change record type
modified_record["record_data"] = "192.168.1.99"
print("Changed address valid:", verify_record(modified_record, signature, private_key.public_key()))

# demonstrate the client rejecting the modified record
print("Checking the changed address with the client validation function:")
try:
    validate_record_signature(modified_record, signature, private_key.public_key())
except ValueError as error:
    print("Rejected:", error)

# sign with different key
other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
print("Wrong public key valid:", verify_record(record, signature, other_key.public_key()))
print("Public key fingerprint:", public_key_fingerprint(private_key.public_key()))
print("Other key fingerprint: ", public_key_fingerprint(other_key.public_key()))

# the fingerprint temporarily stands in for a trust anchor configured independently.
# this should happen during initial set up before server and client communicate
trusted_fingerprint = public_key_fingerprint(private_key.public_key())
print("Original key trusted:", is_public_key_trusted(private_key.public_key(), trusted_fingerprint))
print("Other key trusted:", is_public_key_trusted(other_key.public_key(), trusted_fingerprint))

# corrupt the signature
corrupted_signature = bytes([signature[0] ^ 1]) + signature[1:]
print("Corrupted signature valid:", verify_record(record, corrupted_signature, private_key.public_key()))

# all cases above result in an invalid record
# Canonical record: b'www.example.com|A|192.168.1.10|demo-key|1000000000|2000000000'
# Signature valid: True
# Changed address valid: False
# Wrong public key valid: False
# Corrupted signature valid: False
