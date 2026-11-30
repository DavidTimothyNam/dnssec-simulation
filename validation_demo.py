import base64
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from client import (
    validate_public_key_trust,
    validate_response,
    validate_response_contents,
    validate_response_matches_query,
    validate_validity_period,
)
from shared import canonicalize_record, create_query, create_success_response, public_key_fingerprint, sign_record


# create a sample query and response for the validation examples
query = create_query("www.example.com")

sample_response = create_success_response(
    query,
    record_data="192.168.1.10",
    ttl=300,
    key_id="test-key",
    public_key="placeholder-public-key",
    signature="placeholder-signature",
    inception=1000000000,
    expiration=2000000000,
)

c_record = canonicalize_record(sample_response)

print("Query:", query)
print("Sample response:", sample_response)
print("Canonical record bytes:", c_record)

# check matching and mismatched transaction information
print("\nChecking the original response's transaction ID and nonce:")
validate_response_matches_query(query, sample_response)
print("Accepted: transaction ID and nonce match the query")
mismatched_response = sample_response.copy()
mismatched_response["nonce"] = "different-nonce"
print("Checking a response with a different nonce:")
try:
    validate_response_matches_query(query, mismatched_response)
except ValueError as error:
    print("Rejected sample response:", error)

# check valid and invalid response contents
print("\nChecking the original response's contents:")
validate_response_contents(query, sample_response)
print("Accepted: response contents match the query")
invalid_address_response = sample_response.copy()
invalid_address_response["record_data"] = "not-an-ip-address"
print("Checking a response with an invalid IPv4 address:")
try:
    validate_response_contents(query, invalid_address_response)
except ValueError as error:
    print("Rejected sample response:", error)

# check a current and an expired validity period
print("\nChecking the original response's validity period:")
validate_validity_period(sample_response)
print("Accepted: response is within its validity period")
expired_response = sample_response.copy()
expired_response["expiration"] = 1000000001
print("Checking a response with an expired validity period:")
try:
    validate_validity_period(expired_response)
except ValueError as error:
    print("Rejected sample response:", error)

# check a trusted and an untrusted fingerprint using a temporary key
# a real trust anchor must be configured independently
demo_public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
demo_trust_anchor = public_key_fingerprint(demo_public_key)
print("\nChecking the demo key against its trusted fingerprint:")
validate_public_key_trust(demo_public_key, demo_trust_anchor)
print("Accepted: demo public key matches the trust anchor")
print("Checking the demo key against a different fingerprint:")
try:
    validate_public_key_trust(demo_public_key, "0" * 64)
except ValueError as error:
    print("Rejected sample public key:", error)

# create a temporary signed record for the combined validation example
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
now = int(time.time())
signed_record = {
    "name": query["name"],
    "record_type": query["record_type"],
    "record_data": "192.168.1.10",
    "key_id": "demo-key",
    "inception": now - 60,
    "expiration": now + 300,
    "transaction_id": query["transaction_id"],
    "nonce": query["nonce"],
}
signature = base64.b64encode(sign_record(signed_record, private_key)).decode("ascii")
pem_key = public_key.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode("ascii")
signed_response = create_success_response(
    query, record_data=signed_record["record_data"], ttl=300,
    key_id=signed_record["key_id"], public_key=pem_key, signature=signature,
    inception=signed_record["inception"], expiration=signed_record["expiration"],
)
trusted_fingerprint = public_key_fingerprint(public_key)

# check the complete response and a replay modified for a new query
print("\nChecking a locally signed response with all validation checks:")
print("Accepted address:", validate_response(query, signed_response, trusted_fingerprint))
new_query = create_query(query["name"], query["record_type"])
replayed_response = signed_response.copy()
replayed_response["transaction_id"] = new_query["transaction_id"]
replayed_response["nonce"] = new_query["nonce"]
print("Checking a replay with transaction ID and nonce changed to match a new query:")
try:
    validate_response(new_query, replayed_response, trusted_fingerprint)
except ValueError as error:
    print("Rejected replay:", error)
