from cryptography.hazmat.primitives.asymmetric import rsa

from client import (
    validate_public_key_trust,
    validate_response_contents,
    validate_response_matches_query,
    validate_validity_period,
)
from shared import canonicalize_record, create_query, create_success_response, public_key_fingerprint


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
