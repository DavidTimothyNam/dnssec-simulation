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
address = validate_response(query, signed_response, trusted_fingerprint)
if address != signed_record["record_data"]:
    raise RuntimeError("The valid response returned an unexpected address")
print("Accepted address:", address)


def show_rejection(description, response, expected_query=query):
    """Show why a modified response is rejected by the combined validator."""
    print("\nChecking", description + ":")
    try:
        address = validate_response(expected_query, response, trusted_fingerprint)
    except ValueError as error:
        print("Rejected:", error)
        return
    raise RuntimeError(f"Unexpectedly accepted {description}: {address}")


# change signed record fields while retaining the original signature
for description, changes in (
    ("a changed IPv4 address", {"record_data": "192.168.1.99"}),
    ("a changed key identifier", {"key_id": "other-key"}),
    ("a changed inception time still within the valid period", {"inception": now - 30}),
):
    show_rejection(description, {**signed_response, **changes})

# check response and query fields before signature verification
for description, changes in (
    ("a different domain name", {"name": "other.example.com"}),
    ("a different record type", {"record_type": "AAAA"}),
    ("a malformed IPv4 address", {"record_data": "not-an-ip-address"}),
    ("a different transaction ID", {"transaction_id": "other-transaction"}),
    ("a different nonce", {"nonce": "other-nonce"}),
    ("an unsuccessful status", {"status": "ERROR"}),
    ("an invalid response type", {"type": "DNS_QUERY"}),
):
    show_rejection(description, {**signed_response, **changes})

# check invalid validity periods
for description, changes in (
    ("an expired response", {"inception": now - 120, "expiration": now - 60}),
    ("a response not yet valid", {"inception": now + 60, "expiration": now + 120}),
    ("an inverted validity period", {"inception": now + 60, "expiration": now - 60}),
):
    show_rejection(description, {**signed_response, **changes})

# check an untrusted key, a corrupted signature, and malformed encodings
other_public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
other_pem = other_public_key.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode("ascii")
signature_bytes = base64.b64decode(signature)
corrupted_signature = bytes([signature_bytes[0] ^ 1]) + signature_bytes[1:]
for description, changes in (
    ("a substituted public key", {"public_key": other_pem}),
    ("a corrupted signature", {"signature": base64.b64encode(corrupted_signature).decode("ascii")}),
    ("a malformed public key", {"public_key": "not a public key"}),
    ("a malformed Base64 signature", {"signature": "not base64!"}),
):
    show_rejection(description, {**signed_response, **changes})

# check a replay as received and one changed to match a new query
new_query = create_query(query["name"], query["record_type"])
show_rejection("a response replayed for a new query", signed_response, new_query)
replayed_response = signed_response.copy()
replayed_response["transaction_id"] = new_query["transaction_id"]
replayed_response["nonce"] = new_query["nonce"]
show_rejection("a replay changed to match the new query", replayed_response, new_query)
