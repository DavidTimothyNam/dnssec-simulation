from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from shared import canonicalize_record, create_query, create_success_response, sign_record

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
print(c_record)
