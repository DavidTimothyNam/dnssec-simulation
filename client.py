import ipaddress

from shared import canonicalize_record, create_query, create_success_response


def validate_response_matches_query(query, response):
    """Reject a response whose transaction ID or nonce differs from the query."""
    if response.get("transaction_id") != query["transaction_id"]:
        raise ValueError("Response transaction ID does not match the query")
    if response.get("nonce") != query["nonce"]:
        raise ValueError("Response nonce does not match the query")


def validate_response_contents(query, response):
    """Check the response status and the requested A record's contents."""
    if response.get("type") != "DNS_RESPONSE":
        raise ValueError("Invalid response type")
    if response.get("status") != "SUCCESS":
        raise ValueError("Response status is not SUCCESS")
    if response.get("name") != query["name"]:
        raise ValueError("Response name does not match the query")
    if response.get("record_type") != query["record_type"]:
        raise ValueError("Response record type does not match the query")
    if query["record_type"] != "A":
        raise ValueError("Only A records are supported")
    if not isinstance(response.get("record_data"), str):
        raise ValueError("Response record data must be an IPv4 address string")
    try:
        ipaddress.IPv4Address(response["record_data"])
    except (ValueError, TypeError):
        raise ValueError("Response record data is not a valid IPv4 address") from None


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

validate_response_matches_query(query, sample_response)
print("Transaction ID and nonce match")
validate_response_contents(query, sample_response)
print("Response contents match the query")

mismatched_response = sample_response.copy()
mismatched_response["nonce"] = "different-nonce"
try:
    validate_response_matches_query(query, mismatched_response)
except ValueError as error:
    print("Rejected sample response:", error)

invalid_address_response = sample_response.copy()
invalid_address_response["record_data"] = "not-an-ip-address"
try:
    validate_response_contents(query, invalid_address_response)
except ValueError as error:
    print("Rejected sample response:", error)
