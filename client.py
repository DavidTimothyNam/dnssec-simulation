from shared import create_query, create_success_response

def canonicalize_record(response):
    fields = [
        response["name"],
        response["record_type"],
        response["record_data"],
        response["key_id"],
        str(response["inception"]),
        str(response["expiration"])
    ]

    return "|".join(fields).encode("utf-8")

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
