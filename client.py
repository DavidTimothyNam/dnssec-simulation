from shared import create_query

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

sample_response = {
        "name": "www.example.com",
        "record_type": "A",
        "record_data": "192.168.1.10",
        "key_id": "test-key",
        "inception": 1000000000,
        "expiration": 2000000000
    }

c_record = canonicalize_record(sample_response)

print(c_record)
