import secrets
import uuid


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
    text_fields = ("name", "record_type", "record_data", "key_id")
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
    ]
    if any("|" in field for field in fields):
        raise ValueError("Canonical record fields must not contain '|'")
    return "|".join(fields).encode("utf-8")
