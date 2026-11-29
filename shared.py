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
