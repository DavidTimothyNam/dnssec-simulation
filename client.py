import ipaddress
import time

from shared import is_public_key_trusted, verify_record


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


def validate_validity_period(response):
    """Reject a record outside its signed validity period."""
    inception = response.get("inception")
    expiration = response.get("expiration")
    if type(inception) is not int or type(expiration) is not int:
        raise ValueError("Validity times must be integer Unix timestamps")
    if inception >= expiration:
        raise ValueError("Expiration must be after inception")
    if not inception <= time.time() < expiration:
        raise ValueError("Response is not within its validity period")


def validate_public_key_trust(public_key, trusted_fingerprint):
    """Reject a public key that does not match the configured trust anchor."""
    if not is_public_key_trusted(public_key, trusted_fingerprint):
        raise ValueError("Response public key is not trusted")


def validate_record_signature(record, signature, public_key):
    """Reject a record whose signature does not match the public key."""
    if not verify_record(record, signature, public_key):
        raise ValueError("Record signature is invalid")


