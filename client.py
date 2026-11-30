import base64
import binascii
import ipaddress
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from shared import create_query, is_public_key_trusted, verify_record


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


def validate_response(query, response, trusted_fingerprint):
    """Return the address only when the response passes every check."""
    # reject responses that do not match the query, contain invalid data, or are stale
    validate_response_matches_query(query, response)
    validate_response_contents(query, response)
    validate_validity_period(response)

    # turn the PEM public key and Base64 signature in the response into usable values
    try:
        public_key = serialization.load_pem_public_key(response["public_key"].encode("ascii"))
        signature = base64.b64decode(response["signature"], validate=True)
    except (KeyError, AttributeError, TypeError, ValueError, UnicodeError, binascii.Error):
        raise ValueError("Invalid response public key or signature encoding") from None

    # require the project's RSA key type and minimum key size
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise ValueError("Response public key must be RSA with at least 2048 bits")

    # trust the key only if it matches the independently configured fingerprint
    validate_public_key_trust(public_key, trusted_fingerprint)

    # check the signature over the record, transaction ID, and nonce using that key
    try:
        validate_record_signature(response, signature, public_key)
    except (KeyError, TypeError) as error:
        raise ValueError("Invalid signed record fields") from error

    # only return the address after all checks have succeeded
    return response["record_data"]


def main():
    """Prompt for domains until the user exits."""
    print("DNS security simulation (enter 'quit' to exit)")
    while True:
        try:
            domain = input("Domain name: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if domain.lower() == "quit":
            print("Exiting.")
            break
        if not domain:
            print("Enter a domain name or 'quit'.")
            continue

        # create a query for the future server communication
        query = create_query(domain)
        print("Query created:", query)
        print("Server communication is not yet configured.")


if __name__ == "__main__":
    main()
