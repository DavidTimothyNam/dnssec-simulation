import argparse
import base64
import binascii
import ipaddress
import json
import socket
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from shared import (canonicalize_record, create_query, is_public_key_trusted,
                    public_key_fingerprint, verify_record)


def trace_step(*values):
    """Display a trace step with space and time to read it."""
    print(*values, flush=True)
    print(flush=True)
    time.sleep(1)


# Send one JSON query to the local UDP server and decode its response.
def exchange_query(query, host="127.0.0.1", port=53535, trace=False):
    packet = json.dumps(query).encode("utf-8")
    if len(packet) > 4096:
        raise ValueError("DNS query is too large")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # Allow time for the server to display its optional trace steps.
        sock.settimeout(10)
        sock.connect((host, port))
        try:
            if trace:
                trace_step(f"[client] Sending query to {host}:{port}: {packet.decode('utf-8')}")
            sock.send(packet)
            reply = sock.recv(4097)
        except socket.timeout:
            raise TimeoutError("DNS server did not respond") from None

    if len(reply) > 4096:
        raise ValueError("DNS response is too large")
    if trace:
        trace_step("[client] Received response:", reply.decode("utf-8", errors="replace"))
    try:
        response = json.loads(reply.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid JSON response from server") from None
    if not isinstance(response, dict):
        raise ValueError("DNS response must be a JSON object")
    return response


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


def validate_response(query, response, trusted_fingerprint, trace=False):
    """Return the address only when the response passes every check."""
    # reject responses that do not match the query, contain invalid data, or are stale
    if trace:
        trace_step("[client] Checking transaction ID, nonce, record contents, and validity period.")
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
    if trace:
        trace_step("[client] Response public-key fingerprint:", public_key_fingerprint(public_key))
        trace_step("[client] Comparing it with the independently supplied trust anchor.")
    validate_public_key_trust(public_key, trusted_fingerprint)
    if trace:
        trace_step("[client] Public key trusted; reconstructing the signed record.")

    # check the signature over the record, transaction ID, and nonce using that key
    try:
        if trace:
            trace_step("[client] Canonical record (UTF-8):", canonicalize_record(response).decode("utf-8"))
            trace_step("[client] Verifying the signature with RSA-PSS and SHA-256.")
        validate_record_signature(response, signature, public_key)
        if trace:
            trace_step("[client] Signature verified.")
    except (KeyError, TypeError) as error:
        raise ValueError("Invalid signed record fields") from error

    # only return the address after all checks have succeeded
    return response["record_data"]


# Ask for a trusted fingerprint before accepting any server answers.
def main(argv=None):
    """Prompt for domains until the user exits."""
    parser = argparse.ArgumentParser(description="Query and validate signed DNS simulation records")
    parser.add_argument("--trace", action="store_true", help="show the query and validation steps")
    args = parser.parse_args(argv)
    print("DNS security simulation (enter 'quit' to exit)")
    try:
        trusted_fingerprint = input("Server public-key fingerprint: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        return
    if len(trusted_fingerprint) != 64 or any(
            character not in "0123456789abcdef" for character in trusted_fingerprint):
        print("Enter the 64-character hexadecimal fingerprint from the server setup.")
        return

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

        # Only display an address after the signed response passes validation.
        query = create_query(domain)
        try:
            response = exchange_query(query, trace=args.trace)
            if response.get("status") == "ERROR":
                print("Server error:", response.get("error", "No DNS answer available"))
                continue
            address = validate_response(query, response, trusted_fingerprint, trace=args.trace)
        except (ValueError, TimeoutError, OSError) as error:
            print("Query failed:", error)
            continue
        except KeyboardInterrupt:
            print("\nExiting.")
            break
        print("Accepted address:", address)


if __name__ == "__main__":
    main()
