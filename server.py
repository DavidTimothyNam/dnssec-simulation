# Local DNS records and signing helpers for the authoritative simulation server.

import argparse
import base64
import json
import socket
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from shared import canonicalize_record, create_success_response, public_key_fingerprint, sign_record


def trace_step(*values):
    """Display a trace step with space and time to read it."""
    print(*values, flush=True)
    print(flush=True)
    time.sleep(1)


PRIVATE_KEY_PATH = Path(__file__).with_name("server_private_key.pem")
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 53535
MAX_PACKET_SIZE = 4096

DNS_RECORDS = {
    "www.example.com": "192.168.1.10",
    "mail.example.com": "192.168.1.20",
}


# Find an A record's IPv4 address or report why the lookup failed.
def lookup_record(name, record_type):
    if record_type != "A":
        raise ValueError(f"Unsupported record type: {record_type}")

    # The table contains only A records. Report unknown names separately.
    try:
        return DNS_RECORDS[name]
    except KeyError:
        raise LookupError(f"Unknown domain name: {name}") from None


# Generate and save a 2048-bit RSA signing key without replacing an existing one.
def generate_and_save_key(key_path=PRIVATE_KEY_PATH):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Never replace a key because clients may already trust its fingerprint.
    with open(key_path, "xb") as key_file:
        key_file.write(pem)
    return private_key


# Load the saved RSA signing key for use across server restarts.
def load_server_key(key_path=PRIVATE_KEY_PATH):
    with open(key_path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(key_file.read(), password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise ValueError("Server signing key must be RSA with at least 2048 bits")
    return private_key


# Export only the public key as a PEM string suitable for a JSON response.
def export_public_key(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


# Sign an A record for this query and build a response the client can validate.
def create_signed_response(query, private_key, trace=False):
    address = lookup_record(query["name"], query["record_type"])
    now = int(time.time())
    ttl = 300
    key_id = public_key_fingerprint(private_key.public_key())
    record = {
        "name": query["name"],
        "record_type": query["record_type"],
        "record_data": address,
        "key_id": key_id,
        "inception": now,
        "expiration": now + ttl,
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
    }
    if trace:
        trace_step("[server] Lookup result:", address)
        trace_step("[server] Canonical record (UTF-8):", canonicalize_record(record).decode("utf-8"))
        trace_step("[server] Signing canonical record with RSA-PSS and SHA-256.")
    # Signing the transaction ID and nonce binds this answer to this query.
    signature = base64.b64encode(sign_record(record, private_key)).decode("ascii")
    if trace:
        trace_step("[server] Signature (Base64):", signature)
    return create_success_response(
        query,
        record_data=address,
        ttl=ttl,
        key_id=key_id,
        public_key=export_public_key(private_key),
        signature=signature,
        inception=record["inception"],
        expiration=record["expiration"],
    )


# Return an error without an address or signature for the client to trust.
def create_error_response(query, message):
    response = {"type": "DNS_RESPONSE", "status": "ERROR", "error": message}
    if isinstance(query, dict):
        for field in ("transaction_id", "nonce", "name", "record_type"):
            if isinstance(query.get(field), str):
                response[field] = query[field]
    return response


# Answer a well-formed query or explain why no signed answer can be returned.
def handle_query(query, private_key, trace=False):
    required_fields = ("transaction_id", "nonce", "name", "record_type")
    if (not isinstance(query, dict) or query.get("type") != "DNS_QUERY"
            or any(not isinstance(query.get(field), str) or not query[field]
                   or "|" in query[field] for field in required_fields)):
        return create_error_response(query, "Malformed DNS query")

    try:
        return create_signed_response(query, private_key, trace=trace)
    except (LookupError, ValueError) as error:
        return create_error_response(query, str(error))


# Receive one JSON query per datagram and send a signed answer or clear error.
def serve_udp(private_key, host=SERVER_HOST, port=SERVER_PORT, trace=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((host, port))
        # Wake up regularly so Ctrl+C can stop an idle server on Windows.
        sock.settimeout(0.5)
        print(f"DNS server listening on {host}:{sock.getsockname()[1]}", flush=True)
        while True:
            try:
                packet, sender = sock.recvfrom(MAX_PACKET_SIZE + 1)
            except socket.timeout:
                continue
            query = None
            if len(packet) > MAX_PACKET_SIZE:
                response = create_error_response(None, "DNS query is too large")
            else:
                try:
                    query = json.loads(packet.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    response = create_error_response(None, "Malformed JSON query")
                else:
                    if trace:
                        trace_step("[server] Received query:", json.dumps(query))
                    response = handle_query(query, private_key, trace=trace)

            # Log only short, escaped question fields, don't log keys or raw packets.
            if isinstance(query, dict):
                name = query.get("name")
                record_type = query.get("record_type")
                name = repr(name[:80]) if isinstance(name, str) else "<invalid>"
                record_type = repr(record_type[:80]) if isinstance(record_type, str) else "<invalid>"
                print(f"Query: name={name} record_type={record_type}", flush=True)
            else:
                print("Query: malformed or oversized", flush=True)

            reply = json.dumps(response).encode("utf-8")
            # Never send an oversized reply, even if an error echoes long query fields.
            if len(reply) > MAX_PACKET_SIZE:
                response = create_error_response(None, "DNS response is too large")
                reply = json.dumps(response).encode("utf-8")
            if trace:
                trace_step("[server] Sending response:", reply.decode("utf-8"))
            sock.sendto(reply, sender)
            print(f"Response sent: {response['status']}", flush=True)


# Create a key when requested. Otherwise load it and start the UDP server.
def main(argv=None, key_path=PRIVATE_KEY_PATH):
    parser = argparse.ArgumentParser(description="Set up the DNS simulation server key")
    parser.add_argument("--init-key", action="store_true", help="create the server signing key once")
    parser.add_argument("--trace", action="store_true", help="show the query, signing steps, and response")
    args = parser.parse_args(argv)

    try:
        if args.init_key:
            generate_and_save_key(key_path)
            print("Server signing key created.")
        private_key = load_server_key(key_path)
    except FileExistsError:
        print("Server signing key already exists; refusing to replace it.", file=sys.stderr)
        return 1
    except FileNotFoundError:
        print("Server signing key not found. Run python server.py --init-key first.", file=sys.stderr)
        return 1

    # Share this fingerprint independently so clients can configure their trust anchor.
    print("Server public-key fingerprint:", public_key_fingerprint(private_key.public_key()))
    if not args.init_key:
        try:
            serve_udp(private_key, trace=args.trace)
        except KeyboardInterrupt:
            print("\nServer stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
