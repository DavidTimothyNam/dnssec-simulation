# dnssec-simulation

## Overview

The client requests a local A record and checks the server's signed answer
before accepting an IP address. The server and client exchange JSON over UDP.

<!--[Client, server, and shared cryptographic module](docs/architecture.png) -->

## Demo

https://github.com/user-attachments/assets/8c61a9b2-c5b1-43bf-ac20-65b526911d3c

### Setup

This project uses the `cryptography` library from Python which
isn't a built-in.

Create a virtual environment (called `venv` below) by running the
following command in the repository root.
```
python -m venv venv
```

Activate it by running the following command (in PowerShell) from
the root of the repository.
```
.\venv\Scripts\Activate.ps1
```

Install the requirements.
```
pip install -r requirements.txt
```

### Run the server

Create the signing key once from the repository root:
```
python server.py --init-key
```

Start the server in a separate terminal:
```
python server.py
```

- `--init-key` prints the public-key fingerprint and will not replace an existing key.
- Give the fingerprint to the client separately as its trust anchor. Keep
  `server_private_key.pem` on the server and out of Git and the submission ZIP.
- The server listens on `127.0.0.1:53535` until stopped with Ctrl+C.
- Local A records are `www.example.com` at `192.168.1.10` and
  `mail.example.com` at `192.168.1.20`.
- `python server_demo.py` checks signing and validation without networking.

### Run the client

With the server running, open another terminal, activate the environment,
and run:
```
python client.py
```

- Enter the server's public-key fingerprint printed during key setup or startup.
  Do not copy the key or fingerprint from a DNS response to establish trust.
- Enter `www.example.com` or `mail.example.com` to request an A record.
  Enter `quit` to exit.
- The client prints the address only after validating the response. An unknown
  name, an untrusted key, or a failed check produces an error instead.

### Simulate multiple clients

With the server running, activate the virtual environment in another terminal and run:

```powershell
python multi-client.py --clients 5 --domain www.example.com
```

Enter the server fingerprint when prompted. Each concurrent client creates its own
transaction ID and nonce, sends a UDP query, and validates the signed response
against that fingerprint. The script reports each result and a final count.
`--clients` defaults to 5 (maximum 100), and `--domain` defaults to
`www.example.com`. A traced server processes requests sequentially and its
pauses can cause clients to time out when many requests are sent at once.

### Trace the exchange

To see the authentication process, start both programs with `--trace`:

```powershell
python server.py --trace
# In a second terminal, with the virtual environment activated:
python client.py --trace
```

Tracing prints full query and response data to the terminal, including the
public key and signature, but never the private key. It is optional and the
normal commands remain unchanged. The client waits up to 10 seconds for a
response, allowing time for the server trace pauses. Server errors and validation failures stop
the walkthrough at the point where the exchange fails.

### Key functions

- `server.py` — `lookup_record` finds A records, `create_signed_response` signs
  an answer, `handle_query` returns an answer or error, and `serve_udp` handles
  network queries.
- `client.py` — `exchange_query` sends a query, and `validate_response` checks
  its contents, trust anchor, signature, and validity before returning an IP.
- `shared.py` — `canonicalize_record`, `sign_record`, `verify_record`, and
  `public_key_fingerprint` define the cryptographic format used by both sides.

### UDP message format

- One UTF-8 JSON query per UDP datagram, with one JSON response sent back.
  Both are limited to 4096 bytes.
- Queries contain `type`, `transaction_id`, `nonce`, `name`, and `record_type`.
- Unknown names, unsupported types, and malformed queries return `status`
  `ERROR` with an `error` message, but no address or signature.
- The server logs names, record types, and response status, not key material.

### DNS Record Structure

A DNS record contains the following data:
- `name` (the owner name, ex: `www.example.com`)
- `record_type` (ex: `A`)
- `record_data` (ex: `192.168.1.10`)

The query will contain the following data:
- `type` (ex: `DNS_QUERY`)
- `transaction_id` (UUID)
- `name` (ex: `www.example.com`)
- `record_type` (ex: `A`)
- `nonce` (random hexadecimal string)

The response will contain the following data:
- `type` (ex: `DNS_RESPONSE`)
- `transaction_id` (UUID, matching the query)
- `nonce` (matching the query)
- `name` (ex: `www.example.com`)
- `record_type` (ex: `A`)
- `record_data` (ex: `192.168.1.10`)
- `ttl` (time to live, in seconds)
- `key_id` (identifier of the signing key)
- `public_key` (server's public key)
- `signature` (Base64-encoded digital signature)
- `inception` (signature validity start time)
- `expiration` (signature validity end time)
- `status` (ex: `SUCCESS`)


### Canonical Record Format

The canonical record will use the following format:

`name|record_type|record_data|key_id|inception|expiration|transaction_id|nonce`

Restrictions on field names:
- Field values must not contain `|`, since it separates the fields.
- The `name`, `record_type`, `record_data`, `key_id`, `transaction_id`, and `nonce` fields are strings.
- `inception` and `expiration` are integer Unix timestamps in seconds.

The timestamps are written as decimal numbers, the fields are joined in the order
shown above, and the result is encoded as UTF-8 bytes. String values are used
exactly as provided; this function does not change capitalization or spacing.

The server will sign this representation using an RSA private key (at least
2048 bits), RSA-PSS padding with MGF1 and a 32-byte salt, and SHA-256.
The client reconstructs the same representation and verifies the signature
using the trusted public key.
The transaction ID and nonce are signed to bind the record to the query;
each query therefore needs its own signature.

The response's `public_key` is a PEM-encoded SubjectPublicKeyInfo public key
stored as a JSON string. Its `signature` is a Base64-encoded string.
- Only the eight canonical record fields above are signed. `ttl`, `status`,
  `type`, `public_key`, and `signature` are not part of the signed record.
- The client checks the status and compares the public key with its configured
  fingerprint before accepting an address. Error responses are unsigned.

### Public-Key Fingerprint

- Serialize the public key.
- Calculate SHA-256 over those bytes and represent the digest as lowercase hexadecimal.
- Configure the trusted fingerprint independently of any response; a key received
  from the server is trusted only if its fingerprint matches that trust anchor.




