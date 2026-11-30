# dnssec-simulation

## Overview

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

### DNS Record Structure

A DNS record contains the following data:
- `owner_name` (ex: `www.example.com`)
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

`owner_name|record_type|record_data|key_id|inception|expiration|transaction_id|nonce`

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

### Public-Key Fingerprint

- Serialize the public key.
- Calculate SHA-256 over those bytes and represent the digest as lowercase hexadecimal.
- Configure the trusted fingerprint independently of any response; a key received
  from the server is trusted only if its fingerprint matches that trust anchor.




