from cryptography.hazmat.primitives.asymmetric import rsa

from client import validate_response
from server import create_signed_response
from shared import create_query, public_key_fingerprint


# Use a temporary in-memory key so this example does not save a private key.
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
trusted_fingerprint = public_key_fingerprint(private_key.public_key())
query = create_query("www.example.com")
response = create_signed_response(query, private_key)

# Only print the address after the client accepts the signed answer.
print("Checking a signed server response:")
address = validate_response(query, response, trusted_fingerprint)
if address != "192.168.1.10":
    raise RuntimeError("The server returned an unexpected address")
print("Accepted address:", address)

# A changed address must fail validation because it is part of the signed record.
modified_response = {**response, "record_data": "192.168.1.99"}
print("Checking a response with a changed address:")
try:
    validate_response(query, modified_response, trusted_fingerprint)
except ValueError as error:
    print("Rejected:", error)
else:
    raise RuntimeError("The client accepted a changed address")
