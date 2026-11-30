"""Local DNS records and lookup for the authoritative simulation server."""

DNS_RECORDS = {
    "www.example.com": "192.168.1.10",
    "mail.example.com": "192.168.1.20",
}


def lookup_record(name, record_type):
    """Return an A record's IPv4 address or report why it cannot be found."""
    if record_type != "A":
        raise ValueError(f"Unsupported record type: {record_type}")

    # The local table contains only A records; unknown names are a separate error.
    try:
        return DNS_RECORDS[name]
    except KeyError:
        raise LookupError(f"Unknown domain name: {name}") from None
