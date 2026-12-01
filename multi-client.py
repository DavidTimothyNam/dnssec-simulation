"""Run concurrent simulated clients against the local DNS server."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed


from client import exchange_query, validate_response
from shared import create_query


# create a fresh query and validate the signed answer for one client.
def run_client(number, domain, fingerprint):
    """Send and validate an independent query for one simulated client."""
    query = create_query(domain)
    try:
        response = exchange_query(query)
        if response.get("status") == "ERROR":
            raise ValueError(response.get("error", "No DNS answer available"))
        address = validate_response(query, response, fingerprint)
        return number, domain, address, None
    except (ValueError, TimeoutError, OSError) as error:
        return number, domain, None, str(error)


# configure and run concurrent clients against the existing server.
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=5, help="number of concurrent clients (default: 5)")
    parser.add_argument("--domain", default="www.example.com", help="domain to query (default: www.example.com)")
    args = parser.parse_args(argv)
    if args.clients < 1 or args.clients > 100:
        parser.error("--clients must be between 1 and 100")
    # obtain the trust anchor independently before accepting any answers.
    try:
        fingerprint = input("Server public-key fingerprint: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        return 1
    if len(fingerprint) != 64 or any(c not in "0123456789abcdef" for c in fingerprint):
        print("Enter the 64-character hexadecimal fingerprint from the server setup.")
        return 1

    print(f"Starting {args.clients} clients querying {args.domain}...")
    failures = 0
    # send queries concurrently and report results as each client finishes.
    with ThreadPoolExecutor(max_workers=args.clients) as executor:
        futures = [executor.submit(run_client, i, args.domain, fingerprint)
                   for i in range(1, args.clients + 1)]
        for future in as_completed(futures):
            number, domain, address, error = future.result()
            if error:
                failures += 1
                print(f"Client {number}: {domain}: FAILED: {error}")
            else:
                print(f"Client {number}: {domain}: accepted {address}")
    # return a nonzero exit code if any client failed.
    print(f"Completed: {args.clients - failures} succeeded, {failures} failed.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
