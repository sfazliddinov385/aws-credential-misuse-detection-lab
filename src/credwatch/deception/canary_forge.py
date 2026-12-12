"""Issue inert identifiers for the local sensor. No AWS credentials are obtained."""

import base64
import secrets


def token():
    return "AKIA" + base64.b32encode(secrets.token_bytes(10)).decode()


def bait(endpoint, identifier):
    return {
        "AWS_ACCESS_KEY_ID": identifier,
        "AWS_SECRET_ACCESS_KEY": secrets.token_urlsafe(30),
        "AWS_ENDPOINT_URL": endpoint + "/aws",
        "CREDWATCH_GATEWAY_URL": endpoint + "/gateway",
        "AWS_DEFAULT_REGION": "us-east-1",
    }


def write_bait(path, endpoint, identifier):
    """Materialize an endpoint-pinned fixture at a caller-selected new path."""
    from pathlib import Path
    from urllib.parse import urlsplit

    address = urlsplit(endpoint)
    if address.scheme != "http" or address.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Local bait requires a loopback endpoint")
    values = bait(endpoint, identifier)
    with Path(path).open("x", encoding="utf-8", newline="\n") as file:
        file.writelines(f"{key}={value}\n" for key, value in values.items())
    return values
