"""Check only the static AWS identifier patterns from two pinned scanner releases."""

import re
from pathlib import Path
from tempfile import TemporaryDirectory

from credwatch.deception.canary_forge import token, write_bait

# https://github.com/gitleaks/gitleaks/blob/v8.24.2/config/gitleaks.toml
# https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/aws.py
PATTERNS = {
    "gitleaks v8.24.2 aws-access-token": r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b",
    "detect-secrets v1.5.0 AWSKeyDetector": r"(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}",
}


def main():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / ".env"
        write_bait(path, "http://127.0.0.1:1", token())
        contents = path.read_text()
    for name, pattern in PATTERNS.items():
        if not re.search(pattern, contents):
            raise AssertionError(name)
        print(name, "matched local identifier")


if __name__ == "__main__":
    main()
