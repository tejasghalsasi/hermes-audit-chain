#!/usr/bin/env python3
"""Verify a hermes-audit-chain JSONL file offline.

Usage: python verify_chain.py [path]   (default: $HERMES_AUDIT_CHAIN or ~/.hermes/audit/chain.jsonl)

When HERMES_AUDIT_CHAIN_KEY is set, every record's HMAC is checked too.
"""

import json
import os
import sys

from chain import DEFAULT_PATH, verify


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else str(DEFAULT_PATH)
    key = os.environ.get("HERMES_AUDIT_CHAIN_KEY") or None
    result = verify(path, key=key)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
