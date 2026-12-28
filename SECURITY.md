# Security

hermes-audit-chain writes local files only (default `~/.hermes/audit/chain.jsonl`, mode 0600, append-only) and makes no network calls.

The chain detects edits, reordering and removal of records inside the file. Truncating the tail cannot be detected from the file alone; keep the last known `last_hash` separately if that matters.

To report a problem, open a GitHub issue on this repository.
