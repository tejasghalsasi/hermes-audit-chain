# hermes-audit-chain

A Hermes Agent plugin that writes one hash-chained receipt for every finished tool call, and verifies the chain offline.

Built for issue NousResearch/hermes-agent#5041 (cryptographic audit trail for tool calls) and #157274 (tamper-evident audit trail).

## What it records

For each `tool.finished` event: tool name, sha256 of the arguments, sha256 of the result, session / task / tool-call ids, status, duration, error type, timestamp (UTC).

Each record also carries `prev_hash` and `hash`:

```
hash = sha256(prev_hash_hex + "\n" + canonical_json(record without hash))
```

The first record chains from 64 zeros. Changing, removing or reordering any record breaks verification.

## Install

Place this directory (the one with `plugin.yaml`) in your Hermes plugins directory, for example:

```
git clone https://github.com/tejasghalsasi/hermes-audit-chain
```

and point Hermes at it the same way you install any Python plugin (see the Hermes plugin SDK guide). Requires a Hermes version with the Python plugin SDK (Hermes Agent v1.1.0+, SDK API 0.1.0-beta).

## Configuration

- `HERMES_AUDIT_CHAIN`: path of the JSONL file. Default `~/.hermes/audit/chain.jsonl` (created 0600, append only).

## Tools

- `audit_chain_verify()` returns `{ok, count, index, error, last_hash}`.
- `audit_chain_tail(limit=10)` returns the last receipts.

## Offline verify

```
python verify_chain.py ~/.hermes/audit/chain.jsonl
```

Example output (synthetic):

```json
{
  "count": 3,
  "error": null,
  "index": null,
  "last_hash": "9b1c...",
  "ok": true
}
```

## Validation

`hermes plugins validate <dir> --require-sdk` passes (declared tools/hooks match registrations, SDK declarations match the manifest, security scan safe).

## Tests

```
cd tests && PYTHONPATH=/path/to/hermes-agent:/path/to/hermes-audit-chain pytest -q
```

8 tests: genesis, append and verify, tamper detected, removed middle record, canonical digest stability, hash covers prev_hash, missing file.

## Limitations

- Hash chain only: no Ed25519 signatures in 0.1.0 (a later version can sign the head or each record).
- Truncating the tail cannot be detected from the file alone; keep the last known `last_hash` somewhere else if you need that.
- Records store hashes of args/results, not the content.
- The SDK hook API is beta; pin the plugin version.

## License

MIT. See LICENSE.
