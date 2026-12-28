# Design: hermes-audit-chain

## Record

One JSON object per line in the chain file (default `~/.hermes/audit/chain.jsonl`, mode 0600, opened O_APPEND).

| Field | Meaning |
|---|---|
| `v` | record version (1) |
| `ts` | UTC timestamp, ISO 8601 with microseconds |
| `tool_name` | Hermes tool name from the `tool.finished` event |
| `args_sha256` | sha256 of canonical JSON of the call arguments |
| `result_sha256` | sha256 of canonical JSON of the result |
| `session_id`, `task_id`, `tool_call_id` | ids from the event, when present |
| `status`, `duration_ms`, `error_type` | from the event, when present |
| `prev_hash` | previous record's `hash`; 64 zeros for the first record |
| `hash` | sha256(prev_hash_hex + "\n" + canonical_json(record without hash and hmac)) |
| `hmac` | present when a key was configured: HMAC-SHA256(key, `hash` hex string) |

Canonical JSON: sorted keys, separators (",", ":"), UTF-8, bytes/unknown objects via repr fallback. Hash inputs are never the raw args/result (large payloads stay out of the chain; the digests still change if content changes).

## Verification

`verify(path, key=None)` walks the file in order and checks, for every record:
1. `prev_hash` equals the previous record's `hash` (genesis = 64 zeros).
2. `hash` equals the recomputed `record_hash`.
3. With a key: `hmac` is present and equals HMAC-SHA256(key, `hash`).
It returns `{ok, count, index, error, last_hash, signed}`. `verify_chain.py` prints it and exits 0/1;
it reads the key from `HERMES_AUDIT_CHAIN_KEY`.

## What it detects and what it does not

- Detects: editing a field of any record (hash mismatch at that index), deleting a middle record or reordering (prev_hash mismatch at the next record), malformed lines (JSON error).
- Does NOT detect: truncating the tail (a shorter valid chain verifies). To cover that, store `last_hash` somewhere else (or sign the head in a later version), or compare counts.
- Does NOT stop a tool call or enforce policy (that is the runtime governance issue, #157274). It is a record, not a gate.
- Does NOT sign asymmetrically (no Ed25519 in 0.2.x); the optional HMAC key means
  anyone who can write the file and lacks the key cannot produce a chain that verifies with it,
  but the verifier must hold the same shared secret. Without a key anyone can recompute the chain.

## Hermes integration

- Hook: `tool.finished` (SDK name `post_tool_call`, event `ToolFinished`) - fires after a tool call returns, fails or is blocked.
- Tools registered: `audit_chain_verify()`, `audit_chain_tail(limit)`.
- Manifest declares `provides_tools` and `provides_hooks` (required by `hermes plugins validate --require-sdk`).
- Chain path: `HERMES_AUDIT_CHAIN` env or `~/.hermes/audit/chain.jsonl`.
