"""Hash-chained tool-call receipts for hermes-audit-chain.

One JSON record per line. Each record's `hash` is
sha256(prev_hash_hex + "\n" + canonical_json(record without `hash`)).
The first record's prev_hash is 64 zeros (GENESIS).
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

VERSION = 1
GENESIS = "0" * 64
DEFAULT_PATH = Path(os.environ.get("HERMES_AUDIT_CHAIN", "~/.hermes/audit/chain.jsonl")).expanduser()


def _json_default(obj: Any) -> str:
    if isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    return repr(obj)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_json_default).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    """sha256 of a JSON value (args, result)."""
    return sha256_hex(canonical(value))


def record_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return sha256_hex(record["prev_hash"].encode("ascii") + b"\n" + canonical(body))


def make_record(
    *,
    tool_name: str,
    args: Any = None,
    result: Any = None,
    prev_hash: str = GENESIS,
    session_id: str | None = None,
    task_id: str | None = None,
    tool_call_id: str | None = None,
    status: str | None = None,
    duration_ms: float | None = None,
    error_type: str | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "v": VERSION,
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "tool_name": tool_name,
        "args_sha256": digest(args),
        "result_sha256": digest(result),
        "prev_hash": prev_hash,
    }
    for key, value in (
        ("session_id", session_id),
        ("task_id", task_id),
        ("tool_call_id", tool_call_id),
        ("status", status),
        ("duration_ms", duration_ms),
        ("error_type", error_type),
    ):
        if value is not None:
            rec[key] = value
    rec["hash"] = record_hash(rec)
    return rec


def read_records(path: str | os.PathLike[str]) -> Iterator[tuple[int, dict[str, Any]]]:
    with open(path, "r", encoding="utf-8") as fh:
        for index, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            yield index, json.loads(line)


def last_hash(path: str | os.PathLike[str]) -> str:
    last = GENESIS
    try:
        for _, rec in read_records(path):
            last = rec.get("hash", last)
    except FileNotFoundError:
        pass
    return last


def verify(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify the chain. Returns {ok, count, error, index, last_hash}."""
    prev = GENESIS
    count = 0
    try:
        for index, rec in read_records(path):
            count += 1
            if rec.get("prev_hash") != prev:
                return {"ok": False, "count": count, "index": index, "error": "prev_hash mismatch", "last_hash": prev}
            if rec.get("hash") != record_hash(rec):
                return {"ok": False, "count": count, "index": index, "error": "hash mismatch", "last_hash": prev}
            prev = rec["hash"]
    except FileNotFoundError:
        return {"ok": False, "count": 0, "index": 0, "error": "file not found", "last_hash": prev}
    except json.JSONDecodeError as exc:
        return {"ok": False, "count": count, "index": count + 1, "error": f"bad json: {exc}", "last_hash": prev}
    return {"ok": True, "count": count, "index": None, "error": None, "last_hash": prev}


def append(path: str | os.PathLike[str], record: dict[str, Any]) -> None:
    """Append one already-hashed record (O_APPEND, 0600)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(record, ensure_ascii=False, default=_json_default) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def append_tool_call(path: str | os.PathLike[str], **fields: Any) -> dict[str, Any]:
    """Build a record chained to the current tail and append it."""
    rec = make_record(prev_hash=last_hash(path), **fields)
    append(path, rec)
    return rec
