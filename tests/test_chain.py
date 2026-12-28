import json

import pytest

from chain import GENESIS, append, append_tool_call, digest, last_hash, make_record, record_hash, verify


def test_empty_chain_genesis(tmp_path):
    assert last_hash(tmp_path / "missing.jsonl") == GENESIS


def test_append_and_verify(tmp_path):
    p = tmp_path / "chain.jsonl"
    r1 = append_tool_call(p, tool_name="read_file", args={"path": "a"}, result={"ok": True}, session_id="s1")
    r2 = append_tool_call(p, tool_name="write_file", args={"path": "b"}, result=None, status="blocked")
    assert r1["prev_hash"] == GENESIS
    assert r2["prev_hash"] == r1["hash"]
    out = verify(p)
    assert out["ok"] is True and out["count"] == 2
    assert out["last_hash"] == r2["hash"]


def test_tamper_detected(tmp_path):
    p = tmp_path / "chain.jsonl"
    append_tool_call(p, tool_name="read_file", args={"path": "a"}, result={"ok": True})
    append_tool_call(p, tool_name="write_file", args={"path": "b"}, result=None)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["tool_name"] = "evil"
    lines[0] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    out = verify(p)
    assert out["ok"] is False and out["index"] == 1 and out["error"] == "hash mismatch"


def test_removed_middle_record_breaks_prev_hash(tmp_path):
    p = tmp_path / "chain.jsonl"
    append_tool_call(p, tool_name="a", args=1, result=1)
    append_tool_call(p, tool_name="b", args=2, result=2)
    append_tool_call(p, tool_name="c", args=3, result=3)
    lines = p.read_text().splitlines()
    p.write_text(lines[0] + "\n" + lines[2] + "\n")
    out = verify(p)
    assert out["ok"] is False and out["index"] == 2 and out["error"] == "prev_hash mismatch"


def test_canonical_digest_stable():
    assert digest({"b": 1, "a": 2}) == digest({"a": 2, "b": 1})
    assert digest(b"\x00\x01") == digest("\x00\x01".encode("latin1"))


def test_hash_covers_prev_hash(tmp_path):
    rec = make_record(tool_name="x", args={}, result=None, prev_hash=GENESIS)
    assert rec["hash"] == record_hash(rec)
    other = dict(rec, prev_hash="f" * 64)
    assert record_hash(other) != rec["hash"]


def test_verify_missing_file(tmp_path):
    out = verify(tmp_path / "nope.jsonl")
    assert out["ok"] is False and out["error"] == "file not found"


def test_signed_chain_verifies_with_key_and_fails_with_wrong_key(tmp_path):
    p = tmp_path / "chain.jsonl"
    r1 = append_tool_call(p, tool_name="a", args=1, result=1, key="s3cret")
    assert "hmac" in r1
    append_tool_call(p, tool_name="b", args=2, result=2, key="s3cret")
    out = verify(p, key="s3cret")
    assert out["ok"] is True and out["count"] == 2 and out["signed"] is True
    bad = verify(p, key="wrong")
    assert bad["ok"] is False and bad["error"] == "hmac mismatch" and bad["index"] == 1
    unsigned = verify(p)
    assert unsigned["ok"] is True and unsigned["signed"] is False


def test_signed_chain_rejects_unsigned_record(tmp_path):
    p = tmp_path / "chain.jsonl"
    append_tool_call(p, tool_name="a", args=1, result=1)
    out = verify(p, key="s3cret")
    assert out["ok"] is False and out["error"] == "missing hmac" and out["index"] == 1


def test_hmac_field_does_not_change_hash(tmp_path):
    p = tmp_path / "chain.jsonl"
    signed = append_tool_call(p, tool_name="a", args=1, result=1, key="k")
    body = {k: v for k, v in signed.items() if k != "hmac"}
    assert record_hash(body) == signed["hash"]


def test_env_key_signs_and_verifies(tmp_path, monkeypatch):
    p = tmp_path / "chain.jsonl"
    monkeypatch.setenv("HERMES_AUDIT_CHAIN_KEY", "envkey")
    rec = append_tool_call(p, tool_name="a", args=1, result=1)
    assert rec.get("hmac")
    assert verify(p, key="envkey")["ok"] is True
