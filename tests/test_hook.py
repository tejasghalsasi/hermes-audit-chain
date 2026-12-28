import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_plugin():
    spec = importlib.util.spec_from_file_location(
        "hermes_audit_chain", os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT])
    mod = importlib.util.module_from_spec(spec)
    sys.modules["hermes_audit_chain"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_hook_records_and_verifies(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_AUDIT_CHAIN", str(tmp_path / "chain.jsonl"))
    monkeypatch.setenv("HERMES_AUDIT_CHAIN_KEY", "hookkey")
    mod = load_plugin()
    from hermes_sdk.hooks import ToolFinished

    ev = ToolFinished(tool_name="read_file", args={"path": "/tmp/a"}, result={"content": "hi"}, session_id="s1", status="ok", duration_ms=12)
    mod.record_tool_call(None, ev)
    ev2 = ToolFinished(tool_name="terminal", args={"command": "ls"}, result={"exit_code": 0}, session_id="s1", status="ok")
    mod.record_tool_call(None, ev2)

    out = mod.audit_chain_verify()
    assert out["ok"] is True and out["count"] == 2 and out["signed"] is True
    tail = mod.audit_chain_tail(1)
    assert tail["count"] == 2 and tail["records"][0]["tool_name"] == "terminal"

    monkeypatch.setenv("HERMES_AUDIT_CHAIN_KEY", "otherkey")
    assert mod.audit_chain_verify()["error"] == "hmac mismatch"
