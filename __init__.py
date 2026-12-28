"""hermes-audit-chain: hash-chained receipts for Hermes tool calls."""

from __future__ import annotations

import os
from typing import Any

from hermes_sdk import HookContext, Plugin, ToolCall, tool
from hermes_sdk.hooks import ToolFinished

from . import chain

plugin = Plugin()


def chain_path() -> str:
    return os.environ.get("HERMES_AUDIT_CHAIN") or str(chain.DEFAULT_PATH)


@plugin.on(tool.finished)
def record_tool_call(ctx: HookContext, event: ToolFinished) -> None:
    """Append a chained receipt for a finished tool call."""
    chain.append_tool_call(
        chain_path(),
        tool_name=event.tool_name,
        args=event.args,
        result=event.result,
        session_id=getattr(event, "session_id", None),
        task_id=getattr(event, "task_id", None),
        tool_call_id=getattr(event, "tool_call_id", None),
        status=getattr(event, "status", None),
        duration_ms=getattr(event, "duration_ms", None),
        error_type=getattr(event, "error_type", None),
    )


@plugin.tool
def audit_chain_verify() -> dict[str, Any]:
    """Verify the local tool-call audit chain and report ok/count/first bad index."""
    return chain.verify(chain_path(), key=os.environ.get("HERMES_AUDIT_CHAIN_KEY") or None)


@plugin.tool
def audit_chain_tail(limit: int = 10) -> dict[str, Any]:
    """Return the last N receipts of the local tool-call audit chain."""
    records = []
    try:
        for _, rec in chain.read_records(chain_path()):
            records.append(rec)
    except FileNotFoundError:
        return {"count": 0, "records": []}
    tail = records[-max(1, int(limit)):]
    return {"count": len(records), "records": tail}
