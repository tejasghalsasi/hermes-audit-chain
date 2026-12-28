# Changelog

## 0.1.1

- plugin.yaml declares provides_tools (audit_chain_tail, audit_chain_verify) and provides_hooks (post_tool_call) so `hermes plugins validate --require-sdk` passes.
- Removed tracked __pycache__ bytecode from the repository; .gitignore covers it.
- Added docs/catalog-entry.yaml and SECURITY.md.

## 0.1.0

- First release: plugin hooks tool.finished and appends one hash-chained JSONL receipt per finished tool call (tool name, args_sha256, result_sha256, session/task/tool_call ids, status, duration_ms, error_type, prev_hash, hash).
- Tools audit_chain_verify() and audit_chain_tail(limit); offline verify_chain.py.
- 8 tests (chain + hook).
