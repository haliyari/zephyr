#!/usr/bin/env python3
"""PreToolUse guard for Zephyr workspace commands.

Prompts for confirmation before pushing to protected/CI-managed branches
(`main`, `data`), pushing release tags (`v*`), or running destructive git resets.
"""

import json
import re
import sys


def respond(decision: str, reason: str | None = None) -> None:
    payload: dict[str, str] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload))
    sys.exit(0)


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except Exception:
        respond("allow")

    tool_call = data.get("toolCall") or {}
    args = tool_call.get("args") or {}
    cmd = str(args.get("CommandLine") or "")

    if not cmd:
        respond("allow")

    # 1. Guard CI-managed orphan `data` branch
    if re.search(r"\bgit\s+push\b[^\n;|&]*(?:\bdata\b|:data\b)", cmd):
        respond(
            "ask",
            "The orphan `data` branch is managed exclusively by .github/workflows/sync-data.yml. Confirm manual push.",
        )

    # 2. Guard release tags (triggers 12-target release.yml workflow)
    if re.search(r"\bgit\s+push\b[^\n;|&]*(?:--tags\b|\bv[0-9]+\.[0-9]+|\brefs/tags/v)", cmd):
        respond(
            "ask",
            "Pushing a `v*` tag triggers the 12-target GitHub Release workflow (.github/workflows/release.yml). Confirm release push.",
        )

    # 3. Guard force pushes
    if re.search(r"\bgit\s+push\b[^\n;|&]*(?:\s-f\b|--force(?:-with-lease)?\b)", cmd):
        respond(
            "ask",
            "Force-pushing rewrites remote git history. Confirm before proceeding.",
        )

    # 4. Guard destructive git working-tree operations
    if re.search(r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-zA-Z]*f)", cmd):
        respond(
            "ask",
            "Destructive git command will discard local changes or untracked files. Confirm before proceeding.",
        )

    respond("allow")


if __name__ == "__main__":
    main()
