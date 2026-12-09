"""Optional policy file (TOML or JSON) for the CI gate.

    fail_on = "high"                  # default threshold
    ignore_kinds = ["description_changed"]

    [[accept]]                        # reviewed and approved changes
    id = "tool_added:github/create_issue"   # fnmatch patterns allowed
    reason = "approved in SEC-142"
    approved_by = "jane@acme.com"     # optional, shown in the audit trail
    date = 2026-12-01                 # optional
    ticket = "SEC-142"                # optional

    [[rule]]                          # see capdiff.rules for all keys
    name = "No code execution in production"
    deny_capabilities = ["exec"]
"""

from __future__ import annotations

import fnmatch
import json
import tomllib
from pathlib import Path

from .severity import LEVELS


class PolicyError(Exception):
    pass


def load_policy(path: str | None) -> dict:
    if not path:
        return {"accept": [], "ignore_kinds": [], "rule": []}
    p = Path(path)
    try:
        raw = p.read_bytes()
        data = json.loads(raw) if p.suffix == ".json" else tomllib.loads(raw.decode())
    except (OSError, ValueError) as exc:
        raise PolicyError(f"{path}: {exc}") from exc
    fail_on = data.get("fail_on")
    if fail_on is not None and fail_on not in LEVELS + ["none"]:
        raise PolicyError(f"{path}: fail_on must be one of {LEVELS + ['none']}")
    for entry in data.get("accept") or []:
        if "id" not in entry:
            raise PolicyError(f"{path}: every [[accept]] entry needs an id")
    from .rules import RuleError, validate_rules
    try:
        data["rule"] = validate_rules(data.get("rule") or [], path)
    except RuleError as exc:
        raise PolicyError(str(exc)) from exc
    data.setdefault("accept", [])
    data.setdefault("ignore_kinds", [])
    return data


def apply_policy(findings, policy) -> tuple[list, list]:
    """Split findings into (active, accepted). Ignored kinds are dropped entirely."""
    active, accepted = [], []
    for f in findings:
        if f.kind in policy.get("ignore_kinds", []):
            continue
        match = next((a for a in policy.get("accept", [])
                      if fnmatch.fnmatchcase(f.id, a["id"])), None)
        if match:
            accepted.append((f, match))
        else:
            active.append(f)
    return active, accepted
