"""Optional policy file (TOML or JSON) for the CI gate.

    fail_on = "high"                  # default threshold
    ignore_kinds = ["description_changed"]
    min_confidence = "medium"         # low-confidence findings are shown but never fail the gate
    ignore_servers = ["playground-*"] # servers you do not ship (fnmatch)

    [[accept]]                        # reviewed and approved changes
    id = "tool_added:github/create_issue"   # fnmatch patterns allowed
    reason = "approved in SEC-142"
    approved_by = "jane@acme.com"     # optional, shown in the audit trail
    date = 2026-12-01                 # optional
    ticket = "SEC-142"                # optional

    [[rule]]                          # see capdiff.rules for all keys
    name = "No code execution in production"
    deny_capabilities = ["exec"]

    [[call_rule]]                     # arguments of calls in traces; see capdiff.callrules
    tool = "support-db/execute_sql"
    args.sql.deny = "(?i)\\bdrop\\b"
"""

from __future__ import annotations

import difflib
import fnmatch
import json
import tomllib
from pathlib import Path

from .compat import legacy_ids, warn_legacy
from .severity import LEVELS


class PolicyError(Exception):
    pass


POLICY_KEYS = ("fail_on", "min_confidence", "ignore_kinds", "ignore_servers", "accept", "rule", "call_rule")


def load_policy(path: str | None) -> dict:
    if not path:
        return {"accept": [], "ignore_kinds": [], "rule": [], "call_rule": []}  # min_confidence defaults to medium
    p = Path(path)
    try:
        raw = p.read_bytes()
        data = json.loads(raw) if p.suffix == ".json" else tomllib.loads(raw.decode())
    except (OSError, ValueError) as exc:
        raise PolicyError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: expected a table of settings at the top level")
    for key in data:
        if key not in POLICY_KEYS:
            close = difflib.get_close_matches(key, POLICY_KEYS, n=1)
            hint = f" (did you mean '{close[0]}'?)" if close else f"; known keys: {', '.join(POLICY_KEYS)}"
            raise PolicyError(f"{path}: unknown key '{key}'{hint}")
    for key in ("ignore_kinds", "ignore_servers"):
        if key in data and not (isinstance(data[key], list) and all(isinstance(v, str) for v in data[key])):
            raise PolicyError(f'{path}: {key} must be a list of strings, e.g. {key} = ["..."]')
    for key in ("accept", "rule", "call_rule"):
        if key in data and not (isinstance(data[key], list) and all(isinstance(v, dict) for v in data[key])):
            raise PolicyError(f"{path}: write {key} entries as [[{key}]] tables")
    fail_on = data.get("fail_on")
    if fail_on is not None and fail_on not in LEVELS + ["none"]:
        raise PolicyError(f"{path}: fail_on must be one of {LEVELS + ['none']}")
    for entry in data.get("accept") or []:
        if "id" not in entry:
            raise PolicyError(f"{path}: every [[accept]] entry needs an id "
                              "(copy it from the 'id:' line of a capdiff diff finding)")
    from .rules import RuleError, validate_rules
    try:
        data["rule"] = validate_rules(data.get("rule") or [], path)
    except RuleError as exc:
        raise PolicyError(str(exc)) from exc
    from .callrules import CallRuleError, validate as validate_call_rules
    try:
        data["call_rule"] = validate_call_rules(data.get("call_rule") or [], path)
    except CallRuleError as exc:
        raise PolicyError(str(exc)) from exc
    if data.get("min_confidence") not in (None, "low", "medium", "high"):
        raise PolicyError(f"{path}: min_confidence must be low, medium or high")
    data.setdefault("accept", [])
    data.setdefault("ignore_kinds", [])
    return data


CONFIDENCE = ["low", "medium", "high"]


def apply_policy(findings, policy) -> tuple[list, list]:
    """Split findings into (active, accepted). Ignored kinds are dropped entirely.

    Findings below ``min_confidence`` (default "medium") and findings on servers matching
    ``ignore_servers`` are kept visible as accepted, with the reason, but never fail the gate.
    """
    active, accepted = [], []
    floor = CONFIDENCE.index(policy.get("min_confidence") or "medium")
    for f in findings:
        if f.kind in policy.get("ignore_kinds", []):
            continue
        conf = getattr(f, "confidence", "high")
        if CONFIDENCE.index(conf) < floor:
            accepted.append((f, {"id": f.id, "reason": f"low confidence: {getattr(f, 'confidence_note', '')}"
                                 .rstrip(": ")}))
            continue
        pat = next((p for p in policy.get("ignore_servers") or [] if fnmatch.fnmatchcase(f.server, p)), None)
        if pat:
            accepted.append((f, {"id": f.id, "reason": f"server ignored by policy ({pat})"}))
            continue
        match = next((a for a in policy.get("accept", [])
                      if fnmatch.fnmatchcase(f.id, a["id"])), None)
        if match is None:
            for legacy in legacy_ids(f.id):
                match = next((a for a in policy.get("accept", [])
                              if fnmatch.fnmatchcase(legacy, a["id"])), None)
                if match is not None:
                    warn_legacy(match["id"], f.id)
                    break
        if match:
            accepted.append((f, match))
        else:
            active.append(f)
    return active, accepted
