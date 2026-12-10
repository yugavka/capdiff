"""Old finding ids that keep working in ``[[accept]]`` (docs/STABILITY.md).

When a finding id changes, users' accepted entries must not silently stop
matching. Each entry maps the detail part of a current id (after ``#``) back to the
spelling an older release used. ``apply_policy`` matches accept ids against the
current id and every legacy spelling, and warns once (on stderr) when only a
legacy spelling matched.
"""

from __future__ import annotations

import sys

# (kind, current detail prefix, legacy detail prefix, release that renamed it)
ID_ALIASES: list[tuple[str, str, str, str]] = [
    ("scope_broad", "#scope:", "#scope_broad:", "1.0.0rc1"),
    ("package_unpinned", "#package", "#package_pinned", "1.0.0rc1"),
    ("endpoint_insecure", "#url", "#url#http", "1.0.0rc1"),
]

_warned: set[str] = set()


def legacy_ids(finding_id: str) -> list[str]:
    """All older spellings of a current finding id (empty if it never changed)."""
    kind = finding_id.split(":", 1)[0]
    out = []
    for k, cur, old, _ in ID_ALIASES:
        if k != kind or "#" not in finding_id:
            continue
        head, detail = finding_id.split("#", 1)
        detail = "#" + detail
        if detail == cur or (cur.endswith(":") and detail.startswith(cur)):
            out.append(head + old + detail[len(cur):])
    return out


def warn_legacy(accept_id: str, current_id: str) -> None:
    if accept_id in _warned:
        return
    _warned.add(accept_id)
    print(f"capdiff: accept id '{accept_id}' is deprecated, use '{current_id}' (see docs/STABILITY.md)",
          file=sys.stderr)


def reset_warnings() -> None:
    _warned.clear()
