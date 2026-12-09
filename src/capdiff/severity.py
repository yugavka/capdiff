"""Severity levels shared by the classifier and the diff engine."""

LEVELS = ["info", "low", "medium", "high", "critical"]
_RANK = {name: i for i, name in enumerate(LEVELS)}


def rank(level: str) -> int:
    return _RANK[level]


def max_level(levels, default: str = "info") -> str:
    best = default
    for level in levels:
        if rank(level) > rank(best):
            best = level
    return best


def at_least(level: str, threshold: str) -> bool:
    return rank(level) >= rank(threshold)
