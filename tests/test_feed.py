"""The release feed (feed/watch.py) builds a valid page and RSS from committed data, offline."""
import importlib.util
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

FEED = Path(__file__).resolve().parent.parent / "feed"


def _watch():
    spec = importlib.util.spec_from_file_location("feed_watch", FEED / "watch.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["feed_watch"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_bump_kinds():
    w = _watch()
    assert w.bump("1.0.10", "1.0.11") == "patch"
    assert w.bump("3.42.0", "3.43.0") == "minor"
    assert w.bump("2.0.5", "3.0.0") == "major"
    assert w.bump("0.6.2", "2025.1.17") == "major"      # scheme change
    assert w.bump("2026.10.28", "2026.11.4") == "date"


def test_entry_from_snapshots_flags_token_param():
    w = _watch()
    e = w.make_entry("ea-playwright", "1.0.10", "1.0.11", "2025-12-11T09:47:38Z", "test")
    assert e["widening"] and e["max_severity"] == "high" and e["bump"] == "patch"
    assert any(f["kind"] == "credential_param_added" for f in e["findings"])


def test_build_outputs(tmp_path, monkeypatch):
    w = _watch()
    monkeypatch.setattr(w, "SITE", tmp_path)
    monkeypatch.setattr(w, "HELD", tmp_path / "held.json")
    w.cmd_build(SimpleNamespace(base_url="https://example.org/feed"))
    entries = json.loads((FEED / "data" / "releases.json").read_text())
    cleared = {r["id"] for r in w.load_reviews().values() if r["verdict"] == "cleared"}
    items = ET.parse(tmp_path / "feed.xml").findall(".//item")
    assert len(items) == len([e for e in entries if e["id"] not in cleared])
    assert all(i.findtext("link").startswith("https://example.org/feed/#") for i in items)
    page = (tmp_path / "index.html").read_text()
    assert "cloudflare" in page and "cleared on review" in page
    data = json.loads((tmp_path / "releases.json").read_text())
    assert len(data["releases"]) == len(entries)


def test_reviews_point_at_feed_entries():
    w = _watch()
    ids = {e["id"] for e in json.loads((FEED / "data" / "releases.json").read_text())}
    assert set(w.load_reviews()) <= ids


def test_unreviewed_high_is_held(tmp_path, monkeypatch):
    w = _watch()
    monkeypatch.setattr(w, "SITE", tmp_path / "site")
    monkeypatch.setattr(w, "HELD", tmp_path / "held.json")
    reviews = w.load_reviews()
    reviews.pop("ea-playwright@1.0.11")
    monkeypatch.setattr(w, "load_reviews", lambda: reviews)
    w.cmd_build(SimpleNamespace(base_url="https://example.org/feed"))
    held = json.loads((tmp_path / "held.json").read_text())
    assert [h["id"] for h in held] == ["ea-playwright@1.0.11"]
    site = tmp_path / "site"
    for name in ("index.html", "feed.xml", "releases.json"):
        assert "ea-playwright@1.0.11" not in (site / name).read_text()
    assert "1 waiting now" in (site / "index.html").read_text()
