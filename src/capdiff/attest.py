"""Signed capability attestation: an in-toto Statement about an agent release.

The statement says "this release of the agent could do exactly this", in a form a
customer's security reviewer can verify later without trusting the vendor's word:

* ``subject``: the SHA-256 of the normalized capability snapshot (the same hash the
  HTML report prints), and optionally of files such as the HTML report itself;
* ``predicate`` (type ``PREDICATE_TYPE``): product, release, result of the release
  gate, open findings, the approval log, and per-tool hashes from ``capdiff lock``.

Unsigned, it is a plain in-toto Statement v1 (JSON). Signed, it is wrapped in a DSSE
envelope (``application/vnd.in-toto+json``), the format Sigstore, SLSA and GitHub
artifact attestations use. capdiff signs with an SSH key through ``ssh-keygen -Y sign``
(namespace ``capdiff-attestation``), so the core keeps zero Python dependencies. For
Sigstore, export the predicate alone (``capdiff attest --predicate-only``) and pass it to
``cosign attest-blob`` or GitHub's ``actions/attest``.

``capdiff verify-attestation`` checks the signature (``ssh-keygen -Y verify`` against an
``allowed_signers`` file) and recomputes the snapshot hash from the configs it is given.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import __version__, flows
from .html_report import inventory_hash
from .lock import build_lock
from .severity import LEVELS

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/yugavka/capdiff/blob/main/docs/attestation.md#capability-snapshot-v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SSH_NAMESPACE = "capdiff-attestation"
SNAPSHOT_SUBJECT = "capdiff-capability-snapshot"


class AttestError(Exception):
    pass


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
    except OSError as exc:
        raise AttestError(f"{path}: {exc}") from exc
    return h.hexdigest()


def build_statement(current: dict, *, baseline: dict | None = None, active=(), accepted=(),
                    status: str = "n/a", reason: str = "", fail_on: str = "high", product: str = "",
                    release: str = "", sources=(), files=(), usage: dict | None = None,
                    now: _dt.datetime | None = None) -> dict:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    tools = [(s, t, tool) for s, srv in (current.get("servers") or {}).items()
             for t, tool in (srv.get("tools") or {}).items()]
    by_level = {lvl: 0 for lvl in LEVELS}
    for _, _, tool in tools:
        by_level[(tool.get("risk") or {}).get("level") or "low"] += 1
    subject = [{"name": SNAPSHOT_SUBJECT, "digest": {"sha256": inventory_hash(current)}}]
    for f in files:
        subject.append({"name": Path(f).name, "digest": {"sha256": file_sha256(f)}})
    approvals = []
    for f, entry in accepted:
        e = entry if isinstance(entry, dict) else {"reason": entry}
        approvals.append({"id": f.id, "severity": f.severity,
                          **{k: str(e[k]) for k in ("reason", "approved_by", "date", "ticket") if e.get(k)}})
    lock = build_lock(current)
    predicate = {
        "generator": {"name": "capdiff", "version": __version__},
        "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "product": product, "release": release,
        "sources": list(sources),
        "snapshot_sha256": inventory_hash(current),
        "baseline_sha256": inventory_hash(baseline) if baseline is not None else None,
        "gate": {"result": status, "reason": reason, "fail_on": fail_on},
        "summary": {"servers": len(current.get("servers") or {}), "tools": len(tools),
                    "tools_by_risk": by_level, "toxic_flow": flows.analyze(current)["toxic_flow"]},
        "findings": [{"id": f.id, "severity": f.severity, "message": f.message} for f in active],
        "approvals": approvals,
        "lock_sha256": lock["lock_sha256"],
        "servers": lock["servers"],
    }
    if usage is not None:
        predicate["usage"] = {k: usage[k] for k in ("calls", "granted", "used", "unused", "unused_high_risk")}
        if usage.get("call_violations") is not None:
            predicate["usage"]["call_violations"] = len(usage["call_violations"])
    return {"_type": STATEMENT_TYPE, "subject": subject, "predicateType": PREDICATE_TYPE,
            "predicate": predicate}


# ---------------------------------------------------------------------------
# DSSE + SSH signatures


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise AttestError("ssh-keygen not found (install OpenSSH 8.1+ to sign or verify)")
    return exe


def _run(cmd, data: bytes) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=data, capture_output=True, timeout=120)


def ssh_sign(data: bytes, key: str) -> tuple[str, str]:
    """Return (keyid, armored SSHSIG) for DATA signed with the SSH private KEY."""
    exe = _ssh_keygen()
    res = _run([exe, "-Y", "sign", "-q", "-f", key, "-n", SSH_NAMESPACE], data)
    if res.returncode != 0 or b"BEGIN SSH SIGNATURE" not in res.stdout:
        raise AttestError(f"ssh-keygen -Y sign failed: {res.stderr.decode(errors='replace').strip()}")
    fp = subprocess.run([exe, "-l", "-f", key], capture_output=True, text=True, timeout=30)
    keyid = fp.stdout.split()[1] if fp.returncode == 0 and len(fp.stdout.split()) > 1 else ""
    return keyid, res.stdout.decode()


def envelope(statement: dict, key: str | None = None) -> dict:
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    env = {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(), "signatures": []}
    if key:
        keyid, sig = ssh_sign(pae(PAYLOAD_TYPE, payload), key)
        env["signatures"].append({"keyid": keyid, "sig": base64.b64encode(sig.encode()).decode()})
    return env


def dump(obj: dict) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def read(path: str) -> tuple[dict, dict | None]:
    """Return (statement, envelope or None) from a Statement or a DSSE envelope file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AttestError(f"{path}: {exc}") from exc
    env = None
    if isinstance(data, dict) and "payload" in data and "payloadType" in data:
        env = data
        if env["payloadType"] != PAYLOAD_TYPE:
            raise AttestError(f"{path}: payloadType {env['payloadType']!r} is not {PAYLOAD_TYPE}")
        try:
            data = json.loads(base64.b64decode(env["payload"]))
        except ValueError as exc:
            raise AttestError(f"{path}: payload is not base64 JSON") from exc
    if not isinstance(data, dict) or data.get("_type") != STATEMENT_TYPE:
        raise AttestError(f"{path}: not an in-toto Statement v1")
    if data.get("predicateType") != PREDICATE_TYPE:
        raise AttestError(f"{path}: predicateType {data.get('predicateType')!r} is not a capdiff snapshot")
    return data, env


def ssh_verify(env: dict, allowed_signers: str, identity: str) -> list[str]:
    """Verify every signature; return the key ids that verified. Raises on any failure."""
    if not env.get("signatures"):
        raise AttestError("the attestation is not signed")
    exe = _ssh_keygen()
    data = pae(env["payloadType"], base64.b64decode(env["payload"]))
    ok = []
    for s in env["signatures"]:
        with tempfile.TemporaryDirectory() as tmp:
            sigfile = os.path.join(tmp, "sig")
            Path(sigfile).write_bytes(base64.b64decode(s["sig"]))
            res = _run([exe, "-Y", "verify", "-f", allowed_signers, "-I", identity,
                        "-n", SSH_NAMESPACE, "-s", sigfile], data)
        if res.returncode != 0:
            msg = (res.stderr or res.stdout).decode(errors="replace").strip()
            raise AttestError(f"signature {s.get('keyid') or '?'} did not verify for '{identity}': {msg}")
        ok.append(s.get("keyid") or "")
    return ok


def check_subjects(statement: dict, current: dict | None, files=()) -> list[str]:
    """Return a list of mismatches between the statement's subjects and what is on disk."""
    problems = []
    subj = {s.get("name"): (s.get("digest") or {}).get("sha256") for s in statement.get("subject") or []}
    if current is not None:
        got = inventory_hash(current)
        if subj.get(SNAPSHOT_SUBJECT) != got:
            problems.append(f"capability snapshot differs: attested {subj.get(SNAPSHOT_SUBJECT)}, "
                            f"current {got}")
    for f in files:
        name = Path(f).name
        if name not in subj:
            problems.append(f"{name}: not a subject of this attestation")
        elif subj[name] != file_sha256(f):
            problems.append(f"{name}: SHA-256 differs from the attested one")
    return problems
