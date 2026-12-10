# capdiff capability attestation

`capdiff attest` and `capdiff report --attest` write an
[in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
optionally wrapped in a
[DSSE envelope](https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md)
and signed with an SSH key.

## capability-snapshot-v1

`predicateType`: `https://github.com/yugavka/capdiff/blob/main/docs/attestation.md#capability-snapshot-v1`

### Subjects

| name | digest | meaning |
|---|---|---|
| `capdiff-capability-snapshot` | `sha256` | SHA-256 of the normalized capability snapshot (canonical JSON of `servers` and `agent`), the same hash the HTML report prints. Recompute it with `capdiff verify-attestation ATT CONFIGS`. |
| file name, e.g. `capability-report.html` | `sha256` | SHA-256 of the file's bytes (`--attest` adds the report, `--subject FILE` adds others). |

### Predicate

```json
{
  "generator": {"name": "capdiff", "version": "0.7.0"},
  "created": "2026-12-10T09:00:00Z",
  "product": "Acme Support Agent",
  "release": "v1.4",
  "sources": ["agent/"],
  "snapshot_sha256": "…",
  "baseline_sha256": "… or null",
  "gate": {"result": "PASS | FAIL | n/a", "reason": "…", "fail_on": "high"},
  "summary": {"servers": 4, "tools": 10,
              "tools_by_risk": {"info": 0, "low": 3, "medium": 2, "high": 3, "critical": 2},
              "toxic_flow": true},
  "findings": [{"id": "tool_added:github/delete_repository", "severity": "high", "message": "…"}],
  "approvals": [{"id": "…", "severity": "high", "reason": "…", "approved_by": "…",
                 "date": "2026-12-01", "ticket": "SEC-142"}],
  "lock_sha256": "…",
  "servers": {"<server>": {"source": "…", "pinned": true, "config_sha256": "…", "tools_known": true,
                           "tools": {"<tool>": {"description": "…", "input_schema": "…",
                                                "output_schema": "…", "annotations": "…",
                                                "sha256": "…"}}}},
  "usage": {"calls": 39, "granted": 10, "used": 5, "unused": 5, "unused_high_risk": 3,
            "call_violations": 0}
}
```

`servers` is the body of a `capdiff lock` lockfile, so a reviewer can later
run `capdiff lock --verify` against a lockfile rebuilt from the predicate and
see which tool changed. `usage` is present only when traces were supplied.
No descriptions, argument values or credential values are included.

## Signatures

* SSH (built in): DSSE envelope, `payloadType` `application/vnd.in-toto+json`,
  each signature is the base64 of an armored `SSHSIG` over the DSSE
  pre-authentication encoding, made with
  `ssh-keygen -Y sign -n capdiff-attestation`; `keyid` is the key's SHA256
  fingerprint. Verify with `capdiff verify-attestation --allowed-signers FILE
  --identity NAME`, which runs `ssh-keygen -Y verify` (OpenSSH 8.1+).
* Sigstore: `capdiff attest --predicate-only` and sign with
  `cosign attest-blob` or GitHub `actions/attest`; verify with their tools.
