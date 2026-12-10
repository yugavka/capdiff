# Contributing to capdiff

Three kinds of help are most useful, in this order:

1. **Cases capdiff gets wrong**, especially written by someone who is not us
   (blind batches, below). Our own benchmark numbers are optimistic by construction.
2. **False alarms on real configs.** Open a *False alarm or missed threat* issue with a
   minimal old/new pair. Remove every credential first.
3. **Code** for a detector, a config format, or a fix.

Security problems in capdiff itself: see [SECURITY.md](SECURITY.md), not a public issue.

## Development

```bash
pip install -e ".[dev,yaml]"
pytest
python bench/run.py --check bench/baseline.json   # detection benchmark, fails on any regression
```

capdiff has no runtime dependencies and must stay that way (PyYAML is optional). Python
3.11+.

- **A detector change** comes with tests, and with benchmark cases written *before* the
  detector (commit them first, run them, then fix). If the numbers improve, lock the gain
  in with `python bench/run.py --write-baseline bench/baseline.json` in the same PR.
- **Held-out cases** (`bench/heldout/`) are not tuned on. If your fix targets one, move
  that case to `bench/cases/` and add new held-out cases you wrote without looking at the
  fix. See [bench/README.md](bench/README.md).
- **Changelog.** Add a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md): what a
  user sees, with the benchmark effect if there is one.
- **Never** commit a real credential, even an expired one. Use `{{fake:PREFIX:LEN}}` in
  benchmark cases and obvious placeholders in tests.
- Findings must say what the change lets an agent do, in one line a reviewer understands
  without knowing capdiff.

## Submit an external benchmark batch

If you write agent-security tests, red-team MCP servers, or collect tool-poisoning
examples, your cases are the only independent measure of capdiff we can get. The process
keeps them blind until they are scored once, so the result is citable:

1. Write cases in the benchmark format ([bench/README.md](bench/README.md#adding-a-case)),
   labeled by what the change lets an agent do, not by what capdiff reports. Benign
   look-alikes are as valuable as threats. 20-100 cases is a good size.
2. Compute `sha256sum my-batch.json` and open a **Benchmark batch** issue with the hash,
   count and categories. Do not post the cases.
3. A maintainer replies with the commit to test. Run, once:
   `python bench/run.py --cases my-batch.json -f md -o result.md`, and post `result.md`.
4. We log the first-run numbers in [bench/external/RESULTS.md](bench/external/RESULTS.md)
   (with your name or handle, if you like) and publish the file in `bench/external/`.

Full rules, including what happens to the batch afterwards:
[bench/external/README.md](bench/external/README.md).

## Pull requests

Small and focused. CI runs the tests and the benchmark gate. By contributing you agree
that your contribution is licensed under Apache-2.0.
