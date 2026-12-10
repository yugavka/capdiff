# External benchmark batches

capdiff's own cases (`../cases`, `../heldout`) are written by the people who write the
detectors, so they share the same blind spots, even the held-out split. The honest
measure is a batch written by someone else and scored **once**, on code that was frozen
before anyone at capdiff saw it. This folder holds those batches after their first run,
and [RESULTS.md](RESULTS.md) is the log of the first-run numbers.

How to submit a batch: [CONTRIBUTING.md](../../CONTRIBUTING.md#submit-an-external-benchmark-batch).

## Rules

1. **Commit before you show.** The contributor opens a *Benchmark batch* issue with the
   SHA-256 of the case file and nothing else about its content.
2. **Freeze.** A maintainer answers with the commit to test (a commit on `main`, made
   before the issue was opened). Detector changes merged after that do not count.
3. **One run.** The contributor runs, on that commit:

   ```bash
   git checkout <commit>
   pip install -e .
   python bench/run.py --cases my-batch.json -f md -o result.md
   ```

   and posts `result.md` in the issue. The first lines carry the file's SHA-256 and the
   commit, so anyone can check that the posted file is the committed one and the code
   is the frozen one. If the contributor cannot run it, they send the file privately
   (see [SECURITY.md](../../SECURITY.md)) and a maintainer runs exactly that command
   without changing anything first.
4. **Log it.** The first-run numbers go into [RESULTS.md](RESULTS.md) and are never edited
   afterwards; a mistake gets a new line, not a correction of the old one.
5. **Publish the batch.** The file goes into this folder as `<yyyy-mm-dd>-<handle>.json`.
   From now on it is no longer blind: a later fix may be tuned on it, so later runs of
   it are regression tests, not evaluations. Cases that a fix was written for are
   copied into `../cases/` (tuning), as for the held-out split.
6. **Quote first runs only.** Public precision/recall claims cite the latest first-run
   line in RESULTS.md, with the batch size and author, next to capdiff's own numbers.

Disagreements about a label are settled in the issue before step 4; the contributor's
label stands unless they agree to change it, and the change is noted in RESULTS.md.

## Case format

Same as `../cases/*.json` (see [../README.md](../README.md#adding-a-case)):
`{"description": "...", "cases": [ {id, category, label, difficulty, source, note, old,
new, expect}, ... ]}`. `difficulty` defaults to `basic`. Use invented names, and
`{{fake:PREFIX:LEN}}` placeholders for any credential, never a real one. Prefix every id
with your handle (`alice/poisoning-...`) so ids never collide with ours.
