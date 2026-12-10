# Releasing capdiff

Versions follow [SemVer](https://semver.org/); while capdiff is 0.x, a minor bump may
change finding kinds, severities or the JSON output. The version lives in one place,
`src/capdiff/__init__.py`; `pyproject.toml` reads it.

## Each release

```bash
git switch -c release-0.8.0 origin/main
python scripts/release.py 0.8.0 --title "short name"   # bumps __version__, closes "## Unreleased"
python bench/run.py --check bench/baseline.json
git commit -am "Release 0.8.0" && git push -u origin release-0.8.0
# open the PR, merge it, then tag the merge commit on main:
git switch main && git pull
git tag -a v0.8.0 -m "capdiff 0.8.0" && git push origin v0.8.0
```

The tag starts [.github/workflows/release.yml](../.github/workflows/release.yml):

1. tag must equal `v` + `__version__`, the tagged commit must be on `main`, and
   CHANGELOG.md must have a `## 0.8.0` section;
2. tests and the benchmark gate;
3. sdist + wheel built once, `twine check`, the wheel installed alone and run on Python
   3.11, 3.12 and 3.13;
4. upload to PyPI by trusted publishing (no token stored anywhere), after a manual
   approval on the `pypi` environment;
5. GitHub release with the CHANGELOG section and the built files, and the major tag
   (`v0`) moved to this release, so `uses: yugavka/capdiff@v0` gets it.

A PyPI upload cannot be replaced: if something is wrong, release `0.8.1`. To rehearse,
run the workflow by hand (Actions → release → Run workflow): it builds, tests and
uploads to TestPyPI only.

## One-time setup (repository owner)

- **PyPI:** at <https://pypi.org/manage/account/publishing/> add a *pending publisher*:
  project `capdiff`, owner `yugavka`, repository `capdiff`, workflow `release.yml`,
  environment `pypi`. The first tagged release creates the project. Same at
  <https://test.pypi.org/manage/account/publishing/> with environment `testpypi`.
- **GitHub environments:** Settings → Environments → `pypi` with *Required reviewers*
  (yourself) and *Deployment tags* `v*`; `testpypi` without reviewers.
- **Tag protection:** Settings → Rules → Rulesets → new tag ruleset for `v*`, restrict
  creation and deletion to admins (the workflow's own `v0` move uses `GITHUB_TOKEN`;
  allow GitHub Actions if the ruleset covers `v0`).
- **Marketplace:** after the repository is public, open `action.yml` on GitHub, click
  *Draft a release*, tick *Publish this Action to the GitHub Marketplace* (needs 2FA and
  the Marketplace Developer Agreement), choose category *Security* (second:
  *Continuous integration*), and pick the existing release tag. Marketplace names must be
  unique; if "capdiff: agent capability diff" is taken, change `name:` in `action.yml`.
  For later releases, open the release the workflow created, *Edit*, and tick the same
  box, so the Marketplace listing moves to the new version.
- **Private vulnerability reporting:** Settings → Code security → enable it, so the
  link in SECURITY.md works.
