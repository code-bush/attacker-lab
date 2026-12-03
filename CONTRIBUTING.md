# Contributing to attacker-lab

The planted flaws are deliberate, and the repository follows the rules the exercises
teach for everything else. Please read [SECURITY.md](SECURITY.md) before reporting a
problem, and the [code of conduct](CODE_OF_CONDUCT.md) before taking part.

## Conventions

- **Plant and exploit in one commit.** An exercise's planted flaw, its exploit script
  `exploits/<id>.py`, its entry in `security/exercises.toml` and its expected findings land
  together, so every commit on `main` has an exploit for each flaw it plants.
- **The marker line.** Every planted flaw carries a `VULNERABLE (<id>)` comment on the line
  before it. The tests pair each marker with its exploit, and a scanner finding counts as
  planted only if the line before it has its marker.
- **`security/exercises.toml` paths.** Each `[<id>]` lists the files its fix may change. A
  fix touches only those paths, so `git diff fix-<id>^ fix-<id>` is that one fix. A fix
  cannot widen its own entry: the list is read from the fix's parent on `main`.
- **Expected findings.** `bandit` and `semgrep` reports are checked against
  `security/expected/<id>.json`, one file per exercise, by `scripts/check_findings.py`.
  Each entry names a rule and a file, with no line number; the file name gives the
  exercise. An exercise that no scanner reports has no file, and its fix deletes its file.
  Any other finding, or a planted one the scanner stops reporting, fails CI. Why the
  semgrep rules are fetched rather than kept here:
  [security/semgrep-rules/README.md](security/semgrep-rules/README.md).
- **Exploit exit codes.** An exploit prints one line and exits `0` if the attack worked,
  `1` if it did not (the flaw is fixed), `2` if the lab is not running, and `3` if the
  exploit itself crashed or could not reach the point of the attack, so nothing was
  decided. `exploits/_harness.py` defines them.
- **Signed commits.** Every commit and tag is signed with the key in
  `security/signing-key.asc`.
- **Conventional Commits.** For example `feat(a05-sqli): plant ...`,
  `fix(a05-sqli): ...`, `docs: ...`. Security-relevant changes to the lab's own tooling use
  `security:`.
- Dependencies are pinned in `uv.lock`, actions by commit SHA and images by digest. New
  releases wait 14 days before they are adopted.

## Process

### The local gate

Run it before every push. CI runs the same checks.

```console
uv sync --locked
uv run ruff format --check . && uv run ruff check . && uv run pyright
uv run pytest -m "not docker"   # no Docker needed
uv run pytest                   # also starts the lab with make up and runs the exploits
```

CI also runs `bandit` and `semgrep` against the expected findings, `pip-audit` and a
licence check on the app's dependencies, `gitleaks` over the whole history, and the
signature and fix-tag checks below.

### From a fix to a tag and to `fixed`

1. Write the fix as one signed commit on a branch `fix/<id>` whose parent is `main`'s head,
   changing only the paths under `[<id>]`. If the exercise has an expected-findings file,
   the fix deletes it. On the fix, the exercise's exploit exits `1` and every other exploit
   still exits `0`.
2. `python3 scripts/check_fix_tags.py --branches --base main` checks every `fix/<id>`
   branch: one commit, a signature, and only its exercise's paths.
3. The fix becomes a signed, annotated tag `fix-<id>` on that commit.
   `python3 scripts/check_fix_tags.py --tags` checks every tag: annotated and signed, one
   commit whose parent is on `main`'s first-parent history, within its paths, and a tag for
   every exercise.
4. The branch `fixed` is `main` with every fix applied: each tag's commit is
   cherry-picked with `git cherry-pick -x -S`, in `security/exercises.toml` order.
   `python3 scripts/check_fix_tags.py --fixed` checks that `fixed` descends from `main`
   and holds no expected findings. On `fixed` every exploit exits `1`.
5. Once published, `fixed` follows `main` only through signed merge commits: on `fixed`,
   run `git merge -S main`. Never rebase or force-push `fixed`, so a clone of it always
   fast-forwards and `fixed` still descends from `main`. A tag is not moved when `main`
   moves on: its parent stays on `main`'s first-parent history, and `--tags` accepts that.
   A new fix is tagged on the `main` it was written for and merged into `fixed` the same
   way, or cherry-picked onto it with `-x -S`.

### Signatures

CI verifies every signature, not only that one is present.
`.github/scripts/verify-signatures.sh` runs `git verify-commit` on every commit and
`git verify-tag` on every `fix-*` tag (and its commit), and accepts only a good signature
by the pinned key in `security/signing-key.asc`. An unsigned commit or tag, or one signed
by any other key, fails the run. A commit made with GitHub's merge or squash button is
signed by GitHub's key, so `main` advances only by locally signed commits.

## Publishing the lab

`main` is the vulnerable lab, each fix is a signed tag `fix-<id>` (one commit whose parent
is on `main`'s first-parent history, not necessarily its tip), and the branch `fixed` has
every fix applied.

Push the tags on their own first, then the branches, as two separate pushes:

```console
git push origin 'refs/tags/fix-*:refs/tags/fix-*'
git push origin main fixed
```

GitHub creates no push events at all for a push that carries more than three tags, and
that includes any branch in the same push. Never push the branches together with the
tags: CI would not run for them. The first push, of the tags alone, starts no run. The
second starts the runs of `main` and `fixed`, which find every tag present, and `main`'s
run checks them all: its signature and fix-tag checks, and the lab test that builds each
tag. A tag re-pushed on its own later starts its own run.

Before announcing the repository, enable in its settings:

- private vulnerability reporting (Settings → Code security → Private vulnerability
  reporting), which [SECURITY.md](SECURITY.md) relies on;
- reported content (Settings → Moderation options → Reported content: collaborators and
  admins), so that "Report to repository admins", the channel in the
  [code of conduct](CODE_OF_CONDUCT.md), reaches the maintainer.
