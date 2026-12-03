# semgrep rules: fetched, not vendored

This directory holds no rules, on purpose.

The lab scans itself with rules from
[semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules). Those rules are under
the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license), which allows
using them "only for your own internal business purposes" and states: "This license does
not allow you to distribute the rules". Copying a snapshot into this public repository
would distribute them, so the repository does not.

Instead, CI checks out the rules at one pinned commit and runs them from there:

- Repository: `semgrep/semgrep-rules`
- Commit: `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` (branch `develop`, 2026-11-10)
- Directories: the `RULE_DIRS` list in `.github/workflows/ci.yml`, the security rules for
  Python, Flask, Jinja2, requests, cryptography and HTML templates.
- semgrep itself: the version pinned in `pyproject.toml` and `uv.lock`.

A pinned commit keeps the results repeatable, and lets rule updates follow the same
14-day cooldown as every other dependency: move the commit by hand, to one at least two
weeks old, and update the `semgrep` lists in `security/expected/` in the same change if
the findings move. Checked on 2026-12-03.

## Running it locally

```console
git clone --filter=blob:none --no-checkout https://github.com/semgrep/semgrep-rules.git /tmp/semgrep-rules
git -C /tmp/semgrep-rules sparse-checkout set python/lang/security python/flask/security \
    python/jinja2/security python/requests/security python/cryptography/security \
    generic/html-templates/security html/security
git -C /tmp/semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
configs=(); for d in python/lang/security python/flask/security python/jinja2/security \
    python/requests/security python/cryptography/security generic/html-templates/security \
    html/security; do configs+=(--config "/tmp/semgrep-rules/$d"); done
uv run semgrep scan --metrics=off "${configs[@]}" --json --output /tmp/semgrep.json \
    app exploits metadata scripts
uv run python -m scripts.check_findings semgrep /tmp/semgrep.json security/expected
```

## Expected findings

`security/expected/<id>.json` holds one exercise's planted findings, as
`{"semgrep": [{"rule", "path"}], "bandit": [{"rule", "path"}]}`: the rule and the file,
no line number. The file name is the exercise ID, and the code has a `VULNERABLE (<id>)`
comment on the line before each finding. `scripts/check_findings.py` reads the whole
directory and fails CI on any finding without that marker or not listed, and on any listed
finding the scanner no longer reports. One file per exercise keeps each plant and each fix
to its own file: a fix deletes its exercise's file.
