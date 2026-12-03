"""scripts/check_fix_tags.py, on throwaway git repositories (git, no network)."""

import logging
import os
import subprocess
from pathlib import Path

import pytest

from scripts import check_fix_tags
from scripts.check_fix_tags import EXIT_FAILED, EXIT_OK, EXIT_USAGE, Repo

EXERCISES = """\
[a01-idor]
paths = ["app/invoices.py", "tests/test_app.py"]

[a05-sqli]
paths = ["app/invoices.py", "security/expected/a05-sqli.json"]
"""
# git reads no user or system config here, so nothing signs and nothing differs per machine.
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Lab Test",
    "GIT_AUTHOR_EMAIL": "lab@example.invalid",
    "GIT_COMMITTER_NAME": "Lab Test",
    "GIT_COMMITTER_EMAIL": "lab@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}
# The shape git gives a signed commit. The checker looks for the header, not at the key.
SIGNATURE = (
    "gpgsig -----BEGIN PGP SIGNATURE-----\n"
    " \n"
    " iQEzBAABCAAdFiEEtestsignaturenotreal\n"
    " -----END PGP SIGNATURE-----\n"
)


def git(repo: Path, *args: str, stdin: str | None = None) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=os.environ | GIT_ENV,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return result.stdout.strip()


def write(repo: Path, files: dict[str, str | None]) -> None:
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


def commit(repo: Path, message: str, files: dict[str, str | None], *, signed: bool) -> str:
    """Commit the files on the current branch, with a signature header or without."""
    write(repo, files)
    git(repo, "add", "--all")
    tree = git(repo, "write-tree")
    parents = [f"parent {git(repo, 'rev-parse', 'HEAD')}\n"] if has_head(repo) else []
    who = "Lab Test <lab@example.invalid> 1767225600 +0000"
    raw = f"tree {tree}\n{''.join(parents)}author {who}\ncommitter {who}\n"
    raw += (SIGNATURE if signed else "") + f"\n{message}\n"
    sha = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", stdin=raw)
    git(repo, "update-ref", "HEAD", sha)
    return sha


def has_head(repo: Path) -> bool:
    return (
        subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "HEAD"],
            cwd=repo,
            env=os.environ | GIT_ENV,
            capture_output=True,
            timeout=60,
            check=False,
        ).returncode
        == 0
    )


def invoices(n: int) -> str:
    """A file big and alike enough between versions for git to store deltas when packing."""
    return "".join(f"def invoice_{i}() -> int:\n    return {i}\n\n\n" for i in range(200)) + (
        f"VERSION = {n}\n"
    )


@pytest.fixture(autouse=True)
def _log_info(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="check_fix_tags")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A lab with two plant commits on feat/lab-build and one good fix branch."""
    root = tmp_path / "lab"
    root.mkdir()
    git(root, "init", "--quiet", "--initial-branch=feat/lab-build")
    base_files: dict[str, str | None] = {
        "security/exercises.toml": EXERCISES,
        "app/invoices.py": invoices(0),
        "app/views.py": "VIEWS = 1\n",
        "tests/test_app.py": "",
        "security/expected/a05-sqli.json": "{}\n",
        "README.md": "lab\n",
    }
    commit(root, "plant", base_files, signed=True)
    commit(root, "plant two", {"app/invoices.py": invoices(1)}, signed=True)
    branch(
        root,
        "fix/a05-sqli",
        {"app/invoices.py": invoices(2), "security/expected/a05-sqli.json": None},
    )
    return root


def branch(
    root: Path,
    name: str,
    files: dict[str, str | None],
    *,
    start: str = "feat/lab-build",
    signed: bool = True,
) -> str:
    git(root, "checkout", "--quiet", "-b", name, start)
    sha = commit(root, name, files, signed=signed)
    git(root, "checkout", "--quiet", "feat/lab-build")
    return sha


def check(root: Path, *extra: str) -> int:
    return check_fix_tags.main(["check_fix_tags.py", "--branches", "--repo", str(root), *extra])


def test_a_good_fix_branch_passes(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert check(repo) == EXIT_OK
    assert "ok   fix/a05-sqli" in caplog.text
    assert "1 of 1 fix branches pass" in caplog.text


def test_two_commits_fail(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    git(repo, "checkout", "--quiet", "fix/a05-sqli")
    commit(repo, "second", {"app/invoices.py": invoices(3)}, signed=True)
    git(repo, "checkout", "--quiet", "feat/lab-build")
    assert check(repo) == EXIT_FAILED
    assert "FAIL fix/a05-sqli" in caplog.text
    assert "is not one commit on" in caplog.text


def test_a_fix_on_an_older_plant_fails(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    branch(repo, "fix/a01-idor", {"tests/test_app.py": "x = 1\n"}, start="feat/lab-build~1")
    assert check(repo) == EXIT_FAILED
    assert "FAIL fix/a01-idor" in caplog.text
    assert "1 of 2 fix branches pass" in caplog.text


def test_a_merge_with_the_base_as_one_parent_fails(
    repo: Path, caplog: pytest.LogCaptureFixture
) -> None:
    side = branch(repo, "side", {"tests/test_app.py": "x = 1\n"}, start="feat/lab-build~1")
    git(repo, "checkout", "--quiet", "-b", "fix/a01-idor", "feat/lab-build")
    git(repo, "merge", "--quiet", "--no-ff", "--no-edit", side)
    git(repo, "checkout", "--quiet", "feat/lab-build")
    assert check(repo) == EXIT_FAILED
    assert "FAIL fix/a01-idor" in caplog.text
    assert "its parents:" in caplog.text


def test_an_unsigned_fix_fails(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    branch(repo, "fix/a01-idor", {"tests/test_app.py": "x = 1\n"}, signed=False)
    assert check(repo) == EXIT_FAILED
    assert "FAIL fix/a01-idor" in caplog.text
    assert "not signed" in caplog.text


@pytest.mark.parametrize(
    ("files", "outside"),
    [
        ({"app/views.py": "VIEWS = 2\n"}, "app/views.py"),
        ({"app/new.py": "x = 1\n"}, "app/new.py"),
        ({"README.md": None}, "README.md"),
        ({"security/expected/a05-sqli.json": None}, "security/expected/a05-sqli.json"),
        ({"deep/er/file.txt": "x\n"}, "deep/er/file.txt"),
    ],
    ids=["changed", "added", "deleted", "another-exercises-file", "nested"],
)
def test_a_path_outside_the_entry_fails(
    repo: Path, caplog: pytest.LogCaptureFixture, files: dict[str, str | None], outside: str
) -> None:
    branch(repo, "fix/a01-idor", {"tests/test_app.py": "x = 1\n", **files})
    assert check(repo) == EXIT_FAILED
    assert f"changes paths not listed for a01-idor: {outside}" in caplog.text


def test_the_entry_is_read_from_the_base_not_the_fix(
    repo: Path, caplog: pytest.LogCaptureFixture
) -> None:
    widened = EXERCISES.replace('"tests/test_app.py"]', '"tests/test_app.py", "app/views.py"]')
    branch(
        repo,
        "fix/a01-idor",
        {"security/exercises.toml": widened, "app/views.py": "VIEWS = 2\n"},
    )
    assert check(repo) == EXIT_FAILED
    assert "app/views.py, security/exercises.toml" in caplog.text


@pytest.mark.parametrize("name", ["fix/a99-unknown", "fix/not-an-id"])
def test_a_branch_for_no_exercise_fails(
    repo: Path, caplog: pytest.LogCaptureFixture, name: str
) -> None:
    branch(repo, name, {"tests/test_app.py": "x = 1\n"})
    assert check(repo) == EXIT_FAILED
    assert f"FAIL {name}" in caplog.text


def test_no_fix_branches_fail(repo: Path, caplog: pytest.LogCaptureFixture) -> None:
    git(repo, "branch", "--quiet", "-D", "fix/a05-sqli")
    assert check(repo) == EXIT_FAILED
    assert "no fix/* branches" in caplog.text


def test_packed_objects_and_refs_read_the_same(
    repo: Path, caplog: pytest.LogCaptureFixture
) -> None:
    branch(repo, "fix/a01-idor", {"app/views.py": "VIEWS = 2\n"})
    loose = Repo.open(repo)
    before = {
        ref: loose.changed_paths(
            loose.commit(loose.resolve("feat/lab-build")).tree, loose.commit(sha).tree
        )
        for ref, sha in loose.refs("refs/heads/fix/").items()
    }
    git(repo, "repack", "-a", "-d", "-f", "--quiet", "--depth=50", "--window=50")
    git(repo, "prune-packed")
    git(repo, "pack-refs", "--all")
    assert not list((repo / ".git" / "objects").glob("[0-9a-f][0-9a-f]/*")), "objects not packed"
    assert not (repo / ".git" / "refs" / "heads" / "fix").exists() or not list(
        (repo / ".git" / "refs" / "heads" / "fix").iterdir()
    )
    deltas = git(repo, "verify-pack", "-v", *map(str, (repo / ".git/objects/pack").glob("*.idx")))
    assert "chain length" in deltas, "the pack holds no deltas, so they are not tested"
    packed = Repo.open(repo)
    after = {
        ref: packed.changed_paths(
            packed.commit(packed.resolve("feat/lab-build")).tree, packed.commit(sha).tree
        )
        for ref, sha in packed.refs("refs/heads/fix/").items()
    }
    assert after == before
    head = packed.resolve("feat/lab-build")
    assert packed.file_at(head, "app/invoices.py").decode() == invoices(1)
    assert check(repo) == EXIT_FAILED  # a01-idor changes app/views.py
    assert "ok   fix/a05-sqli" in caplog.text
    assert "changes paths not listed for a01-idor: app/views.py" in caplog.text


def test_a_linked_worktree_is_read(repo: Path, tmp_path: Path) -> None:
    git(repo, "worktree", "add", "--quiet", str(tmp_path / "wt"), "fix/a05-sqli")
    assert check(tmp_path / "wt") == EXIT_OK


def test_a_file_replaced_by_a_directory_counts_both(repo: Path) -> None:
    lab = Repo.open(repo)
    old = lab.commit(lab.resolve("feat/lab-build")).tree
    branch(repo, "fix/a01-idor", {"README.md": None, "README.md/inner.txt": "x\n"})
    new = lab.commit(lab.resolve("fix/a01-idor")).tree
    assert lab.changed_paths(old, new) == {"README.md", "README.md/inner.txt"}


def test_bad_arguments_and_unreadable_repositories_exit_2(
    repo: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert check_fix_tags.main(["check_fix_tags.py", "--repo", str(repo)]) == EXIT_USAGE
    assert check(repo, "--bogus") == EXIT_USAGE
    assert check(repo, "--base", "no-such-branch") == EXIT_USAGE
    assert check(tmp_path) == EXIT_USAGE
    assert "no such ref" in caplog.text
    assert "is not a git repository" in caplog.text


def test_apply_delta_copies_and_inserts() -> None:
    base = b"0123456789"
    # sizes 10 -> 7; copy base[2:6], then insert "xyz"
    delta = bytes([10, 7, 0x80 | 0x01 | 0x10, 2, 4, 3]) + b"xyz"
    assert check_fix_tags.apply_delta(base, delta) == b"2345xyz"
    with pytest.raises(check_fix_tags.RepoError):
        check_fix_tags.apply_delta(base[:-1], delta)
