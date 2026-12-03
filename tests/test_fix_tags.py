"""scripts/check_fix_tags.py, on throwaway git repositories (git, no network)."""

import logging
import os
import subprocess
from collections.abc import Callable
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
# The shape git gives a signed commit, and a signed tag. The checker looks for the
# signature, not at the key: .github/scripts/verify-signatures.sh verifies it.
TAG_SIGNATURE = (
    "-----BEGIN PGP SIGNATURE-----\n"
    "\n"
    "iQEzBAABCAAdFiEEtestsignaturenotreal\n"
    "-----END PGP SIGNATURE-----\n"
)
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


def check_mode(root: Path, mode: str, *extra: str) -> int:
    return check_fix_tags.main(["check_fix_tags.py", mode, "--repo", str(root), *extra])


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
    assert "is not one commit on" in caplog.text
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


# --tags: annotated, signed tags fix-<id>, one per exercise, each one commit on main.


def tag(
    root: Path, name: str, target: str, *, signed: bool = True, header: dict[str, str] | None = None
) -> str:
    """An annotated tag object for target, with a signature block or without. header
    overrides the tag's type or tag (name) field."""
    fields = {"type": "commit", "tag": name} | (header or {})
    who = "Lab Test <lab@example.invalid> 1767225600 +0000"
    raw = f"object {target}\ntype {fields['type']}\ntag {fields['tag']}\ntagger {who}\n\n{name}\n"
    raw += TAG_SIGNATURE if signed else ""
    sha = git(root, "hash-object", "-t", "tag", "-w", "--stdin", stdin=raw)
    git(root, "update-ref", f"refs/tags/{name}", sha)
    return sha


@pytest.fixture
def tagged(repo: Path) -> Path:
    """The lab as `main`, and a good tag for each of its two exercises."""
    git(repo, "branch", "main", "feat/lab-build")
    tag(repo, "fix-a05-sqli", git(repo, "rev-parse", "fix/a05-sqli"))
    tag(repo, "fix-a01-idor", branch(repo, "fix/a01-idor", {"tests/test_app.py": "x = 1\n"}))
    return repo


def test_fix_tag_touches_only_its_paths(tagged: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert check_mode(tagged, "--tags") == EXIT_OK
    assert "ok   fix-a01-idor" in caplog.text
    assert "ok   fix-a05-sqli" in caplog.text
    assert "2 of 2 fix tags pass (main main" in caplog.text
    caplog.clear()
    # main moves on: the tags still sit on a commit of its first-parent history.
    commit(tagged, "main moves on", {"README.md": "lab two\n"}, signed=True)
    git(tagged, "branch", "--force", "main", "HEAD")
    assert check_mode(tagged, "--tags") == EXIT_OK
    caplog.clear()
    # A fix cut on the new main is checked against its own parent, the new main.
    wider = branch(tagged, "wider", {"tests/test_app.py": "x = 2\n", "app/views.py": "V = 2\n"})
    tag(tagged, "fix-a01-idor", wider)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "FAIL fix-a01-idor: changes paths not listed for a01-idor: app/views.py" in caplog.text
    assert "README.md" not in caplog.text  # main's own change is not counted as the fix's
    assert "ok   fix-a05-sqli" in caplog.text


def _drop(root: Path, sha: str) -> None:
    git(root, "update-ref", "-d", "refs/tags/fix-a01-idor")


def _lightweight(root: Path, sha: str) -> None:
    git(root, "update-ref", "refs/tags/fix-a01-idor", sha)


def _unsigned(root: Path, sha: str) -> None:
    tag(root, "fix-a01-idor", sha, signed=False)


def _misnamed(root: Path, sha: str) -> None:
    tag(root, "fix-a01-idor", sha, header={"tag": "fix-a05-sqli"})


def _on_a_tree(root: Path, sha: str) -> None:
    tag(root, "fix-a01-idor", git(root, "rev-parse", f"{sha}^{{tree}}"), header={"type": "tree"})


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (_drop, "no such tag"),
        (_lightweight, "is a lightweight tag"),
        (_unsigned, "the tag is not signed"),
        (_misnamed, "the tag object is named 'fix-a05-sqli'"),
        (_on_a_tree, "tags a tree, not a commit"),
    ],
    ids=["missing", "lightweight", "unsigned-tag", "misnamed", "not-a-commit"],
)
def test_a_bad_fix_tag_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture, make: Callable[[Path, str], None], reason: str
) -> None:
    make(tagged, git(tagged, "rev-parse", "fix/a01-idor"))
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert f"FAIL fix-a01-idor: {reason}" in caplog.text
    assert "1 of 2 fix tags pass" in caplog.text


def test_a_fix_tag_on_an_unsigned_commit_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    unsigned = branch(tagged, "unsigned", {"tests/test_app.py": "x = 2\n"}, signed=False)
    tag(tagged, "fix-a01-idor", unsigned)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "FAIL fix-a01-idor: the commit is not signed" in caplog.text


def test_a_fix_tag_off_mains_first_parent_history_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    side = branch(tagged, "side", {"README.md": "side\n"})
    git(tagged, "checkout", "--quiet", "-b", "on-side", side)
    fix = commit(tagged, "fix on side", {"tests/test_app.py": "x = 3\n"}, signed=True)
    git(tagged, "checkout", "--quiet", "feat/lab-build")
    tag(tagged, "fix-a01-idor", fix)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "FAIL fix-a01-idor: its parent" in caplog.text
    assert "is not on main's first-parent history" in caplog.text


def test_a_fix_tag_on_a_merged_side_commit_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A commit merged into main as a second parent is not on its first-parent line."""
    side = branch(tagged, "side", {"README.md": "side\n"}, start="main~1")
    git(tagged, "checkout", "--quiet", "main")
    git(tagged, "merge", "--quiet", "--no-ff", "--no-edit", side)
    git(tagged, "checkout", "--quiet", "feat/lab-build")
    git(tagged, "checkout", "--quiet", "-b", "on-side", side)
    fix = commit(tagged, "fix on side", {"tests/test_app.py": "x = 3\n"}, signed=True)
    git(tagged, "checkout", "--quiet", "feat/lab-build")
    tag(tagged, "fix-a01-idor", fix)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "is not on main's first-parent history" in caplog.text


def test_a_fix_tag_of_two_commits_or_a_merge_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    git(tagged, "checkout", "--quiet", "fix/a01-idor")
    second = commit(tagged, "second", {"tests/test_app.py": "x = 4\n"}, signed=True)
    git(tagged, "checkout", "--quiet", "feat/lab-build")
    tag(tagged, "fix-a01-idor", second)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "is not on main's first-parent history" in caplog.text
    caplog.clear()
    side = branch(tagged, "side", {"README.md": "side\n"})
    git(tagged, "checkout", "--quiet", "-b", "merged", "main")
    git(tagged, "merge", "--quiet", "--no-ff", "--no-edit", side)
    git(tagged, "checkout", "--quiet", "feat/lab-build")
    tag(tagged, "fix-a01-idor", git(tagged, "rev-parse", "merged"))
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "FAIL fix-a01-idor: is not one commit (its parents:" in caplog.text


def test_a_fix_tag_cannot_widen_its_own_entry(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    widened = EXERCISES.replace('"tests/test_app.py"]', '"tests/test_app.py", "app/views.py"]')
    fix = branch(
        tagged, "widen", {"security/exercises.toml": widened, "app/views.py": "VIEWS = 2\n"}
    )
    tag(tagged, "fix-a01-idor", fix)
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "app/views.py, security/exercises.toml" in caplog.text


def test_a_fix_tag_for_no_exercise_fails(tagged: Path, caplog: pytest.LogCaptureFixture) -> None:
    tag(tagged, "fix-a99-unknown", git(tagged, "rev-parse", "fix/a01-idor"))
    assert check_mode(tagged, "--tags") == EXIT_FAILED
    assert "FAIL fix-a99-unknown: 'a99-unknown' has no entry" in caplog.text
    assert "2 of 3 fix tags pass" in caplog.text


def test_tags_are_checked_against_a_remote_tracking_base(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """CI's checkout has origin/main, not a local main."""
    git(tagged, "update-ref", "refs/remotes/origin/main", "main")
    git(tagged, "branch", "--quiet", "-D", "main")
    assert check_mode(tagged, "--tags", "--base", "origin/main") == EXIT_OK
    assert "2 of 2 fix tags pass (main origin/main" in caplog.text


# --fixed: every fix applied on a branch `fixed` that descends from main.


def fixed_branch(root: Path, start: str = "main", *, expected_left: bool = False) -> None:
    git(root, "checkout", "--quiet", "-b", "fixed", start)
    files: dict[str, str | None] = {"app/invoices.py": invoices(5), "tests/test_app.py": "x\n"}
    if not expected_left:
        files["security/expected/a05-sqli.json"] = None
    commit(root, "every fix", files, signed=True)
    git(root, "checkout", "--quiet", "feat/lab-build")


def test_fixed_descends_from_main_with_no_expected_findings(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    fixed_branch(tagged)
    assert check_mode(tagged, "--fixed") == EXIT_OK
    assert "ok   fixed" in caplog.text


def test_fixed_with_expected_findings_left_fails(
    tagged: Path, caplog: pytest.LogCaptureFixture
) -> None:
    fixed_branch(tagged, expected_left=True)
    assert check_mode(tagged, "--fixed") == EXIT_FAILED
    assert "still expects planted findings: security/expected/a05-sqli.json" in caplog.text


def test_fixed_not_on_main_fails(tagged: Path, caplog: pytest.LogCaptureFixture) -> None:
    fixed_branch(tagged, start="main~1")
    assert check_mode(tagged, "--fixed") == EXIT_FAILED
    assert "does not descend from main" in caplog.text


def test_exactly_one_mode(tagged: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert check_mode(tagged, "--tags", "--fixed") == EXIT_USAGE
    assert check_mode(tagged, "--branches", "--tags") == EXIT_USAGE
    assert "usage:" in caplog.text
