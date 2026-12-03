""".github/scripts/verify-signatures.sh, on throwaway keys and repositories (gpg, git).

Two keys are made for the tests: the pinned one, and another. Both are in the signing
keyring, and the key file passed to the script holds both public keys, so a good signature
by the other key is a real, verifiable signature that the script must still refuse.
"""

import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.conftest import REPO

SCRIPT = REPO / ".github" / "scripts" / "verify-signatures.sh"
CI = REPO / ".github" / "workflows" / "ci.yml"
KEY_FILE = REPO / "security" / "signing-key.asc"
TIMEOUT = 120
# The script's exit codes.
PASSED, FAILED, USAGE = 0, 1, 2
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Lab Test",
    "GIT_AUTHOR_EMAIL": "lab@example.invalid",
    "GIT_COMMITTER_NAME": "Lab Test",
    "GIT_COMMITTER_EMAIL": "lab@example.invalid",
}
# The shape of a signed commit, with a signature no key made.
FORGED = (
    "gpgsig -----BEGIN PGP SIGNATURE-----\n"
    " \n"
    " iQEzBAABCAAdFiEEtestsignaturenotreal\n"
    " -----END PGP SIGNATURE-----\n"
)


@dataclass(frozen=True)
class Keys:
    home: Path
    pinned: str
    other: str
    key_file: Path

    @property
    def env(self) -> dict[str, str]:
        return os.environ | GIT_ENV | {"GNUPGHOME": str(self.home)}


def gpg(home: Path, *args: str) -> str:
    result = subprocess.run(
        ["gpg", "--batch", "--homedir", str(home), *args],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=True,
    )
    return result.stdout


def new_key(home: Path, name: str) -> str:
    """A new ed25519 signing key without a passphrase; returns its fingerprint."""
    uid = f"{name} <{name}@example.invalid>"
    gpg(home, "--passphrase", "", "--quick-gen-key", uid, "ed25519", "sign", "never")
    lines = gpg(home, "--with-colons", "--list-keys", uid).splitlines()
    return next(line.split(":")[9] for line in lines if line.startswith("fpr:"))


def kill_agent(home: Path) -> None:
    """Stop the gpg-agent a throwaway home started, then remove the home."""
    subprocess.run(
        ["gpgconf", "--kill", "all"],
        env=os.environ | {"GNUPGHOME": str(home)},
        capture_output=True,
        timeout=TIMEOUT,
        check=True,
    )
    shutil.rmtree(home)


@pytest.fixture(scope="module")
def keys() -> Iterator[Keys]:
    if shutil.which("gpg") is None:
        pytest.fail("gpg is not on PATH; the signature script needs it")
    # A short path: gpg-agent's socket path has a length limit.
    home = Path(tempfile.mkdtemp(prefix="gpg-"))
    try:
        pinned = new_key(home, "pinned")
        other = new_key(home, "other")
        key_file = home / "keys.asc"
        key_file.write_text(gpg(home, "--armor", "--export", pinned, other), encoding="utf-8")
        yield Keys(home, pinned, other, key_file)
    finally:
        kill_agent(home)


def git(repo: Path, keys: Keys, *args: str, stdin: str | None = None) -> str:
    result = subprocess.run(
        ["git", "-c", "gpg.format=openpgp", *args],
        cwd=repo,
        env=keys.env,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=True,
    )
    return result.stdout.strip()


def commit(repo: Path, keys: Keys, name: str, key: str | None) -> str:
    """A commit adding one file, signed with key, or unsigned when key is None."""
    (repo / name).write_text(f"{name}\n", encoding="utf-8")
    git(repo, keys, "add", name)
    sign = [f"-S{key}"] if key else ["--no-gpg-sign"]
    git(repo, keys, "commit", "--quiet", *sign, "-m", name)
    return git(repo, keys, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path, keys: Keys) -> Path:
    """Two commits and an annotated fix tag, all signed with the pinned key."""
    root = tmp_path / "lab"
    root.mkdir()
    git(root, keys, "init", "--quiet", "--initial-branch=main")
    commit(root, keys, "one", keys.pinned)
    commit(root, keys, "two", keys.pinned)
    git(root, keys, "tag", f"--local-user={keys.pinned}", "-s", "fix-a01-idor", "-m", "fix")
    return root


def verify(repo: Path, keys: Keys, *args: str, key_file: Path | None = None) -> tuple[int, str]:
    result = subprocess.run(
        [str(SCRIPT), str(key_file or keys.key_file), keys.pinned, *args],
        cwd=repo,
        env=keys.env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    return result.returncode, result.stdout + result.stderr


def test_commits_and_tags_by_the_pinned_key_pass(repo: Path, keys: Keys) -> None:
    code, out = verify(repo, keys)
    assert code == PASSED, out
    assert "ok   tag fix-a01-idor" in out
    assert "4 of 4 signatures are good" in out  # two commits, the tag, the tagged commit


def test_a_good_signature_by_another_key_fails(repo: Path, keys: Keys) -> None:
    """gpg holds the other key's public part, so git sees a good signature and exits 0."""
    sha = commit(repo, keys, "three", keys.other)
    assert git(repo, keys, "log", "-1", "--format=%G?", sha) in {"G", "U"}
    code, out = verify(repo, keys)
    assert code == FAILED
    assert f"FAIL commit {sha}" in out


def test_an_unsigned_commit_fails(repo: Path, keys: Keys) -> None:
    sha = commit(repo, keys, "three", None)
    code, out = verify(repo, keys)
    assert code == FAILED
    assert f"FAIL commit {sha}" in out


def test_a_forged_signature_header_fails(repo: Path, keys: Keys) -> None:
    tree = git(repo, keys, "rev-parse", "HEAD^{tree}")
    head = git(repo, keys, "rev-parse", "HEAD")
    who = "Lab Test <lab@example.invalid> 1767225600 +0000"
    raw = f"tree {tree}\nparent {head}\nauthor {who}\ncommitter {who}\n{FORGED}\nforged\n"
    sha = git(repo, keys, "hash-object", "-t", "commit", "-w", "--stdin", stdin=raw)
    git(repo, keys, "update-ref", "HEAD", sha)
    code, out = verify(repo, keys)
    assert code == FAILED
    assert f"FAIL commit {sha}" in out


def test_only_the_given_revisions_are_checked(repo: Path, keys: Keys) -> None:
    git(repo, keys, "checkout", "--quiet", "-b", "side")
    commit(repo, keys, "unsigned", None)
    git(repo, keys, "checkout", "--quiet", "main")
    assert verify(repo, keys, "main")[0] == PASSED
    assert verify(repo, keys, "side")[0] == FAILED


@pytest.mark.parametrize(
    ("make_tag", "reason"),
    [
        (["fix-a05-sqli"], "a lightweight tag"),
        (["-a", "fix-a05-sqli", "-m", "unsigned"], "FAIL tag fix-a05-sqli"),
        (["-s", "--local-user={other}", "fix-a05-sqli", "-m", "other"], "FAIL tag fix-a05-sqli"),
    ],
    ids=["lightweight", "unsigned", "another-key"],
)
def test_a_bad_fix_tag_fails(repo: Path, keys: Keys, make_tag: list[str], reason: str) -> None:
    git(repo, keys, "tag", *(arg.format(other=keys.other) for arg in make_tag))
    code, out = verify(repo, keys)
    assert code == FAILED
    assert reason in out


def test_a_fix_tag_on_a_commit_by_another_key_fails(repo: Path, keys: Keys) -> None:
    git(repo, keys, "checkout", "--quiet", "--detach")
    sha = commit(repo, keys, "elsewhere", keys.other)
    git(repo, keys, "tag", f"--local-user={keys.pinned}", "-s", "fix-a05-sqli", "-m", "fix", sha)
    git(repo, keys, "checkout", "--quiet", "main")
    code, out = verify(repo, keys, "main")
    assert code == FAILED
    assert "ok   tag fix-a05-sqli" in out
    assert f"FAIL commit {sha} (fix-a05-sqli)" in out


def test_other_tags_are_not_checked(repo: Path, keys: Keys) -> None:
    git(repo, keys, "tag", "v1.0")
    assert verify(repo, keys)[0] == PASSED


def test_bad_arguments_exit_2(repo: Path, keys: Keys, tmp_path: Path) -> None:
    assert verify(repo, keys, key_file=tmp_path / "missing.asc")[0] == USAGE
    only_other = tmp_path / "other.asc"
    only_other.write_text(gpg(keys.home, "--armor", "--export", keys.other), encoding="utf-8")
    code, out = verify(repo, keys, key_file=only_other)
    assert code == USAGE
    assert "does not hold the primary key" in out
    bad_fpr = subprocess.run(
        [str(SCRIPT), str(keys.key_file), "not-a-fingerprint"],
        cwd=repo,
        env=keys.env,
        capture_output=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert bad_fpr.returncode == USAGE


def test_the_committed_key_is_the_one_ci_pins() -> None:
    """security/signing-key.asc holds one public key and no secret one, and ci.yml pins
    its fingerprint."""
    home = Path(tempfile.mkdtemp(prefix="gpg-"))
    try:
        gpg(home, "--import", str(KEY_FILE))
        listing = gpg(home, "--with-colons", "--list-keys").splitlines()
        secret = gpg(home, "--with-colons", "--list-secret-keys").strip()
    finally:
        kill_agent(home)
    fingerprints = [line.split(":")[9] for line in listing if line.startswith("fpr:")]
    assert len(fingerprints) == 1, fingerprints
    assert not secret
    assert f"SIGNER_FINGERPRINT: {fingerprints[0]}" in CI.read_text(encoding="utf-8")


def test_a_bad_revision_fails_closed(repo: Path, keys: Keys) -> None:
    """git rev-list fails, so nothing is judged: no "all good" summary, exit 2."""
    code, out = verify(repo, keys, "no-such-rev")
    assert code == USAGE, out
    assert "signatures are good" not in out
    assert "git rev-list failed" in out


def test_outside_a_repository_fails_closed(keys: Keys, tmp_path: Path) -> None:
    code, out = verify(tmp_path, keys)
    assert code == USAGE, out
    assert "signatures are good" not in out


def test_nothing_to_check_fails(repo: Path, keys: Keys) -> None:
    code, out = verify(repo, keys, "main..main")
    assert code == FAILED
    assert "no commit to check" in out


def test_required_tags_must_exist(repo: Path, keys: Keys) -> None:
    assert verify(repo, keys, "--require-tags")[0] == USAGE  # the flag goes first
    with_flag = subprocess.run(
        [str(SCRIPT), "--require-tags", str(keys.key_file), keys.pinned],
        cwd=repo,
        env=keys.env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert with_flag.returncode == PASSED, with_flag.stdout + with_flag.stderr
    git(repo, keys, "tag", "-d", "fix-a01-idor")
    without = subprocess.run(
        [str(SCRIPT), "--require-tags", str(keys.key_file), keys.pinned],
        cwd=repo,
        env=keys.env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert without.returncode == FAILED
    assert "no fix-* tag to check" in without.stdout
    assert verify(repo, keys)[0] == PASSED  # without the flag, no tags is fine
