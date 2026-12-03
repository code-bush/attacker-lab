"""Check that each fix is one signed commit on the lab's head, inside its exercise's paths.

    python3 scripts/check_fix_tags.py --branches [--base feat/lab-build] [--repo .]
    python3 scripts/check_fix_tags.py --tags [--base main] [--repo .]
    python3 scripts/check_fix_tags.py --fixed [--base main] [--repo .]

--branches: for every branch fix/<id>, it asserts that:
- the fix is one commit, whose only parent is the base's head;
- the commit carries a signature;
- every path the commit changes is listed under [<id>] in security/exercises.toml, read
  from the base's head, so a fix cannot widen its own entry.

--tags: for every [<id>] in security/exercises.toml on the base (main), the annotated
tag fix-<id> must exist, be signed (the tag object and its commit), and be one commit
whose only parent is on main's first-parent history; `git diff fix-<id>^ fix-<id>` must
lie within that ID's paths, read from that parent. The parent need not be main's tip, so
new commits on main do not invalidate the tags. A fix-* tag for an ID with no entry fails.

--fixed: the branch `fixed`, every fix applied to the vulnerable lab, descends from the
base, and security/expected/ on it holds no <id>.json file, since nothing is planted there.

Signatures: this script only checks that one is PRESENT (a gpgsig header on a commit, a
signature block on a tag). That is not verification: a forged block passes here. It reads
git's object store directly (loose objects and packs) and starts no process, so it cannot
run gpg. Verification is .github/scripts/verify-signatures.sh, which CI runs next to this
script: `git verify-commit` and `git tag -v`, against the one pinned key.

Exit 0 when every check passes, 1 when any fails or there is nothing to check, 2 on bad
arguments or a repository it cannot read.
"""

import argparse
import logging
import re
import sys
import tomllib
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

LOG = logging.getLogger("check_fix_tags")
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXERCISES = "security/exercises.toml"
EXERCISE_ID = re.compile(r"a\d{2}(?:-[a-z0-9]+)+")
FIX_BRANCH_PREFIX = "refs/heads/fix/"
FIX_TAG_PREFIX = "refs/tags/fix-"
FIXED_BRANCH = "fixed"
EXPECTED_DIR = "security/expected"
TAG_SIGNATURES = (b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN SSH SIGNATURE-----")
SHA_HEX = re.compile(r"[0-9a-f]{40}")
SHA_LEN = 20
SIGNATURE_HEADERS = frozenset({b"gpgsig", b"gpgsig-sha256"})
TREE_MODE = b"40000"
MAX_DEPTH = 10

# Pack object types (gitformat-pack).
OBJ_TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
OBJ_OFS_DELTA = 6
OBJ_REF_DELTA = 7
IDX_MAGIC = b"\377tOc"
IDX_VERSION = 2
FANOUT_ENTRIES = 256
LARGE_OFFSET = 0x80000000
COPY_SIZE_ZERO = 0x10000


class RepoError(Exception):
    """The repository, or something in it, cannot be read."""


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    """A little-endian base-128 size, as in delta headers. Returns (value, next pos)."""
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def apply_delta(base: bytes, delta: bytes) -> bytes:
    """Rebuild an object from its base and a git delta."""
    base_size, pos = _varint(delta, 0)
    result_size, pos = _varint(delta, pos)
    if base_size != len(base):
        raise RepoError("delta base has the wrong size")
    out = bytearray()
    while pos < len(delta):
        op = delta[pos]
        pos += 1
        if op & 0x80:  # copy a slice of the base
            offset = size = 0
            for i in range(4):
                if op & (1 << i):
                    offset |= delta[pos] << (8 * i)
                    pos += 1
            for i in range(3):
                if op & (1 << (4 + i)):
                    size |= delta[pos] << (8 * i)
                    pos += 1
            out += base[offset : offset + (size or COPY_SIZE_ZERO)]
        elif op:  # insert the next op bytes
            out += delta[pos : pos + op]
            pos += op
        else:
            raise RepoError("delta has a reserved opcode")
    if len(out) != result_size:
        raise RepoError("delta result has the wrong size")
    return bytes(out)


@dataclass
class Pack:
    data: bytes
    offsets: dict[bytes, int]

    @classmethod
    def load(cls, idx_path: Path) -> "Pack":
        idx = idx_path.read_bytes()
        if idx[:4] != IDX_MAGIC or int.from_bytes(idx[4:8]) != IDX_VERSION:
            raise RepoError(f"{idx_path.name}: not a version 2 pack index")
        fanout = 8
        names = fanout + 4 * FANOUT_ENTRIES
        count = int.from_bytes(idx[names - 4 : names])
        small = names + SHA_LEN * count + 4 * count  # past the names and their CRCs
        large = small + 4 * count
        offsets: dict[bytes, int] = {}
        for i in range(count):
            sha = idx[names + SHA_LEN * i : names + SHA_LEN * (i + 1)]
            offset = int.from_bytes(idx[small + 4 * i : small + 4 * (i + 1)])
            if offset & LARGE_OFFSET:
                at = large + 8 * (offset & ~LARGE_OFFSET)
                offset = int.from_bytes(idx[at : at + 8])
            offsets[sha] = offset
        return cls(idx_path.with_suffix(".pack").read_bytes(), offsets)

    def read_at(self, offset: int, repo: "Repo") -> tuple[str, bytes]:
        byte = self.data[offset]
        kind = (byte >> 4) & 0x7
        pos = offset + 1
        while byte & 0x80:  # skip the rest of the size; zlib knows where the data ends
            byte = self.data[pos]
            pos += 1
        if kind == OBJ_OFS_DELTA:
            byte = self.data[pos]
            pos += 1
            distance = byte & 0x7F
            while byte & 0x80:
                byte = self.data[pos]
                pos += 1
                distance = ((distance + 1) << 7) | (byte & 0x7F)
            base_kind, base = self.read_at(offset - distance, repo)
            return base_kind, apply_delta(base, zlib.decompressobj().decompress(self.data[pos:]))
        if kind == OBJ_REF_DELTA:
            base_kind, base = repo.read_object(self.data[pos : pos + SHA_LEN].hex())
            delta = zlib.decompressobj().decompress(self.data[pos + SHA_LEN :])
            return base_kind, apply_delta(base, delta)
        if kind not in OBJ_TYPES:
            raise RepoError(f"pack object at {offset} has unknown type {kind}")
        return OBJ_TYPES[kind], zlib.decompressobj().decompress(self.data[pos:])


@dataclass(frozen=True)
class Commit:
    sha: str
    tree: str
    parents: list[str]
    signed: bool


@dataclass(frozen=True)
class Tag:
    sha: str
    name: str
    target: str
    target_type: str
    signed: bool


type Entry = tuple[bytes, str]  # mode, object SHA


@dataclass
class Repo:
    """Read-only access to a git repository's refs and objects (SHA-1, files-backed refs)."""

    git_dir: Path
    common_dir: Path
    _packs: list[Pack] | None = field(default=None, repr=False)

    @classmethod
    def open(cls, worktree: Path) -> "Repo":
        dot_git = worktree / ".git"
        if dot_git.is_file():  # a linked worktree: "gitdir: <path>"
            text = dot_git.read_text(encoding="utf-8").strip()
            if not text.startswith("gitdir: "):
                raise RepoError(f"{dot_git} is not a gitdir file")
            dot_git = (worktree / text.removeprefix("gitdir: ")).resolve()
        if not (dot_git / "HEAD").is_file():
            raise RepoError(f"{worktree} is not a git repository")
        common = dot_git
        if (dot_git / "commondir").is_file():
            common = (dot_git / (dot_git / "commondir").read_text().strip()).resolve()
        config = (common / "config").read_text(encoding="utf-8", errors="replace")
        if re.search(r"objectformat\s*=\s*sha256|refstorage\s*=\s*reftable", config, re.I):
            raise RepoError("only SHA-1 repositories with files-backed refs are supported")
        return cls(dot_git, common)

    # Refs

    def _packed_refs(self) -> dict[str, str]:
        path = self.common_dir / "packed-refs"
        refs: dict[str, str] = {}
        if path.is_file():
            for line in path.read_text(encoding="utf-8").splitlines():
                sha, _, name = line.partition(" ")
                if name and SHA_HEX.fullmatch(sha):
                    refs[name] = sha
        return refs

    def ref(self, name: str, depth: int = 0) -> str | None:
        """The object a full ref name points to, following symbolic refs."""
        if depth > MAX_DEPTH:
            raise RepoError(f"{name}: symbolic refs nest too deep")
        path = (self.git_dir if name == "HEAD" else self.common_dir) / name
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip()
            if value.startswith("ref: "):
                return self.ref(value.removeprefix("ref: "), depth + 1)
            if SHA_HEX.fullmatch(value):
                return value
            raise RepoError(f"{name}: not a ref")
        return self._packed_refs().get(name)

    def refs(self, prefix: str) -> dict[str, str]:
        """Every ref whose full name starts with prefix, a directory ending in "/"."""
        found = {k: v for k, v in self._packed_refs().items() if k.startswith(prefix)}
        top = self.common_dir / prefix
        if top.is_dir():
            for path in top.rglob("*"):
                if path.is_file():
                    name = path.relative_to(self.common_dir).as_posix()
                    sha = self.ref(name)
                    if sha is not None:
                        found[name] = sha
        return dict(sorted(found.items()))

    def resolve(self, rev: str) -> str:
        """A commit SHA from a full SHA, a full ref name, or a branch, tag or remote-tracking
        branch name (origin/main)."""
        sha: str | None = rev
        if not SHA_HEX.fullmatch(rev):
            names = (rev, f"refs/heads/{rev}", f"refs/tags/{rev}", f"refs/remotes/{rev}")
            sha = next((s for s in map(self.ref, names) if s is not None), None)
        if sha is None:
            raise RepoError(f"{rev}: no such ref")
        return self.peel(sha)

    def peel(self, sha: str) -> str:
        """Follow annotated tags down to the object they tag."""
        for _ in range(MAX_DEPTH):
            kind, body = self.read_object(sha)
            if kind != "tag":
                return sha
            sha = body.split(b"\n", 1)[0].removeprefix(b"object ").decode()
        raise RepoError(f"{sha}: tags nest too deep")

    # Objects

    def _all_packs(self) -> list[Pack]:
        if self._packs is None:
            pack_dir = self.common_dir / "objects" / "pack"
            self._packs = [Pack.load(p) for p in sorted(pack_dir.glob("*.idx"))]
        return self._packs

    def read_object(self, sha: str) -> tuple[str, bytes]:
        """(type, content) of an object, loose or packed."""
        loose = self.common_dir / "objects" / sha[:2] / sha[2:]
        if loose.is_file():
            header, _, body = zlib.decompress(loose.read_bytes()).partition(b"\0")
            kind, _, size = header.decode().partition(" ")
            if int(size) != len(body):
                raise RepoError(f"{sha}: loose object has the wrong size")
            return kind, body
        key = bytes.fromhex(sha)
        for pack in self._all_packs():
            if key in pack.offsets:
                return pack.read_at(pack.offsets[key], self)
        raise RepoError(f"{sha}: no such object")

    def commit(self, sha: str) -> Commit:
        kind, body = self.read_object(sha)
        if kind != "commit":
            raise RepoError(f"{sha} is a {kind}, not a commit")
        tree = ""
        parents: list[str] = []
        signed = False
        for line in body.split(b"\n\n", 1)[0].split(b"\n"):
            if line.startswith(b" "):  # the continuation of a multi-line header
                continue
            key, _, value = line.partition(b" ")
            if key == b"tree":
                tree = value.decode()
            elif key == b"parent":
                parents.append(value.decode())
            elif key in SIGNATURE_HEADERS:
                signed = True
        return Commit(sha, tree, parents, signed)

    def tag(self, sha: str) -> Tag:
        """An annotated tag object. Its signature, if any, follows the message."""
        kind, body = self.read_object(sha)
        if kind != "tag":
            raise RepoError(f"{sha} is a {kind}, not an annotated tag")
        head, _, message = body.partition(b"\n\n")
        fields: dict[bytes, bytes] = {}
        for line in head.split(b"\n"):
            key, _, value = line.partition(b" ")
            fields[key] = value
        signed = any(
            line.startswith(marker) for line in message.split(b"\n") for marker in TAG_SIGNATURES
        )
        return Tag(
            sha,
            fields.get(b"tag", b"").decode(),
            fields.get(b"object", b"").decode(),
            fields.get(b"type", b"").decode(),
            signed,
        )

    def descends_from(self, sha: str, ancestor: str) -> bool:
        """Whether ancestor is sha or one of its ancestors."""
        seen: set[str] = set()
        todo = [sha]
        while todo:
            current = todo.pop()
            if current == ancestor:
                return True
            if current not in seen:
                seen.add(current)
                todo += self.commit(current).parents
        return False

    def tree(self, sha: str) -> dict[str, Entry]:
        """A tree's entries by name."""
        kind, body = self.read_object(sha)
        if kind != "tree":
            raise RepoError(f"{sha} is a {kind}, not a tree")
        entries: dict[str, Entry] = {}
        pos = 0
        while pos < len(body):
            space = body.index(b" ", pos)
            nul = body.index(b"\0", space)
            name = body[space + 1 : nul].decode("utf-8", "surrogateescape")
            entries[name] = (body[pos:space], body[nul + 1 : nul + 1 + SHA_LEN].hex())
            pos = nul + 1 + SHA_LEN
        return entries

    def files(self, tree: str, prefix: str = "") -> Iterator[str]:
        for name, (mode, sha) in self.tree(tree).items():
            if mode == TREE_MODE:
                yield from self.files(sha, f"{prefix}{name}/")
            else:
                yield f"{prefix}{name}"

    def changed_paths(self, old: str | None, new: str | None, prefix: str = "") -> set[str]:
        """Every file path that differs between two trees: added, removed or changed."""
        if old == new:
            return set()
        if old is None or new is None:
            return set(self.files(cast("str", old or new), prefix))
        before, after = self.tree(old), self.tree(new)
        changed: set[str] = set()
        for name in before.keys() | after.keys():
            a, b = before.get(name), after.get(name)
            if a == b:
                continue
            a_tree = a[1] if a is not None and a[0] == TREE_MODE else None
            b_tree = b[1] if b is not None and b[0] == TREE_MODE else None
            if a_tree is not None or b_tree is not None:
                changed |= self.changed_paths(a_tree, b_tree, f"{prefix}{name}/")
            if (a is not None and a_tree is None) or (b is not None and b_tree is None):
                changed.add(f"{prefix}{name}")  # a file, or a file replaced by a directory
        return changed

    def files_at(self, commit: str, directory: str) -> Iterator[str]:
        """The names of the files directly in a directory of a commit; none if it is absent."""
        tree = self.commit(commit).tree
        for part in directory.split("/"):
            entry = self.tree(tree).get(part)
            if entry is None or entry[0] != TREE_MODE:
                return
            tree = entry[1]
        yield from (name for name, (mode, _) in self.tree(tree).items() if mode != TREE_MODE)

    def file_at(self, commit: str, path: str) -> bytes:
        tree = self.commit(commit).tree
        *dirs, name = path.split("/")
        for part in dirs:
            entry = self.tree(tree).get(part)
            if entry is None or entry[0] != TREE_MODE:
                raise RepoError(f"{path} is not in {commit[:7]}")
            tree = entry[1]
        entry = self.tree(tree).get(name)
        if entry is None or entry[0] == TREE_MODE:
            raise RepoError(f"{path} is not in {commit[:7]}")
        kind, body = self.read_object(entry[1])
        if kind != "blob":
            raise RepoError(f"{path} in {commit[:7]} is not a file")
        return body


def exercise_paths(repo: Repo, base: str) -> dict[str, frozenset[str]]:
    """Each exercise's paths, from security/exercises.toml in the base commit."""
    try:
        data: dict[str, object] = tomllib.loads(repo.file_at(base, EXERCISES).decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RepoError(f"{EXERCISES} in {base[:7]}: {exc}") from exc
    paths: dict[str, frozenset[str]] = {}
    for exercise, entry in data.items():
        listed = cast("dict[str, object]", entry).get("paths") if isinstance(entry, dict) else None
        items = cast("list[object]", listed) if isinstance(listed, list) else None
        if items is None or not all(isinstance(p, str) for p in items):
            raise RepoError(f"{EXERCISES}: [{exercise}] needs paths = [<strings>]")
        paths[exercise] = frozenset(cast("list[str]", items))
    return paths


def check_fix(
    repo: Repo, base: str, exercise: str, sha: str, paths: dict[str, frozenset[str]]
) -> list[str]:
    """Why the fix commit at sha breaks the rules; empty when it keeps them."""
    if exercise not in paths:
        return [f"{exercise} has no entry in {EXERCISES}"]
    commit = repo.commit(sha)
    problems: list[str] = []
    if commit.parents != [base]:
        shown = ", ".join(p[:7] for p in commit.parents) or "none"
        problems.append(f"is not one commit on {base[:7]} (its parents: {shown})")
    if not commit.signed:
        problems.append("the commit is not signed")
    outside = sorted(repo.changed_paths(repo.commit(base).tree, commit.tree) - paths[exercise])
    if outside:
        problems.append(f"changes paths not listed for {exercise}: {', '.join(outside)}")
    return problems


def check_branches(repo: Repo, base_rev: str) -> int:
    base = repo.resolve(base_rev)
    paths = exercise_paths(repo, base)
    branches = repo.refs(FIX_BRANCH_PREFIX)
    if not branches:
        LOG.error("no fix/* branches")
        return EXIT_FAILED
    failed = 0
    for ref, sha in branches.items():
        name = ref.removeprefix("refs/heads/")
        exercise = name.removeprefix("fix/")
        if EXERCISE_ID.fullmatch(exercise):
            problems = check_fix(repo, base, exercise, repo.peel(sha), paths)
        else:
            problems = [f"{exercise!r} is not an exercise ID"]
        if problems:
            failed += 1
            LOG.error("FAIL %s %s: %s", name, sha[:7], "; ".join(problems))
        else:
            LOG.info("ok   %s %s: one signed commit on %s, in its paths", name, sha[:7], base[:7])
    passed = len(branches) - failed
    LOG.info("%d of %d fix branches pass (base %s, %s)", passed, len(branches), base_rev, base[:7])
    return EXIT_FAILED if failed else EXIT_OK


def first_parents(repo: Repo, head: str) -> set[str]:
    """head and every commit on its first-parent history: main's own line, not the side
    branches merged into it."""
    line: set[str] = set()
    sha: str | None = head
    while sha is not None and sha not in line:
        line.add(sha)
        parents = repo.commit(sha).parents
        sha = parents[0] if parents else None
    return line


def tag_problems(
    repo: Repo, main_line: set[str], name: str, sha: str | None, exercises: set[str]
) -> list[str]:
    """Why the tag fix-<id> at sha breaks the rules; empty when it keeps them. The tag's
    commit is checked against its own parent, which must be on main's first-parent history:
    a fix stays valid while main moves on."""
    exercise = name.removeprefix("fix-")
    if exercise not in exercises:
        return [f"{exercise!r} has no entry in {EXERCISES}"]
    if sha is None:
        return ["no such tag"]
    if repo.read_object(sha)[0] != "tag":
        return ["is a lightweight tag, not an annotated (signed) one"]
    tag = repo.tag(sha)
    problems: list[str] = []
    if tag.name != name:
        problems.append(f"the tag object is named {tag.name!r}")
    if not tag.signed:
        problems.append("the tag is not signed")
    if tag.target_type != "commit":
        return [*problems, f"tags a {tag.target_type}, not a commit"]
    parents = repo.commit(tag.target).parents
    if len(parents) != 1:
        shown = ", ".join(p[:7] for p in parents) or "none"
        return [*problems, f"is not one commit (its parents: {shown})"]
    parent = parents[0]
    if parent not in main_line:
        problems.append(f"its parent {parent[:7]} is not on main's first-parent history")
    # The paths are read from the parent, so a fix cannot widen its own entry.
    return problems + check_fix(repo, parent, exercise, tag.target, exercise_paths(repo, parent))


def check_tags(repo: Repo, base_rev: str) -> int:
    """Every exercise's annotated, signed tag fix-<id>: one signed commit on a commit of
    the base's first-parent history, changing only that exercise's paths."""
    base = repo.resolve(base_rev)
    exercises = set(exercise_paths(repo, base))
    main_line = first_parents(repo, base)
    tags = {r: v for r, v in repo.refs("refs/tags/").items() if r.startswith(FIX_TAG_PREFIX)}
    names = [f"fix-{exercise}" for exercise in exercise_paths(repo, base)]
    names += [
        ref.removeprefix("refs/tags/")
        for ref in tags
        if ref.removeprefix(FIX_TAG_PREFIX) not in exercises
    ]
    failed = 0
    for name in names:
        sha = tags.get(f"refs/tags/{name}")
        problems = tag_problems(repo, main_line, name, sha, exercises)
        if problems:
            failed += 1
            LOG.error("FAIL %s: %s", name, "; ".join(problems))
        else:
            parent = repo.commit(repo.peel(cast("str", sha))).parents[0]
            LOG.info("ok   %s: signed tag, one signed commit on %s, in its paths", name, parent[:7])
    passed = len(names) - failed
    LOG.info("%d of %d fix tags pass (main %s, %s)", passed, len(names), base_rev, base[:7])
    return EXIT_FAILED if failed else EXIT_OK


def check_fixed(repo: Repo, base_rev: str, fixed_rev: str = FIXED_BRANCH) -> int:
    """The branch with every fix applied: on the base, with no expected findings left."""
    base = repo.resolve(base_rev)
    fixed = repo.resolve(fixed_rev)
    problems: list[str] = []
    if not repo.descends_from(fixed, base):
        problems.append(f"does not descend from {base_rev} ({base[:7]})")
    expected = set(repo.files_at(fixed, EXPECTED_DIR))
    left = sorted(
        f"{EXPECTED_DIR}/{f}"
        for f in expected
        if f.endswith(".json") and EXERCISE_ID.fullmatch(f.removesuffix(".json"))
    )
    if left:
        problems.append(f"still expects planted findings: {', '.join(left)}")
    if problems:
        LOG.error("FAIL %s %s: %s", fixed_rev, fixed[:7], "; ".join(problems))
        return EXIT_FAILED
    LOG.info(
        "ok   %s %s: descends from %s (%s), no expected findings",
        fixed_rev,
        fixed[:7],
        base_rev,
        base[:7],
    )
    return EXIT_OK


USAGE = (
    "usage: python3 scripts/check_fix_tags.py {--branches|--tags|--fixed} [--base REF] [--repo DIR]"
)


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    parser = argparse.ArgumentParser(prog="check_fix_tags.py", exit_on_error=False)
    parser.add_argument("--branches", action="store_true", help="check every fix/<id> branch")
    parser.add_argument("--tags", action="store_true", help="check every fix-<id> tag")
    parser.add_argument("--fixed", action="store_true", help="check the fixed branch")
    parser.add_argument(
        "--base",
        help="the vulnerable lab's head, a ref or SHA (default: feat/lab-build for"
        " --branches, main otherwise)",
    )
    parser.add_argument("--repo", type=Path, default=Path(), help="the repository's work tree")
    try:
        args, unknown = parser.parse_known_args(argv[1:])
    except argparse.ArgumentError as exc:
        LOG.error("%s", exc)
        return EXIT_USAGE
    modes = [args.branches, args.tags, args.fixed]
    if unknown or modes.count(True) != 1:
        LOG.error("%s", USAGE)
        return EXIT_USAGE
    try:
        repo = Repo.open(args.repo)
        if args.branches:
            return check_branches(repo, args.base or "feat/lab-build")
        if args.tags:
            return check_tags(repo, args.base or "main")
        return check_fixed(repo, args.base or "main")
    except (RepoError, OSError, zlib.error, ValueError, IndexError) as exc:
        LOG.error("cannot read the repository: %s", exc)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
