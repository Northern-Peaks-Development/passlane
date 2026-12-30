#!/usr/bin/env python3
"""Fail when Cargo.lock holds a version that crates.io has yanked.

    tests/yanked/check.py              # the workspace's Cargo.lock
    tests/yanked/check.py <Cargo.lock> # another lock file
    tests/yanked/check.py --selftest   # the script's own tests, no network

A yanked version stays downloadable for a lock file that already names
it, so `cargo build --locked` says nothing. Its author took it back
(a bug, a mistake in the release), and cargo picks it for no new lock
file: a release should not be built from one. CI runs this on every pull
request and every push to master.

For every crates.io package of the lock file, the version's record is
read from the crates.io index (https://index.crates.io, the index cargo
itself reads; one request per crate name, nothing but the name is sent).
Packages from a path or from git are not on crates.io and are skipped.

Exit 0: no yanked version. Exit 1: at least one, each named with the
command that moves it. Exit 2: the check could not be made (the lock
file does not parse, the index could not be read for a crate, a locked
version is not in the index).

The fix is `cargo update -p <name>@<version>` for each, which moves the
crate to the newest version its dependents accept; then the gate.
"""

import concurrent.futures
import json
import os
import re
import sys
import urllib.error
import urllib.request

INDEX = "https://index.crates.io"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def locked_packages(text):
    """The (name, version) pairs of a lock file's crates.io packages."""
    packages = set()
    for block in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
        fields = dict(re.findall(r'(?m)^(name|version|source) = "([^"]*)"\s*$', block))
        if "name" not in fields or "version" not in fields:
            raise ValueError("a [[package]] entry without a name or a version")
        if fields.get("source") == CRATES_IO:
            packages.add((fields["name"], fields["version"]))
    return sorted(packages)


def index_path(name):
    """Where the index keeps a crate's records (cargo's sparse layout)."""
    name = name.lower()
    if len(name) == 1:
        return f"1/{name}"
    if len(name) == 2:
        return f"2/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def yanked_versions(index_text):
    """version -> yanked, from a crate's index file (one JSON record a line)."""
    versions = {}
    for line in index_text.splitlines():
        if line.strip():
            record = json.loads(line)
            versions[record["vers"]] = bool(record.get("yanked", False))
    return versions


def fetch(name):
    request = urllib.request.Request(
        f"{INDEX}/{index_path(name)}", headers={"User-Agent": "yanked-version-check"}
    )
    last = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last = error
    raise last


def check(packages, fetch_index=fetch):
    """(yanked, unknown): the yanked (name, version) pairs, and the pairs
    that could not be judged, each with its reason."""
    names = sorted({name for name, _ in packages})
    records, failures = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(fetch_index, name): name for name in names}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                records[name] = yanked_versions(future.result())
            except Exception as error:  # reported per crate, never swallowed
                failures[name] = str(error) or type(error).__name__
    yanked, unknown = [], []
    for name, version in packages:
        if name in failures:
            unknown.append((name, version, f"the index could not be read: {failures[name]}"))
        elif version not in records[name]:
            unknown.append((name, version, "the index has no such version"))
        elif records[name][version]:
            yanked.append((name, version))
    return yanked, unknown


def selftest():
    lock = """version = 4

[[package]]
name = "mine"
version = "1.0.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "serde"
version = "0.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "fork"
version = "0.1.0"
source = "git+https://example.invalid/fork#abc"

[[package]]
name = "gone"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "offline"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    packages = locked_packages(lock)
    assert packages == [
        ("gone", "2.0.0"),
        ("offline", "3.0.0"),
        ("serde", "0.9.0"),
        ("serde", "1.0.229"),
    ], packages

    assert index_path("a") == "1/a"
    assert index_path("cc") == "2/cc"
    assert index_path("Syn") == "3/s/syn"
    assert index_path("serde_derive") == "se/rd/serde_derive"

    def index(name):
        if name == "offline":
            raise OSError("no route")
        return {
            "serde": '{"vers":"0.9.0","yanked":false}\n{"vers":"1.0.229","yanked":true}\n',
            "gone": '{"vers":"1.0.0","yanked":false}\n',
        }[name]

    yanked, unknown = check(packages, index)
    assert yanked == [("serde", "1.0.229")], yanked
    assert unknown == [
        ("gone", "2.0.0", "the index has no such version"),
        ("offline", "3.0.0", "the index could not be read: no route"),
    ], unknown

    # Nothing yanked, nothing unknown.
    assert check([("serde", "0.9.0")], index) == ([], [])

    try:
        locked_packages('[[package]]\nname = "nameless-version"\n')
    except ValueError:
        pass
    else:
        raise AssertionError("an entry without a version was accepted")
    print("yanked check selftest: ok")


def main(argv):
    if argv[1:] == ["--selftest"]:
        selftest()
        return 0
    if len(argv) > 2 or (len(argv) == 2 and argv[1].startswith("-")):
        print("usage: tests/yanked/check.py [<Cargo.lock> | --selftest]", file=sys.stderr)
        return 2
    path = argv[1] if len(argv) == 2 else os.path.join(ROOT, "Cargo.lock")
    try:
        with open(path, encoding="utf-8") as lock:
            packages = locked_packages(lock.read())
    except (OSError, ValueError) as error:
        print(f"error: {path} could not be read as a lock file: {error}", file=sys.stderr)
        return 2
    if not packages:
        print(f"error: {path} names no crates.io package", file=sys.stderr)
        return 2

    yanked, unknown = check(packages)
    for name, version in yanked:
        print(f"yanked: {name} {version}   (cargo update -p {name}@{version})")
    for name, version, reason in unknown:
        print(f"not checked: {name} {version}: {reason}", file=sys.stderr)
    if yanked:
        print(f"{len(yanked)} yanked version(s) in {path}.")
        return 1
    if unknown:
        print(f"error: {len(unknown)} version(s) could not be checked", file=sys.stderr)
        return 2
    print(f"No yanked version among the {len(packages)} crates.io packages of {path}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
