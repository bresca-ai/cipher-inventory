"""Bounded local traversal. Never import, execute or modify the selected files."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
from importlib.resources import files
import itertools
import os
from pathlib import Path
import stat
import tokenize
import warnings

from . import __version__
from .rules import config_matches, file_context, python_matches


MAX_FILE = 256 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_FILES = 4000
MAX_ENTRIES = 40000
MAX_FINDINGS = 2500
MAX_DEPTH = 32
SKIP_DIRS = {"__pycache__", "node_modules", "vendor", "target", "dist", "build", "venv", "site-packages"}
PARTIAL = {"unreadable", "invalid_python", "unsupported_encoding", "size_limit", "budget", "depth_limit", "changed"}


class InvalidSelection(ValueError):
    """Report only a fixed diagnostic independent of names or file contents."""


class BudgetReached(Exception):
    pass


@contextmanager
def opened(name, flags, parent=None):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def selected_parent(path):
    # Resolve each parent under its existing descriptor. A swapped symlink cannot
    # redirect a later operation outside the selected tree.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def supported(name):
    return name.endswith((".py", ".conf"))


def ignored(name):
    return name.startswith(".") or name in SKIP_DIRS


def displayed_path(relative, redact):
    if redact:
        digest = hashlib.sha256(os.fsencode(relative)).hexdigest()[:16]
        return "file-" + digest
    return relative


class Inventory:
    def __init__(self, redact):
        self.redact = redact
        self.entries = 0
        self.eligible = 0
        self.bytes_read = 0
        self.scanned = 0
        self.skipped = Counter()
        self.findings = []

    def file(self, parent, name, relative):
        if not supported(name):
            self.skipped["unsupported_type"] += 1
            return
        if self.eligible >= MAX_FILES:
            raise BudgetReached
        self.eligible += 1
        with opened(name, os.O_RDONLY, parent) as fd:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                self.skipped["nonregular_or_linked"] += 1
                return
            if info.st_size > MAX_FILE:
                self.skipped["size_limit"] += 1
                return
            if self.bytes_read + info.st_size > MAX_BYTES:
                raise BudgetReached
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(info.st_size + 1)
            self.bytes_read += len(data)
            end = os.fstat(fd)
            if len(data) != info.st_size or end.st_mtime_ns != info.st_mtime_ns or end.st_nlink != 1:
                self.skipped["changed"] += 1
                return
        self.inspect(relative, data)

    def inspect(self, relative, data):
        try:
            content = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            self.skipped["unsupported_encoding"] += 1
            return
        if "\x00" in content:
            self.skipped["unsupported_encoding"] += 1
            return
        try:
            # CPython may otherwise print source fragments in a SyntaxWarning.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                matches = python_matches(content) if relative.endswith(".py") else config_matches(content)
        except (SyntaxError, ValueError, tokenize.TokenError, RecursionError, OverflowError):
            self.skipped["invalid_python"] += 1
            return
        self.scanned += 1
        context = file_context(relative, content)
        for match in matches:
            if len(self.findings) >= MAX_FINDINGS:
                raise BudgetReached
            row = asdict(match)
            row.update(path=displayed_path(relative, self.redact), context=context)
            if context in {"generated", "test"}:
                row["recommendation"] = ("Trace the generator and its consumers before assigning production impact. " if context == "generated"
                                         else "Check whether production imports this fixture or test helper. ") + row["recommendation"]
            self.findings.append(row)

    def visit(self, parent, name, relative, depth):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if depth > MAX_DEPTH:
                self.skipped["depth_limit"] += 1
                return
            with opened(name, os.O_RDONLY | os.O_DIRECTORY, parent) as fd:
                self.directory(fd, relative, depth)
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            self.file(parent, name, relative)
        else:
            self.skipped["nonregular_or_linked"] += 1

    def directory(self, fd, relative, depth):
        # Bound the list before sorting. On overflow leave the entire directory
        # unscanned instead of choosing a filesystem-order-dependent subset.
        remaining = MAX_ENTRIES - self.entries
        with os.scandir(fd) as entries:
            names = [entry.name for entry in itertools.islice(entries, remaining + 1)]
        if len(names) > remaining:
            raise BudgetReached
        self.entries += len(names)
        for name in sorted(names):
            if ignored(name):
                continue
            path = f"{relative}/{name}" if relative else name
            try:
                self.visit(fd, name, path, depth + 1)
            except OSError:
                self.skipped["unreadable"] += 1

    def report(self):
        ordered = sorted(self.findings, key=lambda x: (x["path"], x["line"], x["rule_id"], x["algorithm"]))
        return {
            "schema_version": 1,
            "tool_version": __version__,
            "coverage": {"files_scanned": self.scanned, "files_considered": self.eligible,
                         "bytes_read": self.bytes_read, "skipped": dict(sorted(self.skipped.items())),
                         "partial": bool(PARTIAL.intersection(self.skipped))},
            "findings": ordered,
        }


def scan(selection, redact=False):
    if not all(hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise InvalidSelection("This release requires POSIX no-follow directory descriptors.")
    raw = Path(selection)
    if ".." in raw.parts:
        raise InvalidSelection("Select a direct path without parent traversal components.")
    path = Path(os.path.abspath(raw))
    inventory = Inventory(redact)
    try:
        with selected_parent(path) as parent:
            name = path.name or "."
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if path.name and ignored(name):
                raise InvalidSelection("The selected entry is hidden or excluded.")
            if stat.S_ISDIR(info.st_mode):
                with opened(name, os.O_RDONLY | os.O_DIRECTORY, parent) as fd:
                    inventory.directory(fd, "", 0)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and supported(name):
                inventory.file(parent, name, name)
            else:
                raise InvalidSelection("Select a directory or a single unlinked .py or .conf file.")
    except BudgetReached:
        inventory.skipped["budget"] += 1
    except OSError:
        raise InvalidSelection("The selected path is unavailable, inaccessible or contains a symlink.") from None
    return inventory.report()

def demo(redact=False):
    """Package managers may hardlink their own data. Read only the fixed demo resources."""
    root = files("bresca_cipher").joinpath("demo_data")
    inventory = Inventory(redact)
    for name in ("edge.conf", "generated/checksums.py", "manifest.py", "storage.py", "tokens.py"):
        data = root.joinpath(*name.split("/")).read_bytes()
        inventory.eligible += 1
        inventory.bytes_read += len(data)
        inventory.inspect(name, data)
    return inventory.report()
