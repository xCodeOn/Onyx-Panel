#!/usr/bin/env python3
"""Deterministic, local source-only package. Never install, sign or publish."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TOP_FILES = {
    "LICENSE", "README.md", "README.en.md", "README-RU.md", "go.mod", "go.sum",
    "onyx-panel-graphite.svg", "onyx-panel-white.svg", "install.sh",
}
TOP_DIRS = {"cmd", "docs", "internal", "scripts", "test", "vendor"}
EXCLUDED_DIRS = {".git", ".svn", ".hg", ".cache", "__pycache__", ".pytest_cache", "qa", "node_modules", "coverage", "build", "dist", "bin", ".onyx-system-runtime", ".onyx-fixture"}
# `vendor/.../binpb` is an intentional protobuf source fixture; no host DB,
# downloaded archives, keys, compiled executables or runtime logs are source.
EXCLUDED_SUFFIXES = {".pem", ".key", ".pfx", ".p12", ".tar", ".tgz", ".gz", ".zip", ".log", ".sqlite", ".db", ".exe", ".dll", ".so", ".dylib", ".o", ".pyc", ".test", ".bin"}
PRIVATE_NAMES = {".env", "session.key", "api.key", "users.json", "data.json", "config.local.json", "manifest.sig", "qualification.sig", "release.key", "qualification.key", "credentials.json"}
SECRET_PATTERNS = {
    "github-access-token": rb"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})",
    "pem-private-key-data": rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40,}",
    "aws-access-key": rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}",
    "telegram-bot-token": rb"(?<![0-9])\d{7,12}:[A-Za-z0-9_-]{33,40}(?![A-Za-z0-9_-])",
    "openai-api-key": rb"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,100}",
    "credential-url": rb"https?://[^/\s\"'<>@:]{1,120}:[^/\s\"'<>@]{6,120}@",
}
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 96 * 1024 * 1024
PREFIX = "Onyx-Panel-4.0.0-candidate-Source"
EPOCH = (1980, 1, 1, 0, 0, 0)


def clean_rel(rel: str) -> None:
    parts = PurePosixPath(rel).parts
    if not parts or rel.startswith("/") or any(p in {"", ".", ".."} for p in parts) or "\\" in rel or any(ord(c) < 32 for c in rel):
        raise ValueError(f"unsafe archive relative path: {rel!r}")


def read_regular(path: Path, rel: str) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > MAX_FILE or before.st_mode & 0o7022:
        raise ValueError(f"unsafe source file metadata: {rel}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_size, opened.st_mtime_ns) != (before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns):
            raise ValueError(f"source changed before read: {rel}")
        data = f.read(MAX_FILE + 1)
        after = os.fstat(f.fileno())
    if len(data) != before.st_size or (after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns) != (before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns):
        raise ValueError(f"source changed during read: {rel}")
    if data.startswith(b"\x7fELF") or data[:4] in (b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        raise ValueError(f"compiled native binary in source: {rel}")
    for kind, pattern in SECRET_PATTERNS.items():
        if re.search(pattern, data):
            raise ValueError(f"possible {kind} in source file: {rel}")
    return data


def collect() -> tuple[list[tuple[str, int, bytes]], list[str]]:
    entries: list[tuple[str, int, bytes]] = []
    excluded: list[str] = []
    root_mode = ROOT.lstat().st_mode
    if not stat.S_ISDIR(root_mode):
        raise ValueError("source root is not a directory")
    for name in sorted(p.name for p in ROOT.iterdir()):
        if name not in TOP_FILES and name not in TOP_DIRS:
            excluded.append(name)
    for name in sorted(TOP_FILES):
        path = ROOT / name
        entries.append((name, 0o755 if name == "install.sh" else 0o644, read_regular(path, name)))
    for name in sorted(TOP_DIRS):
        base = ROOT / name
        if not stat.S_ISDIR(base.lstat().st_mode):
            raise ValueError(f"unsafe source directory: {name}")
        for folder, dirs, files in os.walk(base, followlinks=False):
            folder = Path(folder)
            if not stat.S_ISDIR(folder.lstat().st_mode) or folder.lstat().st_mode & 0o7022:
                raise ValueError(f"unsafe source directory: {folder.relative_to(ROOT)}")
            for d in sorted(dirs):
                path = folder / d
                rel = path.relative_to(ROOT).as_posix()
                if d in EXCLUDED_DIRS or d.startswith(".onyx-"):
                    dirs.remove(d)
                    excluded.append(rel)
                elif not stat.S_ISDIR(path.lstat().st_mode):
                    raise ValueError(f"source directory symlink/special file: {rel}")
            dirs.sort()
            for file in sorted(files):
                path = folder / file
                rel = path.relative_to(ROOT).as_posix()
                clean_rel(rel)
                if file in PRIVATE_NAMES or file.startswith((".env.", ".onyx-")) or path.suffix.lower() in EXCLUDED_SUFFIXES:
                    excluded.append(rel)
                    continue
                mode = 0o755 if (rel.startswith("scripts/") and path.suffix in {".sh", ".py"}) else 0o644
                entries.append((rel, mode, read_regular(path, rel)))
    entries.sort(key=lambda item: item[0])
    if len(entries) != len({rel for rel, _, _ in entries}) or sum(len(data) for _, _, data in entries) > MAX_TOTAL:
        raise ValueError("duplicate or oversized source payload")
    # Keep explicit native build, test, vendor and visual artifacts. A hollow
    # archive cannot pass by omitting the actual implementation or branding.
    required = {"cmd/onyx-panel/main.go", "cmd/onyx-updater/main.go", "cmd/onyx-helper/main.go", "scripts/install.sh", "scripts/package-source.py", "vendor/modules.txt", "test/contract/baseline-manifest.json", "docs/screenshots/dashboard.png", "docs/screenshots/login.png", "vendor/google.golang.org/grpc/LICENSE", "vendor/google.golang.org/grpc/NOTICE.txt"}
    present = {rel for rel, _, _ in entries}
    if not required <= present:
        raise ValueError("source package is missing required source/metadata")
    return entries, sorted(excluded)


def summarize(entries: list[tuple[str, int, bytes]], excluded: list[str]) -> dict:
    h = hashlib.sha256()
    for rel, mode, data in entries:
        h.update(f"{mode:04o}\0{rel}\0{len(data)}\0{hashlib.sha256(data).hexdigest()}\n".encode())
    return {"candidate": PREFIX, "files": len(entries), "uncompressed_bytes": sum(len(data) for _, _, data in entries), "source_tree_sha256": h.hexdigest(), "excluded_paths": excluded, "production_qualified": False}


def package(entries: list[tuple[str, int, bytes]], output: Path) -> str:
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent or output.parent == ROOT or ROOT in output.parent.parents or output.exists() or output.is_symlink() or output.suffix != ".zip":
        raise ValueError("output must be a new absolute ZIP in a real directory outside source tree")
    fd, temp = tempfile.mkstemp(prefix=".onyx-source-", suffix=".zip", dir=output.parent)
    temp = Path(temp)
    try:
        with os.fdopen(fd, "wb") as raw:
            with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=True) as archive:
                for rel, mode, data in entries:
                    info = zipfile.ZipInfo(PREFIX + "/" + rel, date_time=EPOCH)
                    info.create_system = 3  # deterministic Unix permission bits
                    info.external_attr = (stat.S_IFREG | mode) << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
            raw.flush()
            os.fsync(raw.fileno())
        with zipfile.ZipFile(temp) as archive:
            if archive.testzip() is not None or len(archive.infolist()) != len(entries):
                raise ValueError("source ZIP integrity failure")
            for info, (rel, mode, data) in zip(archive.infolist(), entries):
                if (info.filename != PREFIX + "/" + rel or (info.external_attr >> 16) != (stat.S_IFREG | mode) or archive.read(info) != data):
                    raise ValueError("source ZIP file or mode mismatch")
        # Atomic no-overwrite publication; this is a local file only.
        os.link(temp, output, follow_symlinks=False)
        temp.unlink()
        parent_fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        h = hashlib.sha256()
        with output.open("rb") as raw:
            for chunk in iter(lambda: raw.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    finally:
        temp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--audit", action="store_true", help="read-only source audit and deterministic manifest hash")
    action.add_argument("--output", type=Path, help="write new ZIP outside source tree; no network/publish")
    args = parser.parse_args()
    try:
        entries, excluded = collect()
        summary = summarize(entries, excluded)
        if args.output is not None:
            summary["zip_sha256"] = package(entries, args.output)
            summary["zip_bytes"] = args.output.stat().st_size
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"Source package aborted: {exc}\n")


if __name__ == "__main__":
    main()
