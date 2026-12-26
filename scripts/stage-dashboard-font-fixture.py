#!/usr/bin/env python3
"""Stage already supplied, exact dashboard fonts in a disposable --root.

No network, no generation, no host/production writes. The component and any
corresponding-source obligations are obtained/handled separately; see docs.
"""
import argparse
import hashlib
import os
import stat
from pathlib import Path

DEST = 'usr/local/share/onyx-panel/fonts'
PINS = {
    'dashboard-sans-normal.woff2': (53512, '43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8'),
    'dashboard-sans-semibold.woff2': (53264, 'd54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345'),
}
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILEFLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

def require_dir(fd):
    s = os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022:
        raise ValueError('fixture directory must be owned by current user and not group/other writable')

def read_pinned(fd, name, size, digest, owner=None):
    child = os.open(name, FILEFLAGS, dir_fd=fd)
    try:
        before = os.fstat(child)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size != size:
            raise ValueError('invalid font component file')
        if owner is not None and (before.st_uid != owner or before.st_mode & 0o022):
            raise ValueError('unsafe staged font permissions')
        buf = bytearray()
        while len(buf) <= size:
            b = os.read(child, size + 1 - len(buf))
            if not b:
                break
            buf.extend(b)
        after = os.fstat(child)
        if (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_nlink, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_nlink, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('font component changed during read')
        if len(buf) != size or hashlib.sha256(buf).hexdigest() != digest:
            raise ValueError('font component digest does not match approved bytes')
        return bytes(buf)
    finally:
        os.close(child)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_dir', type=Path, help='lawfully supplied component directory, not downloaded by this script')
    parser.add_argument('fixture_root', type=Path, help='existing absolute disposable root (never /)')
    args = parser.parse_args()
    root = args.fixture_root
    if not root.is_absolute() or str(root) == '/' or root.resolve(strict=True) != root:
        raise SystemExit('refusing noncanonical or non-isolated fixture root')
    # Refuse known live system roots and require a child of a temporary
    # directory; the fixture operator chooses the exact disposable root.
    approved = (Path('/tmp'), Path('/var/tmp'))
    if not any(base in root.parents for base in approved):
        raise SystemExit('fixture staging requires existing child of /tmp or /var/tmp')
    source = args.source_dir.absolute()
    if source.resolve(strict=True) != source:
        raise SystemExit('refusing symbolic component directory')
    sfd = os.open(source, DIRFLAGS)
    try:
        supplied = {n: read_pinned(sfd, n, size, digest) for n,(size,digest) in PINS.items()}
    finally:
        os.close(sfd)
    fd = os.open(root, DIRFLAGS)
    try:
        require_dir(fd)
        for part in DEST.split('/'):
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            require_dir(fd)
        # Never overwrite: an existing correct immutable component is an
        # idempotent success, anything else is a fail-closed fixture error.
        for n,b in supplied.items():
            size,digest = PINS[n]
            try:
                read_pinned(fd,n,size,digest,os.geteuid())
                continue
            except FileNotFoundError:
                pass
            child = os.open(n, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,0o600,dir_fd=fd)
            try:
                with os.fdopen(child,'wb',closefd=False) as out:
                    out.write(b)
                    out.flush()
                    os.fsync(child)
            finally:
                os.close(child)
            read_pinned(fd,n,size,digest,os.geteuid())
        os.fsync(fd)
    finally:
        os.close(fd)
    print('Verified dashboard font component staged for isolated fixture')

if __name__ == '__main__':
    main()
