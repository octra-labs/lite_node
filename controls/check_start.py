# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from hashlib import sha256
from pathlib import Path
import stat
import sys

SCRIPTS = ("start.sh", "run.sh", "stop.sh", "stat.sh", "check_start.py")
READERS = ("mainnet_start.py", "validator_common.py", "join_network.py", "join_health.py")

def check(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("installation owner, mode or type differs")
    if stat.S_ISREG(info.st_mode) and (info.st_nlink != 1 or not 0 < info.st_size <= 1024 * 1024):
        raise ValueError("installation file differs")

def listing(root):
    for parent in (*root.parents, root):
        check(parent, stat.S_ISDIR)
    controls = root / "controls"
    names = {controls / name for name in SCRIPTS} | {controls / "lib" / name for name in READERS}
    book = controls / "systemd/start.sha256"
    folders = {
        root: {controls},
        controls: {controls / name for name in (*SCRIPTS, "lib", "systemd")},
        controls / "lib": {controls / "lib" / name for name in READERS},
        controls / "systemd": {book}
    }
    for folder, wanted in folders.items():
        check(folder, stat.S_ISDIR)
        if set(folder.iterdir()) != wanted:
            raise ValueError("installation contents differ")
    for file in names | {book}:
        check(file, stat.S_ISREG)
    raw = "".join(sha256(file.read_bytes()).hexdigest() + "  " + file.relative_to(root).as_posix() + "\n"
        for file in sorted(names))
    if raw.encode("ascii") != book.read_bytes():
        raise ValueError("installation inventory differs")

if __name__ == "__main__":
    try:
        listing(Path("/opt/octra/start"))
    except (ValueError, OSError) as error:
        print("status = refused reason =", type(error).__name__, file = sys.stderr)
        sys.exit(78)