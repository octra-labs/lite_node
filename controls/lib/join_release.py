# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import join_install
import validator_config as config
from join_layout import IMAGES
from join_network import network, routes
from mainnet_start import directory, load_file, require
from validator_common import ValidatorError
from validator_exit import sync_directory

BUILD = Path(__file__).resolve().parents[2] / "_build/default/bin"
IMAGE = "proof_points.img"

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def inventory(folder):
    directory(folder)
    entries = {name: load_file(folder / name, binary = True) for name in IMAGES.values()}
    require(len(set(entries.values())) == len(entries), "duplicate program")
    config.check_point_file(folder)
    entries[IMAGE] = config.POINT_FILE_SHA256
    return "".join(entries[name] + " " + name + "\n" for name in sorted(entries)).encode("ascii")

def copy(source, path):
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream, path.open("xb") as out:
        shutil.copyfileobj(stream, out, length = 1024 * 1024)
        out.flush()
        os.fchmod(out.fileno(), 0o644 if path.name == IMAGE else 0o755)
        os.fsync(out.fileno())

def prepare(folder, build, before, raw):
    programs = folder / "bin"
    folder.mkdir(mode = 0o700)
    programs.mkdir(mode = 0o755)
    for name in [*IMAGES.values(), IMAGE]:
        copy(build / name, programs / name)
    require(inventory(programs) == before, "copied programs differ")
    path = folder / "network.env"
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(load_file(path) == raw, "copied network differs")
    sync_directory(programs)
    sync_directory(folder)

def place(build, pin, root, net, expected):
    directory(root.parent)
    require(root.is_absolute() and root.resolve() == root and not os.path.lexists(root)
        and "_build" not in root.parts and root not in build.parents, "new release directory required")
    raw = join_install.read(net, 256 * 1024)
    values, _ = network(raw, expected)
    routes(values)
    before = inventory(build)
    require(digest(before) == pin, "build inventory differs")
    with TemporaryDirectory(dir = root.parent, prefix = ".programs-") as name:
        directory_path = Path(name)
        folder = directory_path / "release"
        prepare(folder, build, before, raw)
        join_install.exclusive(folder, root)
        sync_directory(directory_path)
        sync_directory(root.parent)
    require(inventory(root / "bin") == before and load_file(root / "network.env") == raw,
        "installed files differ")

def main():
    parser = argparse.ArgumentParser(allow_abbrev = False)
    commands = parser.add_subparsers(dest = "action", required = True)
    commands.add_parser("list", allow_abbrev = False)
    create = commands.add_parser("place", allow_abbrev = False)
    create.add_argument("--inventory-sha", required = True)
    create.add_argument("--root", required = True, type = Path)
    create.add_argument("--network", required = True, type = Path)
    create.add_argument("--network-sha", required = True)
    args = parser.parse_args()
    require(os.geteuid() != 0, "run as operator")
    if args.action == "list":
        listing = inventory(BUILD)
        for line in listing.decode("ascii").splitlines():
            pin, name = line.split(" ")
            print("file =", name, "sha256 =", pin)
        print("inventory_sha256 =", digest(listing))
    else:
        place(BUILD, args.inventory_sha, args.root, args.network, args.network_sha)
        print("status = copied inventory_sha256 =", args.inventory_sha)

if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, ValidatorError) as error:
        print("status = refused reason =", error, file = sys.stderr)
        raise SystemExit(1)