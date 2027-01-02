#!/usr/bin/env python3
"""Provision Kitware CMake for the host without changing system settings."""
import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

VERSION = "4.5.2"
BASE = f"https://github.com/Kitware/CMake/releases/download/v{VERSION}"
# Kitware cmake-4.5.2-SHA-256.txt
SHA256 = {
    "windows-x86_64.zip": "146cb18047db605762c0ac1297fc52236d6d03ac0b866a40bbd680534d96d01d",
    "windows-arm64.zip": "696fd67ef8458fa2884e2f04062045d042be4cd6eff7340bb1103dda5cdeca81",
    "linux-x86_64.tar.gz": "0a00a79ae6bf9f829d9b88a9b1a770db7a5d6fc188cc18cdec698916ec9c257a",
    "linux-aarch64.tar.gz": "293b43e1be5c99147cdbe5eac3b217991df9da70657f45f04bf017d809faf553",
    "macos-universal.tar.gz": "55d0cc30ab949dfa074a84cce5b90b45554ed035e032cd6470bc8dae09e86778",
}
CACHE = Path(__file__).resolve().parents[1] / ".local" / "toolchains"


def host_asset():
    machine = platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if arm or machine in ("x86_64", "amd64"):
        if sys.platform == "win32":
            return "windows-arm64.zip" if arm else "windows-x86_64.zip"
        if sys.platform == "linux":
            return "linux-aarch64.tar.gz" if arm else "linux-x86_64.tar.gz"
        if sys.platform == "darwin":
            return "macos-universal.tar.gz"
    raise RuntimeError(f"Unsupported CMake host: {sys.platform} {machine}")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_cmake(cache=CACHE):
    """Return the absolute path to the pinned cmake executable."""
    asset = host_asset()
    filename = f"cmake-{VERSION}-{asset}"
    prefix = filename.removesuffix(".zip").removesuffix(".tar.gz")
    dest = Path(cache).resolve() / prefix
    binary = Path("bin") / ("cmake.exe" if sys.platform == "win32" else "cmake")
    if sys.platform == "darwin":
        binary = Path("CMake.app/Contents") / binary

    def identity(folder):
        cmake = folder / binary
        ctest = cmake.with_name("ctest" + cmake.suffix)
        return " ".join((SHA256[asset], sha256(cmake), sha256(ctest)))

    receipt = ".kitware-sha256"
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
            # An offline build may pre-seed the official archive alongside the installation.
            archive = dest.parent / filename
            if not archive.is_file():
                archive = Path(temp) / filename
                with urllib.request.urlopen(f"{BASE}/{filename}", timeout=90) as src, archive.open("wb") as out:
                    shutil.copyfileobj(src, out)
            if sha256(archive) != SHA256[asset]:
                raise RuntimeError(f"SHA-256 mismatch for {filename}")
            if filename.endswith(".zip"):
                with zipfile.ZipFile(archive) as bundle:
                    # The temporary staging path can exceed MAX_PATH even when
                    # the final installation fits. Keep long-path handling local.
                    target = str(Path(temp).resolve())
                    if target.startswith('\\\\'):
                        target = 'UNC' + target[1:]
                    bundle.extractall('\\\\?\\' + target)
            else:
                with tarfile.open(archive, "r:gz") as bundle:
                    bundle.extractall(temp, filter="data")
            staged = Path(temp) / prefix
            (staged / receipt).write_text(identity(staged), encoding="ascii")
            try:
                staged.rename(dest)
            except OSError:
                if not dest.is_dir():
                    raise
    exe = dest / binary
    if (dest / receipt).read_text(encoding="ascii") != identity(dest):
        raise RuntimeError(f"Invalid CMake installation at {dest}")
    output = subprocess.check_output([exe, "--version"], text=True, timeout=15)
    if output.splitlines()[0] != f"cmake version {VERSION}":
        raise RuntimeError(f"Unexpected CMake version at {exe}")
    return exe


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github-path", action="store_true", help="Add tools to later Actions steps")
    args = parser.parse_args()
    directory = ensure_cmake().parent
    if args.github_path:
        with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as f:
            print(directory, file=f)
    print(directory)
