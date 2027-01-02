"""Release package of the launcher and the sources that a session compiles on the user's computer.

  package.py build --build <Release build> --output <folder>    stage, verify and archive the package
  package.py verify <archive> --version <v> --commit <sha>      check a finished archive before it is published

A package holds the launcher with its Qt, the CLI, the runtime and translator sources, documents and licenses.
Compilers, Python and SDL2 are not inside: the launcher installs them at its first start (D52). Firmware, games,
keys, saves, captures and translations of commercial code never are. Nothing here publishes."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap_cmake  # noqa: E402
import compute_version  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PROJECT, PLATFORM, MACHINE = 'psvita-native', 'windows-x64', 0x8664  # the only distribution-qualified platform
SOURCES = ['src', 'include', 'scripts', 'tools', 'third_party', 'docs', 'deps.lock.json', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
           'README.md', 'README.pt-BR.md', 'CONTRIBUTING.md']
REQUIRED = [PROJECT + '.exe', 'Qt6Core.dll', 'plugins/platforms/qwindows.dll', 'msvcp140.dll', 'VERSION', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
            'README.md', 'scripts/session.py', 'scripts/toolchain.json', 'src/runtime.cpp', 'tools/aot.cpp',
            'licenses/Qt/SOURCES.txt', 'licenses/Qt/qtbase/LGPL-3.0-only.txt']
# User content and local state, by the names and formats it has in this project (.gitignore).
FORBIDDEN_PARTS = {'.local', '.git', 'content', 'firmware', 'keys', 'saves', 'captures', 'generated', '__pycache__'}
FORBIDDEN_SUFFIXES = {'.vpk', '.pkg', '.pup', '.self', '.suprx', '.skprx', '.sprx', '.prx', '.elf', '.velf', '.rif', '.bin', '.gxp',
                      '.gxt', '.at9', '.sfo', '.key', '.pem', '.dmp', '.log', '.obj', '.lib', '.pdb'}
ZIP_TIME = (2020, 1, 1, 0, 0, 0)  # ZIP has no time zone: a build time could lie in the user's future


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def git(*arguments):
    return subprocess.check_output(['git', '-C', str(ROOT), *arguments], text=True, encoding='utf-8')


def copy(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


# --- build ----------------------------------------------------------------------------------------

def launcher(build, output):
    cache = dict(re.findall(r'^([A-Za-z_0-9]+):[^=]*=(.*)$', (build / 'CMakeCache.txt').read_text(encoding='utf-8'), re.M))
    if cache.get('CMAKE_BUILD_TYPE') != 'Release' or not cache.get('Qt6_DIR'):
        raise ValueError('a Release build with the launcher is required')
    version = '.'.join(cache.get(f'CMAKE_CACHE_{part}_VERSION', '') for part in ('MAJOR', 'MINOR', 'PATCH'))
    if version != bootstrap_cmake.VERSION:
        raise ValueError(f'expected a launcher configured with CMake {bootstrap_cmake.VERSION}, found {version}')
    expected = json.loads((ROOT / 'deps.lock.json').read_text(encoding='utf-8'))['release']['qt']['version']
    if cache.get('PSVITA_NATIVE_LAUNCHER_QT_VERSION') != expected:
        raise ValueError(f'expected a launcher configured with Qt {expected} to match the packaged license sources')
    copy(build / 'launcher' / (PROJECT + '.exe'), output / (PROJECT + '.exe'))
    qt = Path(cache['Qt6_DIR']).parents[2]
    subprocess.run([str(qt / 'bin/windeployqt.exe'), '--release', '--no-translations', '--no-system-d3d-compiler', '--no-system-dxc-compiler',
                    '--no-opengl-sw', '--no-compiler-runtime', '--include-plugins', 'qoffscreen', '--qmldir', str(ROOT / 'launcher/qml'),
                    '--plugindir', str(output / 'plugins'), '--dir', str(output), str(output / (PROJECT + '.exe'))],
                   check=True, stdout=subprocess.DEVNULL)
    (output / 'qt.conf').write_text('[Paths]\nPrefix=.\nPlugins=plugins\nQmlImports=qml\n', encoding='utf-8', newline='\n')


def compiler_runtime(output):
    """Microsoft's C++ library, which the launcher and Qt need, from the newest installed toolset."""
    vswhere = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    roots = subprocess.check_output([str(vswhere), '-products', '*', '-property', 'installationPath'], text=True).splitlines()
    found = [folder for root in roots if root.strip() for folder in (Path(root.strip()) / 'VC/Redist/MSVC').glob('*/x64/Microsoft.VC*.CRT')
             if re.fullmatch(r'[\d.]+', folder.parents[1].name)]
    if not found:
        raise ValueError('the Microsoft C++ runtime was not found')
    for library in max(found, key=lambda folder: tuple(map(int, folder.parents[1].name.split('.')))).glob('*.dll'):
        copy(library, output / library.name)


def qt_licenses(output, cache):
    """Qt's license texts and the notices of the code inside it, out of its pinned sources, and where to get those sources."""
    qt = json.loads((ROOT / 'deps.lock.json').read_text(encoding='utf-8'))['release']['qt']
    listing = [f'Qt {qt["version"]} is used under the LGPL-3.0: linked dynamically, its libraries can be replaced.', 'Complete corresponding sources:', '']
    cache.mkdir(parents=True, exist_ok=True)
    for module, entry in qt['sources'].items():
        path = cache / entry['url'].rsplit('/', 1)[1]
        if not path.is_file():
            with urllib.request.urlopen(entry['url'], timeout=120) as source, path.with_suffix('.pending').open('wb') as target:
                shutil.copyfileobj(source, target, 1 << 20)
            path.with_suffix('.pending').replace(path)
        if digest(path) != entry['sha256']:
            raise ValueError('unexpected content: ' + entry['url'])
        folder, notices = output / 'licenses/Qt' / module, []
        folder.mkdir(parents=True)
        with tarfile.open(path) as archive:
            for member in archive:
                name = PurePosixPath(*PurePosixPath(member.name).parts[1:])
                if member.isfile() and name.parent == PurePosixPath('LICENSES') and re.fullmatch(r'[\w.+-]+', name.name):
                    (folder / name.name).write_bytes(archive.extractfile(member).read())
                elif member.isfile() and name.name == 'qt_attribution.json':
                    notices.append(f'== {name} ==\n' + archive.extractfile(member).read().decode('utf-8'))
        (folder / 'ATTRIBUTIONS.txt').write_text('\n'.join(sorted(notices)), encoding='utf-8', newline='\n')
        listing.append(f'{entry["url"]}\n  sha256 {entry["sha256"]}')
    (output / 'licenses/Qt/SOURCES.txt').write_text('\n'.join(listing) + '\n', encoding='utf-8', newline='\n')


def build(arguments):
    version = compute_version.current()
    changes = git('status', '--porcelain', '--', *SOURCES, 'launcher', 'CMakeLists.txt').strip()
    if changes and not arguments.allow_changes:
        raise ValueError('modified project sources:\n' + changes)
    name = f'{PROJECT}-{version}-{PLATFORM}'
    output, archive = arguments.output.resolve() / name, arguments.output.resolve() / (name + '.zip')
    if output.exists() or archive.exists():
        raise ValueError(f'{name} exists already')
    output.mkdir(parents=True)
    for path in git('ls-files', '-z', '--', *SOURCES).split('\0'):
        if path:
            copy(ROOT / path, output / path)
    (output / 'VERSION').write_text(version + '\n', encoding='utf-8', newline='\n')
    launcher(arguments.build.resolve(), output)
    compiler_runtime(output)
    qt_licenses(output, arguments.cache)
    files = {path.relative_to(output).as_posix(): digest(path) for path in sorted(output.rglob('*')) if path.is_file()}
    (output / 'package-manifest.json').write_text(json.dumps(dict(
        name=PROJECT, version=version, platform=PLATFORM, commit=git('rev-parse', 'HEAD').strip(), modified=bool(changes), files=files),
        indent=1) + '\n', encoding='utf-8', newline='\n')
    verify_folder(output)
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=6) as target:
        for path in sorted(output.rglob('*')):
            if path.is_file():
                item = zipfile.ZipInfo(f'{name}/{path.relative_to(output).as_posix()}', ZIP_TIME)
                item.compress_type = zipfile.ZIP_DEFLATED
                target.writestr(item, path.read_bytes())
    print(f'{digest(archive)}  {archive.name}  {archive.stat().st_size} bytes, {len(files)} files')


# --- verify ---------------------------------------------------------------------------------------

def verify_folder(root):
    manifest = json.loads((root / 'package-manifest.json').read_text(encoding='utf-8'))
    files = manifest['files']
    present = {path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()} - {'package-manifest.json'}
    if present != set(files):
        raise ValueError('files differ from the manifest: ' + ', '.join(sorted(present ^ set(files))[:10]))
    if missing := [name for name in REQUIRED if name not in files]:
        raise ValueError('missing: ' + ', '.join(missing))
    if (manifest['name'], manifest['platform'], manifest['version']) != (PROJECT, PLATFORM, (root / 'VERSION').read_text(encoding='utf-8').strip()):
        raise ValueError('the manifest describes another package')
    for name, expected in files.items():
        path = PurePosixPath(name)
        if {part.lower() for part in path.parts} & FORBIDDEN_PARTS or path.suffix.lower() in FORBIDDEN_SUFFIXES:
            raise ValueError('user content or local state: ' + name)
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('changed file: ' + name)
        if path.suffix.lower() in ('.exe', '.dll'):
            header = struct.unpack_from('<I', data, 60)[0] if data[:2] == b'MZ' else 0
            if not header or data[header:header + 4] != b'PE\0\0' or struct.unpack_from('<H', data, header + 4)[0] != MACHINE:
                raise ValueError('not a program of this platform: ' + name)
        elif data[:2] == b'MZ' or data[:4] == b'\x7fELF' or data[:3] == b'SCE':
            raise ValueError('unexpected program: ' + name)
    return manifest


def extract(archive, target):
    """The archive's single folder, extracted below target."""
    with zipfile.ZipFile(archive) as source:
        for item in source.infolist():
            path = PurePosixPath(item.filename)
            if path.is_absolute() or '..' in path.parts or '\\' in item.filename or ':' in item.filename or path.parts[0] != archive.stem:
                raise ValueError('unsafe archive member: ' + item.filename)
        source.extractall(target)
    return target / archive.stem


def verify(arguments):
    if arguments.archive.name != f'{PROJECT}-{arguments.version}-{PLATFORM}.zip':
        raise ValueError('unexpected archive name: ' + arguments.archive.name)
    with tempfile.TemporaryDirectory() as scratch:
        manifest = verify_folder(extract(arguments.archive, Path(scratch)))
    if manifest['version'] != arguments.version or manifest['commit'] != arguments.commit or manifest['modified']:
        raise ValueError('not built from this version and commit')
    print(f'{digest(arguments.archive)}  {arguments.archive.name}  {len(manifest["files"])} files verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser('build')
    command.add_argument('--build', type=Path, required=True)
    command.add_argument('--output', type=Path, required=True)
    command.add_argument('--cache', type=Path, default=ROOT / '.local/release-cache')
    command.add_argument('--allow-changes', action='store_true', help='a local trial; such a package fails verification')
    command.set_defaults(run=build)
    command = commands.add_parser('verify')
    command.add_argument('archive', type=Path)
    command.add_argument('--version', required=True)
    command.add_argument('--commit', required=True)
    command.set_defaults(run=verify)
    arguments = parser.parse_args()
    arguments.run(arguments)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f'package: {error}')
