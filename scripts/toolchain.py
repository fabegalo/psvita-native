"""The tools this project installs by itself, and the native code it builds with them (D52).

toolchain.json pins one official package of each tool for every supported host by address, size and SHA-256. They
are unpacked under .local/tools: no installer, administrator rights or change to the system. LLVM's Clang compiles;
Zig brings the C and C++ libraries of every host along and links. Where LLVM publishes no build (macOS), the Clang
inside Zig compiles as well.
"""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import functools
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import ssl
import subprocess
import sysconfig
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import aot_cache

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / '.local'
PACKAGES = json.loads((ROOT / 'scripts/toolchain.json').read_text(encoding='utf-8'))
CLANG, LIBRARIES, DISPLAY = 'llvm', 'ziglang', 'pysdl2-dll'
NAMES = {DISPLAY: 'window and sound library', LIBRARIES: 'C++ libraries', CLANG: 'compiler'}


class ToolError(OSError):
    pass


def host():
    """`<system>-<processor>`, as in toolchain.json. The processor is the machine's, not an emulated interpreter's."""
    system = {'Windows': 'windows', 'Linux': 'linux', 'Darwin': 'macos'}.get(platform.system(), platform.system().lower())
    machine = (os.environ.get('PROCESSOR_ARCHITEW6432') or platform.machine()).lower()
    return f'{system}-{dict(amd64="x64", x86_64="x64", arm64="arm64", aarch64="arm64").get(machine, machine)}'


HOST = host()


def interpreter():
    """The host this Python was built for: extension modules must match it."""
    name = sysconfig.get_platform().lower()
    processor = 'x64' if name.endswith(('amd64', 'x86_64')) else 'arm64' if name.endswith(('arm64', 'aarch64')) else HOST.split('-')[1]
    return f'{HOST.split("-")[0]}-{processor}'


def filename(entry):
    return urllib.parse.unquote(entry['url'].rsplit('/', 1)[1])


TARGETS = {'windows-x64': 'x86_64-windows-gnu', 'windows-arm64': 'aarch64-windows-gnu',
           'linux-x64': 'x86_64-linux-gnu.2.28', 'linux-arm64': 'aarch64-linux-gnu.2.28',
           'macos-x64': 'x86_64-macos.11.0', 'macos-arm64': 'aarch64-macos.11.0'}
EXECUTABLE = '.exe' if HOST.startswith('windows') else ''


def needed():
    return [name for name in NAMES if name != CLANG or HOST in PACKAGES[name]]


def supported():
    return HOST in TARGETS and all(HOST in PACKAGES[name] for name in needed())


def pin(name):
    try:
        return PACKAGES[name][HOST]
    except KeyError:
        raise ToolError(f'There is no {NAMES.get(name, name)} for this computer ({HOST})') from None


def folder(name):
    return LOCAL / 'tools' / f'{name}-{PACKAGES[name]["version"]}-{HOST}'


def installed(name):
    """The folder appears whole or not at all, so its presence is enough."""
    return supported() and folder(name).is_dir()


# --- downloads ----------------------------------------------------------------------------------

CERTIFICATES = ('/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem', '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem')


def trust():
    """The system's certificates, also where a Python built elsewhere does not look for them (Fedora, openSUSE)."""
    context = ssl.create_default_context()
    if os.name != 'nt' and not ssl.get_default_verify_paths().cafile:
        for path in CERTIFICATES:
            if Path(path).is_file():
                context.load_verify_locations(path)
                break
    return context


def fetch(entry, target, label):
    """Downloads one pinned file, resuming an interrupted transfer. Only the pinned bytes ever get its final name."""
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + '.part')
    print(f'Stage: Downloading the {label}', flush=True)
    shown = -1
    for attempt in range(5):
        done = partial.stat().st_size if partial.is_file() else 0
        if done >= entry['size']:
            break
        request = urllib.request.Request(entry['url'], headers={'Range': f'bytes={done}-'} if done else {})
        try:
            with urllib.request.urlopen(request, timeout=60, context=trust()) as answer:
                if answer.status != 206:
                    done = 0
                with partial.open('ab' if done else 'wb') as output:
                    while done <= entry['size'] and (block := answer.read(1 << 20)):
                        output.write(block)
                        done += len(block)
                        percent = min(done * 100 // entry['size'], 100)
                        if percent > shown:
                            shown = percent
                            print(f'[{percent}/100] downloaded', flush=True)
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ConnectionError) as error:
            if attempt == 4 or isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise ToolError(f'The {label} could not be downloaded: {error}') from error
            time.sleep(2 << attempt)
    if partial.stat().st_size != entry['size'] or aot_cache.digest(partial) != entry['sha256']:
        incomplete = partial.stat().st_size < entry['size']
        if not incomplete:
            partial.unlink()
        raise ToolError(f'The download of the {label} was interrupted' if incomplete else f'The downloaded {label} is not the pinned file')
    partial.replace(target)


CLANG_PROGRAM = f'bin/clang{EXECUTABLE or "-" + PACKAGES[CLANG]["version"].split(".")[0]}'


def unpack(archive, target):
    """A wheel is a zip archive; its programs lose their execute permission in it. Of LLVM, whose tree has several
    GB, only the compiler and its own headers are kept."""
    if archive.name.endswith('.tar.xz'):
        programs, same = {f'bin/clang{suffix}{EXECUTABLE}' for suffix in ('', '++', '-cl', '-cpp')} | {CLANG_PROGRAM}, CLANG_PROGRAM
        with tarfile.open(archive, 'r|xz') as source:
            for entry in source:
                name = entry.name.partition('/')[2]
                if entry.isfile() and (name in programs or name.startswith('lib/clang/')):
                    source.extract(entry.replace(name=name), target, filter='data')
                elif entry.islnk() and name == CLANG_PROGRAM:  # one program under several names
                    same = entry.linkname.partition('/')[2]
        if same not in programs or not (target / same).is_file():
            raise ToolError('The compiler is missing in its archive')
        (target / same).replace(target / CLANG_PROGRAM)
        for name in programs - {CLANG_PROGRAM}:
            (target / name).unlink(missing_ok=True)
        return
    root = target.resolve()
    with zipfile.ZipFile(archive) as source:
        for entry in source.infolist():
            if not (target / entry.filename).resolve().is_relative_to(root):
                raise ToolError('The tool archive leaves its folder')
        source.extractall(target)
    program = target / 'ziglang/zig'
    if program.is_file():
        program.chmod(0o755)


def discard_leftovers(folder):
    """Removes the temporary folders of runs that were cancelled; a run in progress never lasts a day."""
    for path in folder.glob('.*-*'):
        with contextlib.suppress(OSError):
            if path.is_dir() and time.time() - path.stat().st_mtime > 86400:
                shutil.rmtree(path)


def install(name):
    """Downloads and unpacks one tool unless it is there. Several calls at once are harmless: one of them wins."""
    if installed(name):
        return folder(name)
    entry, target = pin(name), folder(name)
    tools = target.parent
    tools.mkdir(parents=True, exist_ok=True)
    archive = tools / filename(entry)
    if not archive.is_file() or aot_cache.digest(archive) != entry['sha256']:
        fetch(entry, archive, NAMES[name])
    print(f'Stage: Installing the {NAMES[name]}', flush=True)
    pending = Path(tempfile.mkdtemp(prefix='.new-', dir=tools))
    try:
        unpack(archive, pending)
        try:
            pending.rename(target)
        except OSError:
            if not target.is_dir():
                raise
    finally:
        shutil.rmtree(pending, ignore_errors=True)
    archive.unlink(missing_ok=True)
    return target


# --- compiler -----------------------------------------------------------------------------------

def zig():
    program = folder(LIBRARIES) / f'ziglang/zig{EXECUTABLE}'
    if not program.is_file():
        raise ToolError('The compiler is not installed yet')
    return program


@contextlib.contextmanager
def session():
    """The environment of compiler calls. Zig keeps every output a second time; that copy ends with the session."""
    tools = LOCAL / 'tools'
    tools.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.zig-', dir=tools, ignore_cleanup_errors=True) as scratch:
        yield dict(os.environ, ZIG_LOCAL_CACHE_DIR=scratch, ZIG_GLOBAL_CACHE_DIR=str(tools / f'cache-{LIBRARIES}-{PACKAGES[LIBRARIES]["version"]}'))


# No aliasing assumptions, like the Microsoft-compatible mode the project started with. The baseline processor keeps
# prepared code independent of the computer, and contraction off keeps a*b+c the same on hosts that could fuse it.
COMMON = ['-g0', '-w', '-fno-sanitize=all', '-fno-strict-aliasing', '-ffp-contract=off']
STRICT = ['-ffp-model=strict', '-ffp-contract=off']


def run(command, environment):
    result = subprocess.run(command, env=environment, capture_output=True, text=True, encoding='utf-8', errors='replace')
    if result.returncode:
        raise ToolError(f'{Path(command[-3]).name}: {(result.stderr or result.stdout).strip()[:4000]}')


PROCESSOR = [] if HOST.endswith('arm64') else ['-march=x86-64']


@functools.cache
def libraries(language):
    """The header folders and definitions Zig compiles this host's C or C++ library with, for Clang to use the same."""
    with session() as environment:
        probe = Path(environment['ZIG_LOCAL_CACHE_DIR']) / ('probe.c' if language == 'cc' else 'probe.cpp')
        probe.write_text('', encoding='utf-8')
        result = subprocess.run([str(zig()), language, '-target', TARGETS[HOST], '-v', '-c', str(probe), '-o', str(probe) + '.obj'],
                                env=environment, cwd=LOCAL, capture_output=True, text=True, encoding='utf-8', errors='replace')
    line = next((line for line in (result.stderr + result.stdout).splitlines() if '-cc1' in line), None)
    if result.returncode or line is None:
        raise ToolError(f'The C++ libraries are unusable: {(result.stderr or result.stdout).strip()[:2000]}')
    words = shlex.split(line)
    pairs = list(zip(words, words[1:]))
    own = folder(LIBRARIES) / 'ziglang/lib/include'
    folders = [path for path in ((LOCAL / value).resolve() for flag, value in pairs if flag == '-isystem') if path != own.resolve()]
    found = [*(f'-D{value}' for flag, value in pairs if flag == '-D'), *(word for path in folders for word in ('-isystem', str(path)))]
    return ['-nostdinc++', '-nostdlibinc', *found] if language == 'c++' else ['-nostdlibinc', *found]


def arguments(source, target, flags):
    language, standard = ('cc', '-std=gnu11') if Path(source).suffix == '.c' else ('c++', '-std=c++20')
    if CLANG in needed():
        program = folder(CLANG) / CLANG_PROGRAM
        if not program.is_file():
            raise ToolError('The compiler is not installed yet')
        triple = TARGETS[HOST].replace('-windows-gnu', '-w64-windows-gnu').partition('.')[0]
        command = [str(program), *(['--driver-mode=g++'] if language == 'c++' else []), f'--target={triple}', *PROCESSOR, *libraries(language)]
    else:
        command = [str(zig()), language, '-target', TARGETS[HOST], '-mcpu=baseline']
    return [*command, standard, *COMMON, *flags, '-c', str(source), '-o', str(target)]


def workers():
    """One compiler per two processors, with 2 GiB of memory for each."""
    memory = 16 << 30
    with contextlib.suppress(AttributeError, ValueError, OSError):
        memory = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    if os.name == 'nt':
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [('length', ctypes.c_uint32), ('load', ctypes.c_uint32), *((name, ctypes.c_uint64) for name in 'abcdefg')]
        status = Status(length=ctypes.sizeof(Status))
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            memory = status.a
    return max(1, min((os.cpu_count() or 2) // 2, memory // (2 << 30)))


# --- runtime ------------------------------------------------------------------------------------

THIRD = 'third_party/'
CODEC = [THIRD + 'openh264/codec/']
# (sources, include folders, flags, folders whose headers they may read). CMakeLists.txt builds the same files for the tests.
RUNTIME = [
    (['src/*.cpp'], ['include', THIRD + 'vulkan-headers', CODEC[0] + 'api/wels'], ['-O2', *STRICT],
     ['include', 'src', THIRD + 'vulkan-headers', CODEC[0] + 'api']),
    (['src/at9_decoder.c', THIRD + 'libatrac9/*.c'], ['include', THIRD + 'libatrac9'], ['-O2', *STRICT], ['src', THIRD + 'libatrac9']),
    (['src/aac_decoder.c', THIRD + 'libxaac/**/*.c'], ['include', *(THIRD + 'libxaac/' + part for part in ('decoder', 'decoder/drc_src', 'common'))],
     ['-O2'], ['src', THIRD + 'libxaac']),
    ([CODEC[0] + part for part in ('common/src/*.cpp', 'decoder/core/src/*.cpp', 'decoder/plus/src/*.cpp')],
     [CODEC[0] + part for part in ('api/wels', 'common/inc', 'decoder/core/inc', 'decoder/plus/inc')], ['-O2'], [CODEC[0]]),
]
TRANSLATOR = [(['tools/aot.cpp', 'src/usse.cpp', THIRD + 'vitarecomp/decode.c'], ['include', THIRD + 'vitarecomp'], ['-O2'],
               ['include', 'src', THIRD + 'vitarecomp'])]
# The rasteriser and the sound mixer always round to nearest and read no floating-point flags.
RELAXED = dict.fromkeys(('src/gxm_render.cpp', 'src/ngs.cpp'), ['-ffp-model=precise', '-ffp-contract=off'])


def headers(folders):
    digest = hashlib.sha256()
    for path in sorted({path for folder in folders for path in (ROOT / folder).rglob('*') if path.suffix in ('.h', '.hpp', '.inc')}, key=aot_cache.path_order):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0' + path.read_bytes() + b'\0')
    return digest.hexdigest()


def units(groups):
    """(source, identity) of every file. The identity decides whether a compiled object can be used again."""
    found = []
    for patterns, includes, flags, depends in groups:
        known = headers(depends)
        for path in sorted({path for pattern in patterns for path in ROOT.glob(pattern)}, key=aot_cache.path_order):
            name = path.relative_to(ROOT).as_posix()
            options = [*(flag for flag in flags if name not in RELAXED or flag not in STRICT), *RELAXED.get(name, ())]
            found.append((path, dict(identity(options), headers_sha256=known, includes=includes)))
    return found


def identity(flags):
    """What a compiled object depends on besides its source and headers."""
    return dict(target=HOST, compiler_sha256=[pin(name)['sha256'] for name in needed() if name != DISPLAY], flags=[*COMMON, *flags])


def key(groups):
    """Names a build by its inputs, before it exists."""
    listed = [(path.relative_to(ROOT).as_posix(), aot_cache.digest(path), config) for path, config in units(groups)]
    return hashlib.sha256(json.dumps([listed, HOST], sort_keys=True).encode()).hexdigest()


def compile_all(items, target, cache, report):
    """Objects of (source, identity) pairs; unchanged ones come from the cache."""
    with session() as environment, ThreadPoolExecutor(workers()) as pool:
        def one(item):
            source, config = item
            flags = [*config['flags'][len(COMMON):], *(f'-I{ROOT / folder}' for folder in config['includes'])]
            output = target / (source.relative_to(ROOT).as_posix().replace('/', '-') + '.obj')
            result = aot_cache.compile_cached(source, output, cache, config, lambda unit, temporary: run(arguments(unit, temporary, flags), environment))
            return output, result['cache_hit']
        outputs = []
        for output, _ in pool.map(one, items):
            outputs.append(output)
            if len(outputs) % 20 == 0:
                report(len(outputs), len(items))
    return outputs


def built(name, groups):
    """The file of a finished build of these exact sources, or None."""
    path = LOCAL / 'native' / f'{Path(name).stem}-{key(groups)[:32]}{Path(name).suffix}'
    return path, path.is_file()


def runtime():
    return built('psvn_runtime.a', RUNTIME)


def translator():
    return built(f'psvn-aot{EXECUTABLE or ".bin"}', TRANSLATOR)


def ready():
    return all(installed(name) for name in needed()) and runtime()[1] and translator()[1]


def build():
    """The runtime library and the translator this checkout's sources describe; (runtime, translator)."""
    results = []
    for (path, done), groups, label in ((runtime(), RUNTIME, 'runtime'), (translator(), TRANSLATOR, 'translator')):
        results.append(path)
        if done:
            continue
        print(f'Stage: Building the {label}', flush=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.build-', dir=path.parent) as scratch:
            scratch = Path(scratch)
            objects = compile_all(units(groups), scratch, LOCAL / 'native-objects',
                                  lambda count, total: print(f'[{count}/{total}] {label}', flush=True))
            output = scratch / path.name
            if groups is RUNTIME:
                listing = scratch / 'objects.rsp'
                listing.write_text(''.join(f'"{name.as_posix()}"\n' for name in objects), encoding='utf-8')
                with session() as environment:
                    run([str(zig()), 'ar', 'rcsD', str(output), f'@{listing}'], environment)
            else:
                link(objects, output)
            output.replace(path)
        for old in path.parent.glob(f'{path.name[:path.name.rindex("-") + 1]}*'):
            if old != path:
                with contextlib.suppress(OSError):
                    old.unlink()
    return results


def link(objects, output, libraries=()):
    """A program for this computer. The object list goes through a file: it can exceed a command line."""
    with tempfile.TemporaryDirectory(dir=Path(output).parent) as scratch, session() as environment:
        listing = Path(scratch) / 'objects.rsp'
        listing.write_text(''.join(f'"{Path(name).as_posix()}"\n' for name in [*objects, *libraries]), encoding='utf-8')
        run([str(zig()), 'c++', '-target', TARGETS[HOST], '-mcpu=baseline', '-s', f'@{listing}',
             *(['-lwinmm'] if HOST.startswith('windows') else []), '-o', str(output)], environment)


def display_library():
    """The SDL2 library a session loads, and the name it must have beside the program."""
    names = {'windows': 'SDL2.dll', 'macos': 'libSDL2.dylib'}
    name = names.get(HOST.split('-')[0], 'libSDL2-2.0.so.0')
    root = folder(DISPLAY) / 'sdl2dll/dll'
    found = next((path for path in (root / name, root / 'SDL2.framework/Versions/A/SDL2', root / 'SDL2.framework/SDL2',
                                    *sorted(root.glob('libSDL2-2*')), *sorted(root.glob('libSDL2.*'))) if path.is_file()), None)
    if not found:
        raise ToolError('The window and sound library is not installed yet')
    return found, name


def prepare():
    """Everything the preparation of a game needs, from nothing: this is what makes the tools install by themselves."""
    if not supported():
        raise ToolError(f'Games are not supported on this computer yet ({HOST})')
    for name in ('tools', 'native'):
        discard_leftovers(LOCAL / name)
    for name in needed():
        install(name)
    return build()
