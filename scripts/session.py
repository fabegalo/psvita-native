"""Sessions of the original Shell, its installed games and homebrew, for the desktop launcher (D50) and the command line.

    python scripts/session.py status                       what this checkout can prepare and start, as JSON
    python scripts/session.py setup [FILE...]              converts your firmware files and creates a console, whatever is still missing
    python scripts/session.py create-console [MODEL]       creates another console: pch-1000 (default),
                                                           pch-2000 or vte-1000 (PlayStation TV)
    python scripts/session.py identify PATH...             one JSON record per file; nothing is written or executed
    python scripts/session.py install GAME.pkg             decrypts and installs a package offline (D44) and puts it on the memory card (D46)
    python scripts/session.py prepare [TITLE|FILE.self]    links the Shell with one installed game, or one homebrew
    python scripts/session.py play [TITLE|FILE.self]       starts what was prepared; the game is opened from the original home screen
    python scripts/session.py saves                        save data on the console's memory card, as JSON
    python scripts/session.py export-save NAME --to DIR    copies one save out; never overwrites

The Shell's modules and entry points come from shell_374.json, which is bound to one firmware. Everything else is found
under .local/ and firmware/, where docs/testing.md puts it.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import firmware_setup
import package_install
import pkg_metadata
import psvn
import toolchain
import ur0_volume

ROOT = Path(__file__).resolve().parents[1]
CONTENT = {'.pkg', '.sfo', '.self', '.velf', '.elf'}
TITLE = re.compile(r'[A-Z]{4}[0-9]{5}')
# Third letter of a PS Vita product code: the sales region.
REGIONS = {'E': ('NTSC-U', 'North America'), 'A': ('NTSC-U', 'North America'), 'B': ('PAL', 'Europe'), 'F': ('PAL', 'Europe'),
           'C': ('NTSC-J', 'Japan'), 'G': ('NTSC-J', 'Japan'), 'D': ('ASIA', 'Asia'), 'H': ('ASIA', 'Asia')}
CONSOLE_PARTS = ('idstorage', 'emmc', 'tm0', 'media/slots.txt')


class SessionError(ValueError):
    pass


def profile():
    return json.loads((ROOT / 'scripts/shell_374.json').read_text(encoding='utf-8'))


# --- what is on this computer -------------------------------------------------------------------

def firmware(shell):
    """The converted firmware the profile belongs to, and the read-only system data that goes with it."""
    folder = psvn.LOCAL / 'firmware' / shell['firmware']
    inventory = folder / 'inventory.json'
    missing = [name for name in ('inventory.json', 'registry.defaults.json') if not (folder / name).is_file()]
    if missing:
        raise SessionError(f'Firmware {shell["version"]} is not converted yet')
    source = Path(json.loads(inventory.read_bytes()).get('source', ''))
    originals = [path / 'vs0' for path in (source, ROOT / 'firmware' / source.name) if (path / 'vs0').is_dir()]
    if not originals:
        raise SessionError(f'The original firmware {shell["version"]} files are missing')

    def newest(*patterns):
        return next((path for base, pattern in patterns for path in sorted(base.glob(pattern)) if path.is_dir()), None)
    return dict(path=folder, inventory=inventory, registry=folder / 'registry.defaults.json', vs0=originals[0],
                sa0=newest((ROOT / 'firmware', 'sa0-*/sa0')),
                pd0=newest((psvn.LOCAL, 'pd0*/pd0'), (ROOT / 'firmware', 'pd0*/pd0')))


def card_records(console):
    """The records of the console's virtual memory card (D45), or None without a card."""
    if psvn.media_slots(console / 'media').get('mcd') != 'virtual':
        return None
    manifest = console / 'ux0.entries'
    return ur0_volume.read_manifest(manifest.read_bytes().decode('utf-8'))[3] if manifest.is_file() else {}


def consoles():
    """Logical consoles with their own state, each with the titles on its memory card."""
    result = []
    for path in sorted((psvn.LOCAL / 'consoles').glob('*')):
        if not all((path / part).exists() for part in CONSOLE_PARTS):
            continue
        console = dict(id=path.name, path=path, model='', card=False, titles=[], problem='')
        try:
            console['model'] = psvn.console_model(path / 'model.txt')
            records = card_records(path)
            console['card'] = records is not None
            console['titles'] = sorted(match[1] for match in (re.fullmatch(r'APP/([A-Z0-9]{9})', key) for key in records or ()) if match)
        except (psvn.ContentError, ur0_volume.VolumeError, OSError, ValueError, IndexError) as error:
            console['problem'] = str(error)
        result.append(console)
    return result


def select_console(name, title=None):
    """The named console, else the one whose card holds this title or the most titles."""
    available = consoles()
    if name:
        chosen = next((console for console in available if console['id'] == name), None)
        if not chosen:
            raise SessionError(f'The console {name} was not found')
    else:
        usable = [console for console in available if not console['problem']]
        if not usable:
            raise SessionError('No console profile was found')
        chosen = max(usable, key=lambda console: (title in console['titles'], console['card'], len(console['titles'])))
    if chosen['problem']:
        raise SessionError(f'{chosen["id"]}: {chosen["problem"]}')
    return chosen


def tools():
    """What this project installs and builds by itself (toolchain.py), with the first thing missing."""
    items = [dict(name=name, found=toolchain.installed(tool), path=str(toolchain.folder(tool)) if toolchain.installed(tool) else '',
                  version=toolchain.PACKAGES[tool]['version'])
             for tool, name in (('llvm', 'Clang'), ('ziglang', 'Zig'), ('pysdl2-dll', 'SDL2')) if tool in toolchain.needed()]
    runtime, built = toolchain.runtime() if toolchain.supported() else (None, False)
    built = built and toolchain.translator()[1]
    items.append(dict(name='Runtime', found=built, path=str(runtime) if built else '', version=''))
    ready = all(item['found'] for item in items)
    problem = ('' if ready else 'Games are not supported on this computer yet' if not toolchain.supported() else
               'The tools are not installed yet' if not all(item['found'] for item in items[:-1]) else 'The native runtime is not built yet')
    return dict(ready=ready, supported=toolchain.supported(), problem=problem, items=items)


def receipt_identity(path):
    """Only the identity at the start of a receipt, which can exceed 100 MiB."""
    text = path.read_text(encoding='utf-8')
    head = '"identity":'
    start = text.index(head) + len(head)
    while text[start].isspace():
        start += 1
    return json.JSONDecoder().raw_decode(text, start)[0]


def prepared(host):
    """Prepared artifacts by game title ('' is the Shell alone) and by homebrew hash. `current` compares the project's
    own tools and runtime; `play` verifies the whole identity and the executable again."""
    result = {}
    for path in (psvn.LOCAL / 'prepared').glob('*/receipt.json'):
        try:
            identity = receipt_identity(path)
        except (OSError, ValueError, IndexError):
            continue
        linked = identity.get('linked_applications')
        if linked is None:
            key = identity.get('module', '')
        else:
            key = next((process['path'].split('/')[1] for process in identity['linked_processes'] if process['path'].startswith('ux0:app/')), '')
        current = bool(host) and (path.parent / f'psvita-native{toolchain.EXECUTABLE}').is_file() and all(identity.get(k) == v for k, v in host.items())
        at = int(path.stat().st_mtime * 1000)
        known = result.get(key)
        if not known or (current, at) > (known['current'], known['at']):
            result[key] = dict(current=current, at=at)
    return result


def installed_root():
    return psvn.LOCAL / 'ux0/app'


def status(console=None):
    shell = profile()
    result = dict(version=shell['version'], installed=str(installed_root()), consoles=[], console='', problem='')
    try:
        found = firmware(shell)
        result['firmware'] = {name: str(path) if path else '' for name, path in found.items()}
    except (SessionError, OSError, ValueError) as error:
        result['firmware'] = None
        result['problem'] = str(error)
    result['consoles'] = [dict(item, path=str(item['path'])) for item in consoles()]
    try:
        result['console'] = select_console(console)['id']
    except SessionError as error:
        result['problem'] = result['problem'] or str(error)
    result['tools'] = tools()
    result['setup'] = setup_steps(shell, result)
    if not result['problem'] and not next(step['done'] for step in result['setup'] if step['id'] == 'data'):
        result['problem'] = 'The fonts and dictionaries of the system are missing'
    try:
        host = psvn.host_identity() if result['tools']['ready'] else None
    except OSError as error:
        host = None
        result['tools'].update(ready=False, problem=str(error))
    result['prepared'] = prepared(host)
    return result


# --- first setup --------------------------------------------------------------------------------

def preinstalled_data():
    return any(path.is_dir() for base in (psvn.LOCAL, ROOT / 'firmware') for path in base.glob('pd0*/pd0'))


def setup_steps(shell, found):
    """What a new installation needs, in order: `id`, `done`, `optional` and the official `url` of a file the user brings."""
    data = any((ROOT / 'firmware').glob('sa0-*/sa0'))
    card = any(console['card'] and not console['problem'] for console in found['consoles'])
    steps = [dict(id='compiler', done=found['tools']['ready'], url=''),
             dict(id='converter', done=firmware_setup.tools_present(), url=''),
             dict(id='system', done=bool(found['firmware']), url=shell['sources']['system']),
             dict(id='data', done=data, url=shell['sources']['data']),
             dict(id='preinstalled', done=preinstalled_data(), url=shell['sources']['preinstalled']),
             dict(id='console', done=card, url='')]
    return [dict(step, optional=step['id'] == 'preinstalled') for step in steps]


def setup(files):
    """Installs the missing tools and does every missing step that the given files allow; steps already done are never repeated or replaced."""
    shell = profile()

    def missing(name):
        return not next(step['done'] for step in setup_steps(shell, status()) if step['id'] == name)
    stage('Checking the chosen files')
    chosen = {'tool': [], 'system': [], 'data': [], 'preinstalled': []}
    for path in files:
        chosen[firmware_setup.recognize(path)].append(path)
    for path in chosen['tool']:
        firmware_setup.install_tool(next(name for name, digest in firmware_setup.firmware_inventory.WHEELS.items()
                                         if digest == firmware_setup.firmware_inventory.digest(path)), path.read_bytes())
    if missing('converter'):
        firmware_setup.download_tools()
    if chosen['system'] and missing('system'):
        stage('Converting the system software')
        firmware_setup.install_system(chosen['system'][0], shell)
    if chosen['data'] and missing('data'):
        stage('Extracting the fonts and dictionaries')
        firmware_setup.install_data(chosen['data'][0])
    if chosen['preinstalled'] and missing('preinstalled'):
        stage('Extracting the preinstalled data')
        firmware_setup.install_preinstalled(chosen['preinstalled'][0])
    if missing('console') and not missing('system') and not missing('data'):
        stage('Creating the console')
        print(f'Created the console {firmware_setup.create_console(preinstalled=not missing("preinstalled"))}')
    if missing('compiler'):
        toolchain.prepare()
    for step in setup_steps(shell, status()):
        print(f'{"done    " if step["done"] else "optional" if step["optional"] else "missing "} {step["id"]}')


def create_console(model):
    """One more console (D53). Its partitions depend on the installed firmware files, as in the first setup."""
    done = {step['id']: step['done'] for step in setup_steps(profile(), status())}
    if not done['system'] or not done['data']:
        raise SessionError('The firmware files are needed before a console can be created')
    stage('Creating the console')
    print(f'Created the console {firmware_setup.create_console(model, done["preinstalled"])}')


# --- library ------------------------------------------------------------------------------------

def size_text(size):
    for unit, scale in (('GiB', 1 << 30), ('MiB', 1 << 20), ('KiB', 1 << 10)):
        if size >= scale:
            return f'{size / scale:.1f} {unit}'
    return f'{size} bytes'


def clean(text):
    return ' '.join(str(text or '').replace('™', '').replace('®', '').split())


def system_version(value):
    return psvn.bcd_version(value) if isinstance(value, int) and value else '—'


def game_record(fields, title):
    region = REGIONS.get(title[3:4]) if title.startswith('P') else None
    name = clean(fields.get('TITLE')) or title
    return dict(kind='game', system='vita', title=name, headerTitle=title, region=region[0] if region else ''), [
        dict(label='Title', value=name), dict(label='Product code', value=title, mono=True),
        dict(label='Region', value=region[1] if region else '—'), dict(label='Game version', value=str(fields.get('APP_VER') or '—')),
        dict(label='Firmware the game requires', value=system_version(fields.get('PSP2_SYSTEM_VER')))]


def license_beside(package, content):
    """A 512-byte offline license of this content in the package's own folder."""
    for path in sorted([*package.parent.glob('*.bin'), *package.parent.glob('*.rif')]):
        try:
            if path.stat().st_size == 512:
                package_install.read_license(path.read_bytes(), content)
                return path
        except (package_install.InstallError, OSError):
            continue
    return None


def identify_package(path):
    size = path.stat().st_size
    with path.open('rb') as file:
        info = pkg_metadata.inspect_package(file, file.read(0xc0), size)
    fields = info.get('param_sfo') or {}
    title = str(fields.get('TITLE_ID', ''))
    if not TITLE.fullmatch(title):
        raise SessionError('Not a PS Vita game package')
    record, details = game_record(fields, title)
    found = license_beside(path, info['content_id'])
    # An installed package is the game's own entry; the file stays known without a second card in the library.
    if fields.get('CATEGORY') != 'gd':
        record.update(status='unsupported', reason=dict(code='package-kind', arg=''))
    elif (installed_root() / title).is_dir():
        record.update(kind='package', status='ready')
    else:
        record.update(status='package', reason={} if found else dict(code='needs-license', arg=''))
    details += [dict(label='License', value=found.name if found else 'Not found beside the package'),
                dict(label='File size', value=size_text(size))]
    return dict(record, badges=['PKG'], details=details)


def identify_installed(path):
    root = path.parents[1]
    if path.name.lower() != 'param.sfo' or path.parent.name != 'sce_sys' or not (root / 'eboot.bin').is_file():
        return dict(skip=True)
    if path.stat().st_size > 1 << 20:
        raise SessionError('PARAM.SFO outside its size budget')
    fields = pkg_metadata.sfo_fields(path.read_bytes())
    title = str(fields.get('TITLE_ID', ''))
    if fields.get('CATEGORY') != 'gd' or not TITLE.fullmatch(title):
        return dict(skip=True)
    record, details = game_record(fields, title)
    record['status'], record['badges'] = 'ready', ['PS Vita']
    receipt = package_install.records_folder(installed_root().parent, ('app', title)) / 'receipt.json'
    if root != installed_root() / title:
        record.update(status='unsupported', reason=dict(code='not-installed', arg=''))
    elif receipt.is_file():
        installed = json.loads(receipt.read_bytes())
        blocked = [name for name, module in installed['modules'].items() if 'blocker' in module and not name.startswith('sce_sys/')]
        if blocked:
            record.update(status='unsupported', reason=dict(code='encrypted-executable', arg=blocked[0]))
        details += [dict(label='Installed size', value=size_text(installed['bytes'])), dict(label='Files', value=str(installed['files']))]
    return dict(record, details=details)


def identify_homebrew(path):
    if path.stat().st_size > 256 << 20:
        raise SessionError('The module is over the import budget')
    data = path.read_bytes()
    _, info = psvn.inspect(data)
    digest = hashlib.sha256(data).hexdigest()
    return dict(kind='game', system='homebrew', title=path.stem, headerTitle='', region='', status='ready', sha256=digest,
                badges=['Homebrew'], details=[dict(label='Module', value=info['name'], mono=True), dict(label='File size', value=size_text(len(data))),
                                              dict(label='SHA-256', value=digest, mono=True)])


def identify(name):
    path = Path(os.path.abspath(name))
    record = dict(path=str(name))
    try:
        suffix = path.suffix.lower()
        if suffix not in CONTENT:
            raise SessionError('Not a PS Vita package, installed game or homebrew')
        found = identify_package(path) if suffix == '.pkg' else identify_installed(path) if suffix == '.sfo' else identify_homebrew(path)
        record.update(found, ok=True)
    except (OSError, ValueError, KeyError, IndexError) as error:
        record.update(ok=False, error=str(error))
    return record


# --- jobs ---------------------------------------------------------------------------------------

def stage(name):
    print(f'Stage: {name}', flush=True)


def place_on_card(title, console):
    """D46: shares the installed files with the card by hard link. The card keeps what it already has."""
    if title in console['titles']:
        return
    if not console['card']:
        raise SessionError(f'The console {console["id"]} has no memory card')
    stage('Copying the game to the memory card')
    print(f'{ur0_volume.install(console["path"] / "ux0", installed_root().parent, title)} files on the card')


def install(package, license_file, console):
    license_file = license_file or license_beside(package, _content_id(package))
    if not license_file:
        raise SessionError('No license (work.bin) of this package was found beside it')
    stage('Decrypting and installing the package')
    _, receipt = package_install.install(package, license_file, firmware(profile())['inventory'], installed_root().parent)
    print(f'Installed {receipt["content_id"]}: {receipt["files"]} files, {receipt["bytes"]} bytes')
    if receipt['install_path'].startswith('ux0:app/'):
        place_on_card(receipt['title_id'], select_console(console, receipt['title_id']))


def _content_id(package):
    with package.open('rb') as file:
        return pkg_metadata.inspect_package(file, file.read(0xc0), package.stat().st_size)['content_id']


def shell_arguments(command, title, console, renderer='auto', seconds=0):
    """The psvn.py arguments of one session. Preparing and starting must select exactly the same images."""
    shell = profile()
    found = firmware(shell)
    base = found['path']

    def converted(module):
        return str(base / (module.replace(':', '/', 1) + '.elf'))
    arguments = [command, converted(shell['shell']), '--registry-defaults', str(found['registry']), '--firmware-inventory', str(found['inventory'])]
    for process in shell['processes']:
        arguments += ['--firmware-process', process]
    if title:
        arguments += ['--linked-application', str(installed_root() / title)]
    for module in shell['modules']:
        arguments += ['--module', converted(module)]
    for number, lines in shell['entries'].items():
        prefix = '' if number == '0' else number + ':'
        arguments += [f'--entry={prefix}0x{pc}' for line in lines for pc in line.split()]
    if command == 'run':
        root = console['path']
        arguments += ['--seconds', str(seconds), '--renderer', renderer, '--process-budget', 'other', '--startup-context', 'direct-entry',
                      '--clock-store', str(root / 'clock.txt'), '--registry-store', str(root / 'registry.txt'), '--memory-card', str(root / 'ux0')]
        for part in ('idstorage', 'emmc', 'snvs', 'tm0', 'media', 'ur0', 'vd0', 'ud0'):
            arguments += ['--' + part, str(root / part)]
        arguments += ['--model', str(root / 'model.txt')]
        for part in ('sa0', 'vs0', 'pd0'):
            if part == 'pd0' and 'pidata' in (psvn.declared_absent(root / 'emmc') or ()):
                continue  # a console created without this partition (D14) stays without it
            if found[part]:
                arguments += ['--' + part, str(found[part])]
        for option, name in (('--open-psid', 'openpsid.bin'), ('--console-id', 'consoleid.bin')):
            identity = next((path for path in [root / name, *sorted(psvn.LOCAL.glob(f'consoles/*/virtual-{name}'))] if path.is_file()), None)
            if identity:
                arguments += [option, str(identity)]
    return arguments


def run_psvn(arguments):
    program = sys.argv
    sys.argv = [str(ROOT / 'scripts/psvn.py'), *arguments]
    try:
        psvn.main()
    finally:
        sys.argv = program


def session(command, target, console, renderer='auto', seconds=0):
    """`prepare` or `play` of the Shell with an installed title, or of one homebrew file."""
    checked = tools()
    if not checked['ready'] and (command == 'play' or not toolchain.supported()):
        raise SessionError(checked['problem'])
    homebrew = Path(target) if target and not TITLE.fullmatch(target) else None
    if homebrew:
        # Homebrew prepares in seconds and reuses its objects, so starting it always brings it up to date.
        stage('Preparing the native code')
        run_psvn(['prepare', str(homebrew)])
        if command == 'play':
            stage('Starting the session')
            run_psvn(['run', str(homebrew), '--seconds', str(seconds), '--renderer', renderer])
        return
    if target and not (installed_root() / target / 'eboot.bin').is_file():
        raise SessionError(f'{target} is not installed')
    chosen = select_console(console, target)
    if command == 'prepare':
        if target:
            place_on_card(target, chosen)
        stage('Reading the system and game modules')
        run_psvn(shell_arguments('prepare', target, chosen))
        return
    if target and target not in chosen['titles']:
        raise SessionError(f'{target} is not on the memory card of {chosen["id"]}; prepare it first')
    stage('Verifying the prepared code')
    run_psvn(shell_arguments('run', target, chosen, renderer, seconds))


# --- save data ----------------------------------------------------------------------------------

def save_files(console, name):
    """Card objects of one save by relative path, from the card's own records."""
    prefix = ur0_volume.fold(f'user/00/savedata/{name}/')
    return {record['path'][len(prefix):]: record for key, record in (card_records(console['path']) or {}).items()
            if record['kind'] == 'f' and key.startswith(prefix)}


def saves(console):
    result = []
    for key, record in (card_records(console['path']) or {}).items():
        if record['kind'] != 'd' or not re.fullmatch(r'USER/00/SAVEDATA/[^/]+', key):
            continue
        name = record['path'].rpartition('/')[2]
        files = save_files(console, name).values()
        sfo = installed_root() / name / 'sce_sys/param.sfo'
        icon = installed_root() / name / 'sce_sys/icon0.png'
        title = clean(pkg_metadata.sfo_fields(sfo.read_bytes()).get('TITLE')) if sfo.is_file() else name
        ticks = max((file['fields'][6] for file in files), default=0)  # 100 ns units from 1601
        result.append(dict(name=name, title=title, size=sum(file['fields'][5] for file in files), files=len(files),
                           modified=(ticks - 116444736000000000) // 10000 if ticks else 0, icon=str(icon) if icon.is_file() else ''))
    return sorted(result, key=lambda item: -item['modified'])


def export_save(console, name, folder):
    files = save_files(console, name)
    target = folder / name
    if not files:
        raise SessionError(f'There is no save named {name}')
    if target.exists():
        raise SessionError(f'{target} already exists')
    for relative, record in files.items():
        output = target / relative
        if not output.resolve().is_relative_to(target.resolve()):
            raise SessionError(f'{relative} is outside the save')
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(console['path'] / 'ux0' / f'{record["fields"][4]:016x}', output)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['status', 'setup', 'create-console', 'identify', 'install', 'prepare', 'play', 'saves', 'export-save'])
    parser.add_argument('target', nargs='*')
    parser.add_argument('--console', help='console folder name under .local/consoles (default: the one whose memory card has the game)')
    parser.add_argument('--license', type=Path, help='install: license (work.bin) of the package (default: found beside it)')
    parser.add_argument('--renderer', choices=['auto', 'vulkan', 'software'], default='auto')
    parser.add_argument('--seconds', type=int, default=0, help='play: session length; 0 lasts until its window is closed')
    parser.add_argument('--to', type=Path, help='export-save: destination folder')
    args = parser.parse_args()
    if os.environ.get('PSVN_LOCAL'):  # another state folder; the launcher's tests keep theirs in the build tree
        psvn.LOCAL = Path(os.environ['PSVN_LOCAL']).resolve()
    if args.command == 'identify':
        for name in args.target:
            print(json.dumps(identify(name), ensure_ascii=False), flush=True)
        return
    if args.command == 'setup':
        setup([Path(name) for name in args.target])
        return
    if len(args.target) > 1 or (args.command in ('install', 'export-save')) != (len(args.target) == 1) and args.command not in ('prepare', 'play', 'create-console'):
        parser.error('unexpected number of targets')
    target = args.target[0] if args.target else ''
    if args.command == 'status':
        print(json.dumps(status(args.console), ensure_ascii=False))
    elif args.command == 'create-console':
        create_console(target or psvn.CONSOLE_MODELS[0])
    elif args.command == 'install':
        install(Path(target), args.license, args.console)
    elif args.command in ('prepare', 'play'):
        session(args.command, target, args.console, args.renderer, args.seconds)
    elif args.command == 'saves':
        print(json.dumps(saves(select_console(args.console)), ensure_ascii=False))
    else:
        if not args.to:
            parser.error('export-save needs --to')
        print(f'Exported to {export_save(select_console(args.console), target, args.to)}')


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding='utf-8')
    try:
        main()
    except (ValueError, ur0_volume.VolumeError, OSError, subprocess.CalledProcessError) as error:
        # The command of a failed session is long and the session has already said why it stopped.
        reason = f'the session ended with code {error.returncode}' if isinstance(error, subprocess.CalledProcessError) else error
        print(f'PSVN_BLOCKED: {reason}', file=sys.stderr)
        sys.exit(3)
