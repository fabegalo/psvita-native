"""Clean installation of a release archive: extract it, let the launcher install every tool by itself and run a module.

The launcher starts as a user opens it, without Python or a compiler in reach. The module is made here; it only ends its
own process through SceLibKernel, so no firmware, game or key is involved and nothing is said about compatibility."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import package  # noqa: E402

LIMIT = 40 * 60  # the tools are a download of about 1 GB and a build


def module():
    data = bytearray(512)
    data[:10] = struct.pack('<5H', 0x2000, 0xf000, 0xe886, 0x2000, 0x4770)  # movs r0,#0; blx stub; movs r0,#0; bx lr
    data[272:284] = struct.pack('<3I', 0xe3e00000, 0xe12fff1e, 0xe1a00000)  # the import stub, as a linker leaves it
    data[36:42] = b'module'
    struct.pack_into('<I', data, 32 + 0x44, 1)
    struct.pack_into('<II', data, 32 + 0x2c, 192, 228)
    struct.pack_into('<H', data, 192, 36)
    struct.pack_into('<H', data, 198, 1)
    struct.pack_into('<I', data, 204, 0xcae9ace6)              # SceLibKernel
    struct.pack_into('<II', data, 212, 0x10f0, 0x10f4)
    struct.pack_into('<II', data, 240, 0x7595d9aa, 0x1110)     # sceKernelExitProcess
    table = b''.join(struct.pack('<3I', 2 << 8, addend, offset) for offset, addend in ((212, 240), (216, 244), (244, 272)))
    header = bytearray(128)
    header[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HHIIIIIHHHHHH', header, 16, 0xfe04, 40, 1, 32, 52, 0, 0, 52, 32, 2, 0, 0, 0)
    struct.pack_into('<8I', header, 52, 1, 128, 0x1000, 0, 512, 512, 5, 16)
    struct.pack_into('<8I', header, 84, 0x60000000, 640, 0, 0, len(table), 0, 0, 4)
    return bytes(header + data + table)


def main(archive, work):
    root = package.extract(archive, work)
    package.verify_folder(root)
    windows = os.environ['SystemRoot']
    environment = {name: value for name, value in os.environ.items() if not name.upper().startswith(('PYTHON', 'QT_', 'PSVN', 'VC', 'VS'))}
    environment.update(PATH=f'{windows}\\System32', PY_PYTHON3='3.0', PYTHONDONTWRITEBYTECODE='1')  # py.exe then finds no Python either
    program = root / 'psvita-native.exe'

    def session(*arguments):
        result = subprocess.run([str(python), str(root / 'scripts/session.py'), *map(str, arguments)], env=environment, cwd=work,
                                capture_output=True, text=True, encoding='utf-8', timeout=900)
        if result.returncode:
            raise SystemExit(f'{arguments[0]} failed ({result.returncode}):\n{result.stdout[-3000:]}\n{result.stderr[-3000:]}')
        return result.stdout

    started = time.monotonic()
    window = subprocess.Popen([str(program)], env=environment, cwd=work)
    try:
        python = None
        while True:
            if window.poll() is not None or time.monotonic() - started > LIMIT:
                raise SystemExit(f'the launcher ended ({window.poll()}) or did not install the tools in time')
            python = python or next((root / '.local/tools').glob('python-*/python/python.exe'), None)
            if python:
                steps = {step['id']: step['done'] for step in json.loads(session('status'))['setup']}
                if steps['compiler'] and steps['converter']:
                    break
            time.sleep(10)
        time.sleep(5)
    finally:
        window.kill()
        window.wait()
    print(f'tools installed by the launcher in {time.monotonic() - started:.0f} s', flush=True)
    pages = subprocess.run([str(program), '--automate', '--data-dir', str(work / 'data')], env=dict(environment, QT_QPA_PLATFORM='offscreen',
                           QT_QUICK_BACKEND='software'), cwd=work, capture_output=True, text=True, encoding='utf-8', timeout=300)
    if pages.returncode or 'automation: passed' not in pages.stdout:
        raise SystemExit(f'launcher pages failed:\n{pages.stdout}\n{pages.stderr}')
    homebrew = work / 'exit.self'
    homebrew.write_bytes(module())
    session('prepare', homebrew)
    output = session('play', homebrew, '--renderer', 'software', '--seconds', '20')
    if 'guest_process_exit status=0' not in output:
        raise SystemExit('the module did not end by itself:\n' + output)
    print('clean installation: launcher pages, preparation and session passed')


if __name__ == '__main__':
    folder = Path(sys.argv[2]).resolve()
    folder.mkdir(parents=True)
    main(Path(sys.argv[1]).resolve(), folder)
