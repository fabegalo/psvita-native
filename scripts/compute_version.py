"""Application version computed from the Conventional Commits, as x360-native's
scripts/packaging/compute-version.ps1 does: replaying every commit (after the baseline, if any) that
is reachable from the revision, oldest first:
  feat            -> minor (patch resets)
  fix, perf       -> patch
  breaking change -> major; while the major is 0, minor (1.0 is a deliberate decision)
  "Release-As: X.Y.Z" footer -> exactly that version, which must be higher
A breaking change is "type!:" / "type(scope)!:" or a "BREAKING CHANGE:" footer.
Other types (docs, test, chore, build, ci, refactor, ...) and merges keep the version.
CI and packages write VERSION with the version they build; a development tree computes it
and marks it -dev."""
import argparse
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
# Nothing was published before the version was computed: the replay starts at 0.0.0, as
# x360-native's does.
BASELINE = None
SUBJECT = re.compile(r'(?P<type>[a-z]+)(\([^)]*\))?(?P<bang>!)?: \S')
BREAKING = re.compile(r'^BREAKING[ -]CHANGE: ', re.M)
RELEASE_AS = re.compile(r'^Release-As: (0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\s*$', re.M)


def git(repository, *args):
    return subprocess.run(['git', '-c', 'core.quotepath=off', '-C', str(repository), *args], capture_output=True,
                          text=True, encoding='utf-8', errors='replace')


def compute(repository=ROOT, revision='HEAD', baseline=BASELINE):
    commit, version = baseline or (None, (0, 0, 0))
    if commit and git(repository, 'merge-base', '--is-ancestor', commit, revision).returncode:
        raise ValueError(f'{revision} does not descend from the baseline {commit[:12]}; the full history is required')
    log = git(repository, 'log', '--reverse', '--topo-order', '--format=%s%x1f%b%x1e', f'{commit}..{revision}' if commit else revision)
    if log.returncode:
        raise ValueError(f'Cannot read the commit history of {revision}: {log.stderr.strip()}')
    major, minor, patch = version
    for record in log.stdout.split('\x1e'):
        subject, _, body = record.strip('\r\n').partition('\x1f')
        match = SUBJECT.match(subject)
        if not match:
            continue
        breaking = bool(match['bang'] or BREAKING.search(body))
        target = RELEASE_AS.search(body)
        if target:
            target = tuple(int(part) for part in target.groups())
            if target <= (major, minor, patch):
                raise ValueError(f'Release-As {".".join(map(str, target))} does not advance {major}.{minor}.{patch}')
            major, minor, patch = target
        elif breaking and major > 0:
            major, minor, patch = major + 1, 0, 0
        elif breaking or match['type'] == 'feat':
            minor, patch = minor + 1, 0
        elif match['type'] in ('fix', 'perf'):
            patch += 1
    return f'{major}.{minor}.{patch}'


def current(root=ROOT):
    """The version this tree builds: VERSION where CI or a package wrote it, else the computed one
    marked -dev, or 0.0.0-dev without the history, as x360-native's CMake does."""
    file = Path(root) / 'VERSION'
    if file.is_file():
        return file.read_text(encoding='utf-8').strip()
    try:
        return compute(root) + '-dev'
    except (OSError, ValueError):
        return '0.0.0-dev'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--revision', default='HEAD')
    parser.add_argument('--current', action='store_true', help='print the version this tree builds')
    args = parser.parse_args()
    print(current() if args.current else compute(revision=args.revision))
