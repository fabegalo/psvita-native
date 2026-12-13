"""List candidate providers for exact module paths in one offline firmware inventory."""
import argparse
from collections import defaultdict
import json
from pathlib import Path


def dependencies(modules, paths):
    providers = defaultdict(set)
    selected = {}
    for module in modules:
        info = module.get('inventory', {})
        for library in info.get('exports', []):
            for symbol in library['symbols']:
                key = library['library'], symbol['nid'], symbol['kind']
                providers[key].add(module['path'])
        if module['path'] in paths:
            if not info or module['path'] in selected:
                raise ValueError(f"missing or ambiguous module inventory: {module['path']}")
            selected[module['path']] = info
    for path in paths:
        if path not in selected:
            raise ValueError(f'module absent from inventory: {path}')
        groups = defaultdict(list)
        for field, kind in [('imports', 'function'), ('variable_imports', 'variable')]:
            for item in selected[path].get(field, []):
                key = item['library'], item['nid'], kind
                groups[tuple(sorted(providers.get(key, ())))].append(key)
        yield path, groups


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('modules', nargs='+')
    parser.add_argument('--symbols', action='store_true', help='include library, NID and kind')
    args = parser.parse_args()
    try:
        record = json.loads(args.inventory.read_text(encoding='utf-8'))
        print('PUP', record['pup_sha256'])
        for path, groups in dependencies(record['modules'], args.modules):
            print(path, sum(map(len, groups.values())), 'imports')
            for candidates, symbols in sorted(groups.items(), key=lambda row: (-len(row[1]), row[0])):
                print(' ', len(symbols), ' | '.join(candidates) or 'unresolved')
                if args.symbols:
                    for library, nid, kind in sorted(symbols):
                        print(f'    {library:#010x} {nid:#010x} {kind}')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
