#!/usr/bin/env python3
"""Verify selectively vendored files and the public name inventory at the pinned commit."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def upstream_names(blob):
    """Extract only public strings, never copy or evaluate a shell body."""
    alias_body = blob.split('\nalias_modo(){\n', 1)[1].split('\n}', 1)[0]
    extra_body = blob.split('\nes_modo_extra(){\n', 1)[1].split('\n}', 1)[0]
    aliases = {}
    for group, target in re.findall(r"^\s*([a-z0-9|-]+)\) printf '([a-z0-9-]+)';;$", alias_body, re.M):
        for name in group.split('|'):
            if name != target:
                aliases[name] = target
    extras = set()
    for group in re.findall(r'^\s*([a-z0-9|-]+)\) return 0;;$', extra_body, re.M):
        extras.update(group.split('|'))
    legacy = re.search(r'^\s*case "\$TIPO_ARG" in ([a-z0-9|-]+)\)', blob, re.M)
    if legacy is None or not extras or not aliases or not set(aliases.values()) <= extras:
        raise ValueError('could not extract upstream public mode inventory')
    return extras, set(legacy[1].split('|')), aliases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', required=True)
    parser.add_argument('--upstream', type=Path, default=Path.home() / 'kit-auditoria-claves')
    args = parser.parse_args()
    lock = json.loads((ROOT / 'upstream.lock').read_text(encoding='utf-8'))

    def show(path):
        return subprocess.check_output(['git', '-C', str(args.upstream), 'show',
                                        f'{lock["commit"]}:{path}'])

    try:
        for source, target in lock['verbatim'].items():
            if show(source) != (ROOT / target).read_bytes():
                raise ValueError(f'vendor drift: {target}')
        for source, entry in lock['catalog_subsets'].items():
            reference = json.loads(show(source))
            actual = json.loads((ROOT / entry['destination']).read_text(encoding='utf-8'))
            kept = {key: reference[key] for key in entry['keys']}
            if {key: value for key, value in actual.items() if not key.startswith('port.')} != kept:
                raise ValueError(f'catalog subset drift: {source}')
        extras, legacy, aliases = upstream_names(show(lock['name_metadata_source']).decode('utf-8'))
        registry = json.loads((ROOT / 'core/modos.json').read_text(encoding='utf-8'))
        for kind, expected in [('extra', extras), ('legacy', legacy)]:
            rows = {r['name'] for r in registry['modes'] if r['origin'] == kind}
            if rows != expected:
                raise ValueError(f'{kind} name inventory drift: {rows ^ expected}')
        if registry['aliases'] != aliases:
            raise ValueError('alias inventory drift')
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        print(f'upstream check failed: {e}', file=sys.stderr)
        return 1
    print(f'Upstream lock OK: {len(extras)} extra modes, {len(legacy)} legacy types, {len(aliases)} aliases')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
