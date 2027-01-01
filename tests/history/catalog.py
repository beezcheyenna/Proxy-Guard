#!/usr/bin/env python3
"""Find a shared test or check catalog integrity without importing test code."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent


def read(name):
    with (HERE / name).open(encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def validate(entries, names):
    paths, digests = set(), {}
    for row in entries:
        rel = row['path']
        source = TESTS / rel
        if (Path(rel).is_absolute() or source.resolve() != source or not source.is_relative_to(TESTS)
                or not source.is_file() or rel.endswith(".in") or rel in paths or '..' in source.parts):
            raise SystemExit(f'Invalid or repeated path: {rel}')
        paths.add(rel)
        digest = sha256(source.read_bytes()).digest()
        if digest in digests:
            raise SystemExit(f'Duplicate files: {rel} and {digests[digest]}')
        digests[digest] = rel
    for row in names:
        if row['path'] not in paths:
            raise SystemExit(f"Missing source for {row['lab_names']}")
    for folder in ('lab', 'versions', 'blackhole', 'fixtures'):
        for f in (HERE / folder).rglob('*'):
            if f.is_symlink():
                raise SystemExit(f'Unexpected link in the archive: {f}')
            if (f.is_file() and f.suffix != '.pyc' and f.name != '.DS_Store'
                    and str(f.relative_to(TESTS)) not in paths):
                raise SystemExit(f'Unindexed source: {f}')
    print(f'Checked {len(paths)} distinct catalog files and {len(names)} lab mappings.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', help='Exact observed label, e.g. 2.0.2-r22')
    parser.add_argument('--collection', choices=('current', 'snapshot', 'lab', 'fixture'),
                        help='Limit results to one source collection')
    parser.add_argument('--needs', help='Environment column, e.g. browser')
    parser.add_argument('--find', default='', help='Substring of a path or lab name')
    parser.add_argument('--lab-names', action='store_true', help='Show matching lab names')
    parser.add_argument('--check', action='store_true', help='Check paths and duplicates, then exit')
    args = parser.parse_args()
    entries, names = read('CATALOG.tsv'), read('LAB_MAP.tsv')
    if args.check:
        validate(entries, names)
        return
    aliases = {}
    for row in names:
        if not args.version or args.version in row['observed_in'].split(','):
            aliases.setdefault(row['path'], set()).update(row['lab_names'].split(','))
    matched = 0
    for row in entries:
        path = row['path']
        if args.version and args.version not in row['observed_in'].split(',') and path not in aliases:
            continue
        if args.collection and args.collection != row['collection']:
            continue
        if args.needs and args.needs != row['needs']:
            continue
        related = sorted(aliases.get(path, ()))
        if not any(args.find.lower() in value.lower() for value in [path, *related]):
            continue
        print(row['collection'], row['needs'], 'tests/' + path, sep='\t')
        if args.lab_names:
            for item in related:
                print('   ', item)
        matched += 1
    if not matched:
        raise SystemExit('No matching sources')


if __name__ == '__main__':
    main()
