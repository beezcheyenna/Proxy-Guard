#!/usr/bin/env python3
"""Offline checks only. Never discover VM tests or run historical scripts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PYTHON = (sys.executable, '-I', '-B')
SUITES = {
    'unit': [(*PYTHON, '-m', 'unittest', 'discover', '-s', 'tests/unit', '-p', 'test_*.py', '-v'),
             (*PYTHON, 'tests/unit/postinst_setup_retry_test.py'),
             ('sh', 'tests/unit/passwall_event_ownership_test.sh')],
    'ui': [('node', 'tests/ui/setup_ui_test.js'),
           ('node', 'tests/ui/i18n_test.js', '--catalog-only')],
    'metadata': [(*PYTHON, 'tests/unit/mihomo_metadata_test.py')],
    'i18n': [('node', 'tests/ui/i18n_test.js')],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('suite', choices=SUITES, nargs='?', default='unit')
    suite = parser.parse_args().suite
    env = {k: os.environ[k] for k in ('PATH', 'TMPDIR', 'LANG', 'LC_ALL', 'SYSTEMROOT')
           if k in os.environ}
    env['PG_SOURCE'] = str(ROOT)
    if suite == 'metadata' and not shutil.which('ruby'):
        parser.error('metadata needs Ruby and Psych')
    if suite == 'i18n':
        cbi = os.environ.get('PG_LUCI_CBI')
        if not cbi or not Path(cbi).is_file():
            parser.error('set PG_LUCI_CBI to a trusted LuCI cbi.js')
        env['PG_LUCI_CBI'] = str(Path(cbi).resolve())
    if suite == 'unit':
        for tool in ('sh', 'sed', 'mktemp', 'cmp', 'readlink', 'cat', 'wc', 'tr', 'mv', 'rm', 'mkdir', 'rmdir', 'dirname'):
            if not shutil.which(tool):
                parser.error(f'missing POSIX utility: {tool}')
    failed = 0
    for command in SUITES[suite]:
        if not shutil.which(command[0]):
            parser.error(f'missing executable: {command[0]}')
        print('+', *command, flush=True)
        try:
            result = subprocess.run(command, cwd=ROOT, env=env, timeout=120)
            failed += result.returncode != 0
        except subprocess.TimeoutExpired:
            print('Timed out', file=sys.stderr)
            failed += 1
    print(f'{suite}: {len(SUITES[suite])} commands, {failed} failed')
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
