#!/usr/bin/env python3
"""Run in an active Guard fixture with a QMP wake controller and a working proxy."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time


INIT = '/etc/init.d/proxy-guard'
HOOK = '/usr/lib/pm-utils/sleep.d/99proxy-guard'
RUN = Path('/var/run/proxy-guard')


def command(*args, expected=0):
    result = subprocess.run(args, check=False, timeout=30)
    if result.returncode != expected:
        raise AssertionError((args, result.returncode, expected))


def epoch():
    return (RUN / 'clock-epoch').read_text().strip()


def gate():
    table = json.loads(subprocess.check_output(
        ['nft', '-j', 'list', 'set', 'inet', 'proxy_guard', 'resume_times'], timeout=5))
    return next(row['set'].get('elem', []) for row in table['nftables'] if 'set' in row)


def exercise(case):
    if (not __debug__ or os.environ.get('PG_QMP_WAKEUP') != '1'
            or not all(Path(p).is_file() for p in ('/etc/pgvm-fixture', '/.proxy-guard-test-root'))
            or not Path('/mnt/pg-evidence').is_mount()):
        raise SystemExit('Requires a disposable guest with QMP wake support')
    before = epoch()
    assert before.startswith('resume:') and gate()
    if case == 'managed':
        # Only the installed command may prepare for sleep in this test.
        command(INIT, 'suspend')
    elif case in ('hook', 'cancel'):
        command(HOOK, 'suspend')
        try:
            assert epoch().startswith('pending:sleep:') and not gate()
            if case == 'hook':
                with open('/sys/power/state', 'wb', buffering=0) as state:
                    assert state.write(b'mem\n') == 4
            else:
                time.sleep(1.2)
                assert not gate() and epoch().startswith('pending:sleep:')
        finally:
            command(HOOK, 'resume')
    elif case == 'reject':
        command(INIT, 'suspend', 'invalid', expected=2)
        command(INIT, 'suspend', 'mem', 'extra', expected=2)
        with open('/var/lock/proxy-guard-fast.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            command(INIT, 'suspend', 'mem', expected=75)
        assert epoch() == before
        return
    else:
        raise ValueError(case)
    assert epoch() != before
    assert not gate() or epoch().startswith('resume:')


if __name__ == '__main__':
    exercise(sys.argv[1])
    deadline = time.monotonic() + 60
    while not (epoch().startswith('resume:') and gate()):
        if time.monotonic() > deadline:
            raise AssertionError('Resume gate did not recover')
        time.sleep(.1)
    print('PASS', sys.argv[1])
