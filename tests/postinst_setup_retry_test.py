#!/usr/bin/env python3
"""Exercise the production postinst finalizer without invoking a package manager."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def installed_hook(makefile):
    text = Path(makefile).read_text()
    hook = re.search(r'^define Package/luci-app-proxy-guard/postinst\n(.*?)^endef$', text, re.M | re.S)
    if not hook:
        raise ValueError('postinst missing')
    body = hook[1].replace('$$', '$')
    start = body.index('\nfi\n', body.index('if /etc/init.d/proxy-guard running;')) + len('\nfi\n')
    end = body.index('rm -f /var/run/proxy-guard/opkg-context.uc', start)
    return body[start:end]


def check_startup_links(makefile):
    text = Path(makefile).read_text().replace('$$', '$')
    start = text.index('pg_check_link()')
    end = text.index('/etc/init.d/proxy-guard-setup start', start)
    # Both init scripts report success even if a link is missing.
    script = text[start:end].replace('/etc/', './etc/')
    with tempfile.TemporaryDirectory(prefix='pg-links-') as tmp:
        work = Path(tmp)
        links = work / 'etc/rc.d'
        scripts = work / 'etc/init.d'
        links.mkdir(parents=True)
        scripts.mkdir()
        for name in ('proxy-guard', 'proxy-guard-setup'):
            target = scripts / name
            target.write_text('#!/bin/sh\nexit 0\n')
            target.chmod(0o755)

        def run_hook():
            return subprocess.run(['/bin/sh', '-c', script], cwd=work, capture_output=True, timeout=5).returncode

        expected = ('S18proxy-guard', 'K10proxy-guard', 'S17proxy-guard-setup', 'K09proxy-guard-setup')
        for name in expected:
            (links / name).symlink_to('../init.d/' + name[3:])
        legacy = links / 'K9proxy-guard-setup'
        legacy.symlink_to('../init.d/proxy-guard-setup')
        assert run_hook() == 0 and not legacy.is_symlink()
        for name in expected:
            link = links / name
            link.unlink()
            assert run_hook() != 0, name
            wrong = 'proxy-guard' if name.endswith('-setup') else 'proxy-guard-setup'
            link.symlink_to('../init.d/' + wrong)
            assert run_hook() != 0, name
            link.unlink()
            link.symlink_to('../init.d/' + name[3:])
        assert run_hook() == 0
    print('PASS installation verifies all four startup links and removes the legacy link')


def check(makefile, name, exits, expected, calls, pauses, sleep_exit=0):
    with tempfile.TemporaryDirectory(prefix='pg-postinst-') as tmp:
        work = Path(tmp)
        bin_dir = work / 'bin'
        bin_dir.mkdir()
        (work / 'replies').write_text(''.join(str(rc) + '\n' for rc in exits))
        # Only these two commands are part of the isolated finalization step.
        (bin_dir / 'ucode').write_text("""#!/bin/sh
[ "$#" = 2 ] && [ "$1" = /usr/lib/proxy-guard/setup-lock.uc ] && [ "$2" = installed ] || exit 88
printf 'installed\\n' >>calls
n=$(wc -l <calls)
rc=$(sed -n "${n}p" replies)
case "$rc" in
  0) echo '{"ok":true,"phase":"installed"}' ;;
  75) echo '{"ok":false,"error":"setup_transaction_busy"}' ;;
  *) echo '{"ok":false,"error":"permanent diagnostic"}' ;;
esac
exit "${rc:-89}"
""")
        (bin_dir / 'sleep').write_text("""#!/bin/sh
[ "$#" = 1 ] && [ "$1" = 1 ] || exit 90
echo pause >>pauses
exit "$PG_SLEEP_EXIT"
""")
        for cmd in bin_dir.iterdir():
            cmd.chmod(0o755)
        env = dict(os.environ, PATH=str(bin_dir) + ':' + os.defpath, PG_SLEEP_EXIT=str(sleep_exit))
        proc = subprocess.run(['/bin/sh', '-c', installed_hook(makefile)], env=env, cwd=work,
                              capture_output=True, text=True, timeout=8)
        counts = tuple(len((work / path).read_text().splitlines()) if (work / path).exists() else 0
                       for path in ('calls', 'pauses'))
        result = (proc.returncode, *counts)
        if result != (expected, calls, pauses):
            return f'{name}: actual {result}, expected {(expected, calls, pauses)}'
        output = proc.stdout + proc.stderr
        if not sleep_exit:
            lines = [json.loads(line) for line in output.splitlines() if line]
            if len(lines) != 1 or (lines[0].get('ok') is True) != (expected == 0):
                return f'{name}: unexpected output {output!r}'
            if expected not in (0, 75) and lines[0].get('error') != 'permanent diagnostic':
                return f'{name}: final diagnostic lost'
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--makefile', type=Path, default=Path(__file__).resolve().parents[1] / 'package/Makefile')
    options = parser.parse_args()
    check_startup_links(options.makefile)
    cases = [
        ('uncontended install', [0], 0, 1, 0, 0),
        ('temporary lock is released', [75, 0], 0, 2, 1, 0),
        ('several short attempts', [75, 75, 75, 0], 0, 4, 3, 0),
        ('last permitted attempt succeeds', [75] * 7 + [0], 0, 8, 7, 0),
        ('persistent holder exhausts retries', [75] * 9, 75, 8, 7, 0),
        ('pending user transaction is final', [1, 0], 1, 1, 0, 0),
        ('other action error retains its code', [2, 0], 2, 1, 0, 0),
        ('busy followed by real error', [75, 1, 0], 1, 2, 1, 0),
        ('failed wait does not spin', [75, 0], 1, 1, 1, 1),
    ]
    failures = 0
    for case in cases:
        mismatch = check(options.makefile, *case)
        print('FAIL ' + mismatch if mismatch else 'PASS ' + case[0])
        failures += int(mismatch is not None)
    print(f'{len(cases)} postinst cases, unexpected {failures}')
    raise SystemExit(bool(failures))


if __name__ == '__main__':
    main()
