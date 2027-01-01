"""Exercise the shared stop helpers in the expanded install and removal hooks."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from build_ipk import package_hooks


def missing(name):
    return 'Command failed: ubus call service delete { "name": "%s" } (Not found)\n' % name


class UpgradeStop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        hooks = package_hooks('luci-app-proxy-guard')
        preinst = next(body.decode() for name, body, _ in hooks if name == './preinst')
        helpers = re.findall(r'^pg_pkg_(?:unregistered|stop)\(\) \{.*?^\}', preinst, re.M | re.S)
        if len(helpers) != 2:
            raise AssertionError('Missing package stop helpers')
        cls.script = '\n'.join(helpers).replace('/etc/init.d/', './').replace('/var/run/proxy-guard/', './')
        if '/etc/' in cls.script or '/var/' in cls.script:
            raise AssertionError('Unmapped system path in test hook')

    def check_stop(self, name='proxy-guard', *, message=None, status=0, before='{}',
                   after='{}', quiet=False, no_cmp=False):
        if message is None:
            message = missing(name)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for tool in ('cat', 'cmp', 'mktemp', 'rm', 'tr'):
                if tool != 'cmp' or not no_cmp:
                    (root / tool).symlink_to(shutil.which(tool))
            (root / 'ubus').write_text(r'''#!/bin/sh
printf 'list %s\n' "$*" >> calls
reply=$BEFORE
[ ! -f stopped ] || reply=$AFTER
if [ "$reply" = failure ]; then
    echo '{}'
    echo 'query failed' >&2
    exit 1
fi
printf '%s\n' "$reply"
''')
            (root / name).write_text(r'''#!/bin/sh
printf 'stop %s\n' "$*" >> calls
: > stopped
printf 'stop output\n'
printf '%s' "$MESSAGE" >&2
exit "$STATUS"
''')
            for tool in ('ubus', name):
                (root / tool).chmod(0o700)
            env = dict(PATH=tmp, MESSAGE=message, STATUS=str(status), BEFORE=before, AFTER=after)
            result = subprocess.run(['/bin/sh', '-c', self.script + '\npg_pkg_stop "$1"', 'test', name],
                                    cwd=tmp, env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertEqual(result.stdout, 'stop output\n')
            diagnostics = 'query failed\n' if 'failure' in (before, after) else ''
            self.assertEqual(result.stderr, diagnostics + ('' if quiet else message))
            calls = (root / 'calls').read_text().splitlines()
            self.assertEqual([c for c in calls if c.startswith('stop ')], ['stop stop'])
            if quiet:
                query = 'list -t 3 call service list {"name":"%s"}' % name
                self.assertEqual(calls, [query, 'stop stop', query])
            self.assertEqual(list(root.glob('stop.*')), [])

    def test_same_checked_stop_on_forced_and_normal_removal(self):
        hooks = {key: value.decode() for key, value, _ in package_hooks('luci-app-proxy-guard')}
        removal = hooks['./prerm']
        self.assertNotIn('/etc/init.d/proxy-guard stop', removal)
        self.assertIn('pg_pkg_stop "proxy-guard" || exit 1', removal)
        self.assertIn('pg_pkg_stop "proxy-guard-setup" || exit 1', removal)
        self.assertIn('pg_pkg_stop "$pg_service" || exit 1', removal)
        for name in ('preinst', 'prerm'):
            body = hooks['./' + name]
            helpers = re.findall(r'^pg_pkg_(?:unregistered|stop)\(\) \{.*?^\}', body, re.M | re.S)
            self.assertEqual('\n'.join(helpers).replace('/etc/init.d/', './')
                             .replace('/var/run/proxy-guard/', './'), self.script)

    def test_absent_before_and_after(self):
        for name in ('proxy-guard', 'proxy-guard-setup'):
            with self.subTest(name=name):
                self.check_stop(name, quiet=True)
        self.check_stop(before='{\n\t\n}', after='{\n}', quiet=True)

    def test_registered_or_unverified(self):
        for when in ('before', 'after'):
            for reply in ('{"proxy-guard":{}}', 'failure', '', 'malformed'):
                with self.subTest(when=when, reply=reply):
                    self.check_stop(**{when: reply})

    def test_only_the_exact_single_line(self):
        line = missing('proxy-guard')
        for message in ('', 'Command failed: Not found\n', missing('proxy-guard-setup'),
                        'Permission denied\n', 'other\n' + line, line + 'other\n',
                        line * 2, line.rstrip(), line + '\n'):
            with self.subTest(message=message):
                self.check_stop(message=message)

    def test_failed_stop_and_missing_comparator(self):
        self.check_stop(status=75)
        self.check_stop(status=12, message='stop failed\n', before='{"proxy-guard":{}}')
        self.check_stop(no_cmp=True)


if __name__ == '__main__':
    unittest.main()
