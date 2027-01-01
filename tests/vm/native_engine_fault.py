#!/usr/bin/env python3
"""Interrupt a healthy native engine in a marked disconnected OpenWrt guest."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from pathlib import Path
import hashlib
import json
import os
import signal
import subprocess
import time

from native_heartbeat_api import apply, check, run, state, wait
from native_package_replacement import echoes

assert os.geteuid() == 0
assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
out = Path('/mnt/pg-evidence')
assert out.is_mount()
root = Path('/var/run/proxy-guard')
files = [Path('/usr/libexec/proxy-guard-core'), Path('/usr/lib/lua/proxy_guard_native.so'),
         Path('/usr/lib/ucode/proxy_guard_observe.so')]
assert all(p.is_file() for p in files)
manifest = json.loads(Path('/tmp/pg-final-runtime-manifest.json').read_text())['files']
assert all(hashlib.sha256(path.read_bytes()).hexdigest() == manifest[str(path)] for path in files)


def status():
    return json.loads((root / 'status.json').read_text())


def identity(role):
    try:
        pid = int((root / (role + '.pid')).read_text())
        folder = Path('/proc') / str(pid)
        assert pid > 1
        args = (folder / 'cmdline').read_bytes().split(b'\0')
        if role == 'fast_watch':
            assert args[0] in (b'ucode', b'/usr/bin/ucode')
            assert args[1:] == [b'/usr/lib/proxy-guard/fast-watch.uc', b'']
        else:
            assert os.readlink(folder / 'exe') == str(files[0])
            assert args == [str(files[0]).encode(), role.encode(), b'']
        return pid, (folder / 'stat').read_text().rsplit(') ', 1)[1].split()[19]
    except (ValueError, FileNotFoundError, ProcessLookupError):
        return None


def revoked():
    for name in ('healthy_ifaces', 'heartbeat_ifaces'):
        raw = run('nft', '-j', 'list', 'set', 'inet', 'proxy_guard', name)
        items = [entry['set'] for entry in json.loads(raw)['nftables'] if 'set' in entry]
        if len(items) != 1 or items[0].get('elem'):
            return False
    return True


def outage(enabled):
    cmd = ['ip', 'netns', 'exec', 'pgwan', 'nft']
    if enabled:
        rule = ('table inet pg_engine_fixture {\n chain input {\n'
                ' type filter hook input priority -300; policy accept;\n tcp dport 443 drop\n }\n}\n')
        subprocess.run([*cmd, '-f', '-'], input=rule, text=True, timeout=10, check=True)
    else:
        run(*cmd, 'delete', 'table', 'inet', 'pg_engine_fixture', check=False)


def fault(role, stop):
    before = wait(lambda: identity(role), 15)
    session = status()['native_session']
    outage(True)
    started = time.monotonic()
    try:
        assert identity(role) == before
        os.kill(before[0], signal.SIGSTOP if stop else signal.SIGKILL)
        limit = 6 if role == 'fast_watch' else 4
        wait(revoked, limit)
        duration = time.monotonic() - started
        check(duration < limit and not any(echoes()),
              f'{role} {stop=} both kernel permits withdrawn in {duration:.2f}s and all four paths blocked')
        if stop:
            assert identity(role) == before
            os.kill(before[0], signal.SIGCONT)
        else:
            wait(lambda: identity(role) and identity(role) != before, 28)
        wait(lambda: status().get('native_session') and status()['native_session'] != session, 22)
        check(revoked() and not any(echoes()), 'the replacement cannot reuse pre-interruption proof')
    finally:
        outage(False)
        if stop and identity(role) == before:
            os.kill(before[0], signal.SIGCONT)
    wait(lambda: state()['enforcement'] == 'allowing', 55)
    current = status()
    check(current['evidence']['native_session'] == current['native_session'] and
          current['native_session'] != session and all(echoes()), 'fresh proof restores every path')


for option, value in [('interfaces', 'br-lan'), ('sources4', '10.77.0.2/32'),
                      ('sources6', 'fd77:88::2/128'), ('local4', '10.77.0.0/24'),
                      ('local6', 'fd77:88::/64')]:
    key = 'proxy_guard.main.' + option
    run('uci', '-q', 'delete', key, check=False)
    run('uci', 'add_list', key + '=' + value)
apply({'enabled':'1', 'mode':'guard', 'check_mode':'public', 'setup_complete':'1',
       'proxy_client':'passwall', 'client_auto_ports':'1', 'passwall_watch':'0',
       'boot_guard':'0', 'startup_grace':'0', 'self_heal':'0', 'public_hb_timeout':'2',
       'public_hb_interval':'3', 'public_hb_fail':'3', 'public_hb_recover':'1',
       'exit_check':'0', 'schedule_enabled':'0', 'udp_check':'0'})
wait(lambda: state()['enforcement'] == 'allowing', 90)
check(all(echoes()), 'active official heartbeat with service monitoring and self-healing off')
for action in (True, False):
    for name in ('heartbeat_watch', 'daemon', 'fast_watch'):
        fault(name, action)
run('/etc/init.d/proxy-guard', 'stop')
check(not any(echoes()), 'service stop retains the blocking policy')
try:
    # An incomplete install must not silently disable the independent
    # observer when ordinary client monitoring was deliberately turned off.
    observed = files[2]
    observed.rename(observed.with_suffix('.so.fixture'))
    run('/etc/init.d/proxy-guard', 'start')
    wait(lambda: identity('daemon') and identity('heartbeat_watch'), 20)
    time.sleep(9)
    absent = revoked()
    wire = echoes()
    (out / 'missing-observer.json').write_text(json.dumps({'revoked': absent, 'echoes':wire}))
    check(absent and not any(wire), 'missing observer alone cannot create a permission')
    run('/etc/init.d/proxy-guard','stop')
    for p in files[:2]:
        p.rename(p.with_suffix(p.suffix + '.fixture'))
    run('/etc/init.d/proxy-guard', 'start', check=False)
    time.sleep(4)
    check(not any(echoes()), 'an unusable native installation cannot silently grant access')
    apply({'enabled':'0'})
    wait(lambda: state().get('enforcement') == 'off', 35)
    check(not any('proxy_guard' in line for line in run('nft','list','tables').splitlines())
          and all(echoes()), 'explicit emergency disable works without every native component')
finally:
    for p in files:
        moved = p.with_suffix(p.suffix + '.fixture')
        if moved.exists():
            moved.rename(p)
    run('/etc/init.d/proxy-guard', 'restart')
check(run(str(files[0]), 'check').strip() == '2.1.0', 'repaired packages pass startup validation')
