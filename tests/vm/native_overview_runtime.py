#!/usr/bin/env python3
"""Exercise live overview reads with an isolated JSON proxy profile."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import argparse
import json
import subprocess
import time
from pathlib import Path

from native_heartbeat_api import run, wait
from native_log_gap import data


OUT = Path('/mnt/pg-evidence')
RUNTIME = Path('/var/run/proxy-guard')
assert OUT.is_mount() and Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()


def overview():
    return json.loads(run('ubus', '-S', 'call', 'proxy_guard', 'status', '{"overview":true}'))


def snapshot(name):
    path = RUNTIME / name
    return json.loads(path.read_text()) if path.exists() else {}


def uptime():
    return float(Path('/proc/uptime').read_text().split()[0])


def observation():
    before = snapshot('fast.json')
    start = before.get('stable_since_uptime')
    if not isinstance(start, (int, float)) or before.get('holding') or before.get('stale'):
        return False
    lower = uptime()
    current = overview()
    upper = uptime()
    after = snapshot('fast.json')
    watch = current.get('fast_watch', {})
    if (after.get('stable_since_uptime') != start or watch.get('phase') != 'sensitive' or
            watch.get('holding') or current.get('enforcement') != 'allowing'):
        return False
    elapsed = watch.get('stable_elapsed')
    assert int(lower - start) <= elapsed <= int(upper - start), (start, lower, upper, elapsed)
    return {'start': start, 'before_uptime': lower, 'after_uptime': upper, 'rendered_seconds': elapsed}


def discoveries(overview_read, touch=None):
    chunk = """
package.path='/usr/lib/?.lua;'..package.path
local json=require 'luci.jsonc'
local clients=require 'proxy-guard.clients'
local worker=require 'proxy-guard.worker'
local count=0
local resolve=clients.resolve
clients.resolve=function(...)
    count=count+1
    return resolve(...)
end
local path=TOUCH
if path then assert(require('nixio.fs').utimes(path)) end
local result=worker.status(false,nil,OVERVIEW)
print(json.stringify({enforcement=result.enforcement, phase=result.fast_watch and result.fast_watch.phase,
    verified=result.permit and result.permit.verified, discoveries=count}))
"""
    chunk = chunk.replace('OVERVIEW', 'true' if overview_read else 'false')
    before = time.monotonic()
    chunk = chunk.replace('TOUCH', json.dumps(str(touch)) if touch else 'nil')
    result = json.loads(run('lua', '-e', chunk))
    result['seconds'] = time.monotonic() - before
    return result


def runtime_input(client):
    if client == 'passwall2':
        return next(iter(sorted(Path('/tmp/etc/passwall2/acl').glob('*.json'))))
    if client == 'homeproxy':
        return Path('/var/run/homeproxy/sing-box-c.json')
    return Path('/tmp/etc/passwall/acl/default/global.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client', choices=('passwall', 'passwall2', 'homeproxy'), default='passwall')
    args = parser.parse_args()
    setup = Path(__file__).with_name('native_log_recovery_setup.py')
    subprocess.run(['python3', '-B', str(setup), args.client, str(OUT / 'overview-setup')],
                   check=True, timeout=165)

    rows = [wait(observation, 100)]
    for _ in range(3):
        time.sleep(1)
        rows.append(wait(observation, 4))
    assert all(row['start'] == rows[0]['start'] for row in rows), rows
    assert rows[-1]['rendered_seconds'] > rows[0]['rendered_seconds'], rows
    print('PASS live overview countdown matches the captured start and current uptime', flush=True)

    def ready():
        state = snapshot('status.json')
        watch = snapshot('fast.json')
        profile = state.get('fast_config', {}).get('client_profile', {})
        return (watch.get('phase') == 'normal' and watch.get('all_up') and
                isinstance(profile.get('revision'), str))

    wait(ready, 100)
    fast = wait(lambda: (row if not (row := discoveries(True))['discoveries'] and
                        row['enforcement'] == 'allowing' and row['verified'] else False), 30)
    full = discoveries(False)
    assert full['discoveries'] == 1 and full['enforcement'] == fast['enforcement'] and full['verified'], full
    print(f'PASS overview reuses the verified {args.client} profile and full status rediscovers it', flush=True)
    data(True, 'before_profile_change')
    changed = discoveries(True, touch=runtime_input(args.client))
    assert changed['discoveries'] == 1 and changed['enforcement'] == 'allowing' and changed['verified'], changed
    data(True, 'after_profile_change')
    assert not (RUNTIME / 'display-status.json').exists()
    print('PASS touching a real client profile invalidates reuse without changing forwarding', flush=True)
    (OUT / 'overview-runtime.json').write_text(json.dumps({
        'client': args.client, 'countdown': rows, 'overview': fast, 'full': full, 'profile_changed': changed,
    }, indent=2) + '\n')


if __name__ == '__main__':
    main()
