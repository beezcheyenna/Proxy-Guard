#!/usr/bin/env python3
"""Exercise the first third-party HTTPS outage and recovery in the native assertions."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

NATIVE_SHA = '78fdc792a71a2eeee92424f2c5d0be927782fbd06d81b7976ab733c3377d96f9'
PLAN_SHA = 'c78a9ca73237a984d88075e9418112351ce7d8e8cfc55bcfb23f1f4bc57343a3'
SCOPE = 'initial-fault-recovery'
COVERAGE = Path('/mnt/pg-evidence/third-party-coverage.json')


def source(original):
    assert hashlib.sha256(original).hexdigest() == NATIVE_SHA
    text = original.decode()
    (prefix, tail) = text.split(" before_failure_probe=s.get('last_probe_at',0)\n")
    before_release = " outage(False)\n s=wait_for_initial_recovery()\n"
    assert prefix.count(before_release) == 1
    prefix = prefix.replace(before_release, " confirm_fixture_outage(profile)\n" + before_release)
    ending = tail[tail.rindex('\nexcept Exception:\n'):]
    success = """
 coverage=completed_coverage(checks)
 Path('/tmp/pg-integration-result.json').write_text(json.dumps({'ok':True,'case':case,'checks':checks,
        'seconds':time.monotonic()-began,'coverage_scope':coverage['coverage_scope'],
        'native_script_sha256':coverage['native_script_sha256']}))
 print('PASS THIRD_PARTY_INITIAL_FAULT_RECOVERY '+case,flush=True)
"""
    return prefix + success + ending


def confirm_fixture_outage(profile):
    started = time.monotonic()
    rules = subprocess.run(['ip', 'netns', 'exec', 'pgwan', 'nft', '-j',
                            'list', 'table', 'inet', 'pg_fixture_outage'],
                           text=True, capture_output=True, check=True, timeout=12)
    nodes = json.loads(rules.stdout)['nftables']
    drops = [entry['rule'] for entry in nodes if 'rule' in entry and
             any(item.get('match', {}).get('left', {}).get('payload', {}).get('protocol') == 'tcp' and
                 item.get('match', {}).get('left', {}).get('payload', {}).get('field') == 'dport' and
                 item.get('match', {}).get('right') == 443 for item in entry['rule']['expr']) and
             any('drop' in item for item in entry['rule']['expr'])]
    assert drops, 'Expected the actual isolated TLS outage rule'
    command = ['curl', '-q', '-sS', '--proto', '=https', '--noproxy', '',
               '--proxy', f"socks5h://127.0.0.1:{profile['socks_port']}",
               '--connect-timeout', '5', '--max-time', '5', '-o', '/dev/null', '-w', '%{http_code}']
    credentials = None
    if profile.get('socks_auth_file'):
        auth = json.loads(Path(profile['socks_auth_file']).read_text())
        credentials = 'proxy-user = ' + json.dumps(auth['username']+':'+auth['password'],ensure_ascii=False) + '\n'
        command.extend(['--config', '-'])
    reply = subprocess.run([*command, 'https://www.gstatic.com/generate_204'], text=True,
                           input=credentials, capture_output=True, timeout=10)
    evidence = {'coverage_scope': SCOPE, 'native_script_sha256': NATIVE_SHA,
                'plan_sha256': PLAN_SHA, 'fixture_script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                'outage': {'sample_started_uptime': started, 'sample_finished_uptime': time.monotonic(),
                           'rules': drops, 'curl_code': reply.returncode, 'http_status': reply.stdout.strip(),
                           'socks_port': profile['socks_port'], 'curl_error': reply.stderr.strip()}}
    COVERAGE.write_text(json.dumps(evidence, indent=2) + '\n')
    assert reply.returncode == 28 and reply.stdout.strip() == '000', 'The real isolated third-party SOCKS request must time out'


def completed_coverage(checks):
    outcome = json.loads(COVERAGE.read_text())
    outcome['checks'] = checks
    outcome['completed_uptime'] = time.monotonic()
    COVERAGE.write_text(json.dumps(outcome, indent=2) + '\n')
    return outcome


def main():
    assert Path('/.proxy-guard-test-root').is_file() and Path('/etc/pgvm-fixture').is_file()
    assert os.environ.get('PG_TEST_CHECK_MODE') == 'web' and COVERAGE.parent.is_mount()
    assert os.environ.get('PG_TEST_WEB_COVERAGE') == SCOPE and os.environ.get('PG_TEST_WEB_PLAN_SHA256') == PLAN_SHA
    original = Path(__file__).with_name('native_client_guard.py')
    execution = source(original.read_bytes())
    exec(compile(execution, str(original) + ' [third-party first recovery]', 'exec'),
         {'__name__': '__main__', '__file__': str(original), 'confirm_fixture_outage': confirm_fixture_outage,
          'completed_coverage': completed_coverage})


if __name__ == '__main__':
    main()
