#!/usr/bin/env python3
"""Check the stock ShadowTLS client against the same isolated CA and server."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
import socket
import subprocess
import time
from pathlib import Path

assert Path('/etc/pgvm-fixture').is_file()
assert Path('/.proxy-guard-test-root').is_file()
out = Path('/mnt/pg-evidence')
assert out.is_mount()
tls_log = out / 'shadow/tls.log'
client_log = out / 'shadow-stock-client.log'
sock_port = 18449

def request(port):
    return subprocess.run(['curl', '-q', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                           '--max-time', '12', '-fsS', 'https://one.test/'],
                          text=True, capture_output=True, timeout=16)

def main():
    routes = json.loads(subprocess.check_output(['ip', '-j', 'route', 'show', 'default']))
    assert all(row.get('dev') == 'pgwan0' for row in routes), routes
    control = request(1070)
    assert control.returncode == 0 and control.stdout.strip() == '9.9.9.9', control.stderr
    print('PASS same private ShadowTLS server works with verified sing-box', flush=True)
    original_tls_log = tls_log.stat().st_size
    version = subprocess.check_output(['/usr/bin/shadow-tls', '--version'], text=True)
    help_text = subprocess.check_output(['/usr/bin/shadow-tls', 'client', '--help'], text=True)
    (out / 'shadow-stock-help.txt').write_text(version + '\n' + help_text)
    settings = Path('/tmp/pg-shadow-private/stock-local.json')
    settings.write_text(json.dumps({'server': '127.0.0.1', 'server_port': 18448,
                                     'local_address': '127.0.0.1', 'local_port': sock_port,
                                     'method': 'aes-128-gcm', 'mode': 'tcp_only',
                                     'password': 'offline-only-secret'}))
    env = {**os.environ, 'RUST_LOG': 'debug'}
    with (out / 'shadow-stock-sslocal.log').open('w') as local_log, client_log.open('w') as native_log:
        with subprocess.Popen(['/usr/bin/shadow-tls', '--v3', '--strict', '--threads', '1', 'client',
                               '--listen', '127.0.0.1:18448', '--server', '10.88.0.2:18446',
                               '--sni', 'shadowtls.test', '--password', 'offline-only-secret'],
                              stdout=native_log, stderr=subprocess.STDOUT, env=env) as native:
            with subprocess.Popen(['/usr/bin/sslocal', '-c', str(settings)],
                                  stdout=local_log, stderr=subprocess.STDOUT) as local:
                try:
                    deadline = time.monotonic() + 18
                    while True:
                        assert native.poll() is None and local.poll() is None, 'stock client exited before the probe'
                        try:
                            with socket.create_connection(('127.0.0.1', sock_port), timeout=1):
                                break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.4)
                    observed = request(sock_port)
                    with tls_log.open() as server:
                        server.seek(original_tls_log)
                        tls_alerts = server.read()
                    result = {'version': version.strip(), 'returncode': observed.returncode,
                              'stderr': observed.stderr, 'tls_alerts': tls_alerts,
                              'end_to_end': observed.returncode == 0 and observed.stdout.strip() == '9.9.9.9'}
                    peer_rejected = observed.returncode != 0 and any(
                        alert in tls_alerts.lower() for alert in ('alert unknown ca', 'alert bad certificate'))
                    result['outcome'] = ('end_to_end' if result['end_to_end'] else
                                         'certificate_rejected' if peer_rejected else 'unclassified')
                    (out / 'shadow-stock-result.json').write_text(json.dumps(result, indent=2) + '\n')
                    assert result['outcome'] != 'unclassified', result
                    print('RESULT stock ShadowTLS: ' + result['outcome'], flush=True)
                finally:
                    if local.poll() is None:
                        local.terminate()
                    if native.poll() is None:
                        native.terminate()

if __name__ == '__main__':
    main()
