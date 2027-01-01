#!/usr/bin/env python3
"""Measure ordinary concurrent SOCKS5 UDP traffic without Proxy Guard."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import concurrent.futures
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
OUT = Path('/mnt/pg-evidence')
assert OUT.is_mount()
FIXTURE = OUT / 'upstream-socks'
FIXTURE.mkdir(exist_ok=True)
ECHO_PORT = 23459
CONTROL_NS = 'pg-socks-control'

def run(*command):
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT, timeout=60)

def receive(sock, count):
    received = bytearray()
    while len(received) < count:
        packet = sock.recv(count - len(received))
        if not packet:
            raise OSError('SOCKS control socket closed')
        received.extend(packet)
    return bytes(received)

def associate(tcp):
    tcp.sendall(b'\x05\x01\x00')
    assert receive(tcp, 2) == b'\x05\x00', 'SOCKS authentication could not be established'
    tcp.sendall(b'\x05\x03\x00\x01' + bytes(6))
    response = receive(tcp, 4)
    assert response[:3] == b'\x05\x00\x00', response.hex()
    if response[3] == 1:
        address = socket.inet_ntop(socket.AF_INET, receive(tcp, 4))
    elif response[3] == 4:
        address = socket.inet_ntop(socket.AF_INET6, receive(tcp, 16))
    else:
        assert response[3] == 3, response.hex()
        address = receive(tcp, receive(tcp, 1)[0]).decode()
    port = struct.unpack('!H', receive(tcp, 2))[0]
    if address == '0.0.0.0' or address == '::':
        address = '127.0.0.1'
    assert address in ('127.0.0.1', '::1'), (address, port)
    return address, port

def reply(echo, finished):
    while not finished.is_set():
        try:
            message, client = echo.recvfrom(1024)
            echo.sendto(message, client)
        except socket.timeout:
            pass

def flow(label, port, family, repeated):
    host = '127.0.0.2' if family == socket.AF_INET else '::1'
    atyp = b'\x01' if family == socket.AF_INET else b'\x04'
    header = bytes(3) + atyp + socket.inet_pton(family, host) + struct.pack('!H', ECHO_PORT)
    family_name = 'IPv4' if family == socket.AF_INET else 'IPv6'
    def exchange(tcp, udp, index):
        nonce = os.urandom(16)
        start = time.monotonic()
        sample = {'sequence': index, 'sent_at': start, 'local_port': udp.getsockname()[1]}
        try:
            udp.sendall(header + nonce)
            response = udp.recv(1024)
            sample['ok'] = response.endswith(nonce)
        except OSError as error:
            sample.update(ok=False, error=str(error), control_port=tcp.getsockname()[1])
        sample['elapsed_ms'] = round((time.monotonic() - start) * 1000, 3)
        return sample
    def open_flow():
        controller = socket.create_connection(('127.0.0.1', port), timeout=3)
        try:
            address = associate(controller)
            relay = socket.socket(
                socket.AF_INET6 if ':' in address[0] else socket.AF_INET, socket.SOCK_DGRAM)
            try:
                relay.settimeout(1.5)
                relay.connect(address)
            except BaseException:
                relay.close()
                raise
        except BaseException:
            controller.close()
            raise
        return controller, relay
    rows = []
    if repeated:
        tcp, udp = open_flow()
        with tcp, udp:
            for index in range(160):
                rows.append(exchange(tcp, udp, index))
                time.sleep(0.025)
    else:
        for index in range(160):
            tcp, udp = open_flow()
            with tcp, udp:
                rows.append(exchange(tcp, udp, index))
            time.sleep(0.025)
    kind = 'reused' if repeated else 'new'
    path = FIXTURE / f'{label}-{family_name}-{kind}.json'
    path.write_text(json.dumps(rows, indent=2))
    return {'phase': label, 'family': family_name, 'association': kind,
            'sent': len(rows), 'received': sum(row['ok'] for row in rows)}

def measured():
    assert not run('ip', '-4', 'route', 'show', 'default').strip()
    assert not run('ip', '-6', 'route', 'show', 'default').strip()
    assert not Path('/usr/libexec/proxy-guard').exists()
    assert not any('proxy_guard' in line for line in run('nft', 'list', 'tables').splitlines())
    live = threading.Event()
    echo_sockets = []
    processes = []
    threads = []
    evidence = {'proxy_guard_installed': False, 'cores': {}, 'traffic': []}
    try:
        for family, host in ((socket.AF_INET, '127.0.0.2'), (socket.AF_INET6, '::1')):
            echo = socket.socket(family, socket.SOCK_DGRAM)
            echo_sockets.append(echo)
            echo.bind((host, ECHO_PORT))
            echo.settimeout(0.3)
            thread = threading.Thread(target=reply, args=(echo, live), daemon=True)
            thread.start()
            threads.append(thread)
        xray = '/usr/bin/xray'
        mihomo = shutil.which('mihomo') or '/mnt/pg-clients/tools/mihomo'
        assert Path(mihomo).is_file(), 'missing pinned stock Mihomo core'
        for name, path, argument in [('xray', xray, 'version'), ('mihomo', mihomo, '-v')]:
            evidence['cores'][name] = {'version': run(path, argument).splitlines()[0],
                                       'sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest()}
        xconfig = FIXTURE / 'xray.json'
        xconfig.write_text(json.dumps({
            'log': {'loglevel': 'info'},
            'inbounds': [{'listen': '127.0.0.1', 'port': 18080, 'protocol': 'socks',
                          'settings': {'auth': 'noauth', 'udp': True, 'ip': '127.0.0.1'}}],
            'outbounds': [{'protocol': 'freedom'}]}))
        mconfig = FIXTURE / 'mihomo.yaml'
        mconfig.write_text(json.dumps({
            'socks-port': 18081, 'allow-lan': False, 'ipv6': True, 'mode': 'rule',
            'proxies': [{'name': 'private-xray', 'type': 'socks5', 'server': '127.0.0.1',
                         'port': 18080, 'udp': True}], 'rules': ['MATCH,private-xray']}))
        for name, command in [('xray', [xray, 'run', '-config', str(xconfig)]),
                              ('mihomo', [mihomo, '-d', '/tmp/pg-upstream-mihomo', '-f', str(mconfig)])]:
            with (FIXTURE / f'{name}.log').open('w') as log:
                processes.append(subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT))
        time.sleep(4)
        assert all(process.poll() is None for process in processes), 'proxy exited before UDP measurement'
        for label, port in [('xray', 18080), ('mihomo-xray', 18081)]:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(flow, label, port, family, repeated)
                        for family in (socket.AF_INET, socket.AF_INET6) for repeated in (False, True)]
                for job in jobs:
                    evidence['traffic'].append(job.result())
        assert all(row['received'] > 40 for row in evidence['traffic']), evidence['traffic']
        print('PASS ordinary concurrent SOCKS UDP traffic measured without Proxy Guard', evidence['traffic'], flush=True)
    finally:
        live.set()
        for process in processes:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
        for thread in threads:
            thread.join(timeout=2)
        for echo in echo_sockets:
            echo.close()
        (FIXTURE / 'result.json').write_text(json.dumps(evidence, indent=2) + '\n')

def main():
    if sys.argv[1:] == ['measure']:
        measured()
        return
    from native_client_fixture import assert_firmware_modules
    assert_firmware_modules()
    assert run('ip','netns','list').strip()=='', 'requires a fresh network namespace base'
    package = 'luci-app-proxy-guard'
    os_release = Path('/etc/openwrt_release').read_text()
    assert 'OpenWrt' in os_release or 'iStoreOS' in os_release
    if shutil.which('apk'):
        (FIXTURE / 'uninstall.log').write_text(run('apk', '--no-network', 'del', package))
    else:
        (FIXTURE / 'uninstall.log').write_text(run('opkg', 'remove', package))
    run('ip', 'netns', 'add', CONTROL_NS)
    try:
        run('ip', '-n', CONTROL_NS, 'link', 'set', 'lo', 'up')
        route = ['ip', 'netns', 'exec', CONTROL_NS]
        subprocess.run(route + ['python3', '-B', '-u', __file__, 'measure'], check=True, timeout=380)
    finally:
        run('ip', 'netns', 'delete', CONTROL_NS)

if __name__ == '__main__':
    main()
