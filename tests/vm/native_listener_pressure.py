#!/usr/bin/env python3
"""Exercise a real PassWall2 DNS listener during unrelated UDP socket churn."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
import socket
import subprocess
import tempfile
import threading
from pathlib import Path

OUT = Path('/mnt/pg-evidence')
LIB = Path('/usr/lib/proxy-guard')
CHECK = r"""
import { services } from './services.uc';
import { resolve } from './clients.uc';
import { confirm_listeners, listener_sample } from './fast-state.uc';
import { writefile } from 'fs';

let profile = resolve('passwall2');
assert(profile.available && length(profile.checks.dns) == 2);
function observe() { return services(profile.dns_mode, profile); }
let base = observe();
assert(base.available && base.tcp && base.udp && base.dns);
base.stamp = 'fixed';
base.all_up = true;
assert(listener_sample(base, observe(), 'fixed') == 'same');
let count = 0, rescans = 0, failures = 0, start = clock(true)[0];
let native = require('proxy_guard_observe');
let config = {stamp:'fixed', dns_mode:profile.dns_mode, client_profile:profile};
function now_ms() {
    let t = clock(true);
    return t[0] * 1000 + int(t[1] / 1000000);
}
function observed(mode, client) {
    rescans++;
    return services(mode, client);
}
assert(writefile(ARGV[0], 'start'));
while (count < 13500 && clock(true)[0] - start < 250) {
    let sample = confirm_listeners(base, observe(), config, observed, native.socket_owner, now_ms);
    if (listener_sample(base, sample, 'fixed') != 'same') failures++;
    count++;
}
print(sprintf('%J\n', { count, rescans, failures }));
"""

def tun_cache_lifecycle(root, source, count):
    # Keep the observer and cache intact. Simulate replacing the owner of
    # a TUN device thousands of times without restarting the observer.
    logic = source[source.index('export function processes('):source.index('function socks_inodes(')]
    fixture = r"""
let start=0, scans=0, fd=4, linked=true;
function glob(pattern) {
    assert(pattern=='/proc/42/fdinfo/*');
    scans++;
    return ['/proc/42/fdinfo/3','/proc/42/fdinfo/'+fd];
}
function readfile(path) {
    if (path=='/sys/class/net/pg0/flags') return '0x1';
    if (path=='/sys/class/net/pg0/ifindex') return '5';
    if (path=='/proc/42/fdinfo/'+fd && linked) return 'pos:\t0\niff:\tpg0\n';
    return null;
}
function distinct_sockets(ids) { die('unexpected sockets'); }
function stat(path) { die('unexpected stat'); }
function legacy(mode) { die('unexpected legacy lookup'); }
const native={
    processes: function(client) {
        assert(client=='homeproxy');
        return [{base:'/proc/42', start:''+start, real:'/usr/bin/sing-box',
            command:'/usr/bin/sing-box\x00-c\x00/var/run/homeproxy/sing-box-c.json\x00'}];
    },
    sockets: function() { return {}; }
};
"""
    test = r"""
export function exercise(epochs) {
    let profile={client:'homeproxy',available:true,required:{tcp:true,dns:false,udp:false},
        checks:{tcp:[{tun:'pg0'}]}};
    for (let i=1; i<=epochs; ++i) {
        start=i;
        let first=services(null,profile);
        assert(first.tcp && first.identities.tcp=='/proc/42:'+i+':tun:pg0:5');
        assert(services(null,profile).tcp && scans==i);
    }
    let retained=length(owner_cache);
    fd=9;
    assert(services(null,profile).tcp && scans==epochs+1);
    linked=false;
    assert(!services(null,profile).tcp && scans==epochs+2);
    let after_close=length(owner_cache);
    linked=true;
    assert(services(null,profile).tcp);
    return {epochs, retained, after_close, scans};
};
"""
    (root / 'tun-owner.uc').write_text(fixture + logic + test)
    driver = root / 'tun-cache.uc'
    driver.write_text("import { exercise } from './tun-owner.uc'; print(sprintf('%J', exercise(int(ARGV[0]))));")
    return json.loads(subprocess.check_output(['ucode', str(driver), str(count)], timeout=60))


def check_socket_scope(root):
    # Two owners of one UDP port must both survive filtering. Neither an
    # unrelated port nor an empty protocol selection should create an entry.
    script = root / 'ports.uc'
    script.write_text("""
let native = require('proxy_guard_observe');
let wanted = {tcp:{}, udp:{}};
let none = native.sockets(0, false, wanted);
assert(!length(none.tcp) && !length(none.udp));
wanted.udp[ARGV[0]] = true;
let observed = native.sockets(0, false, wanted);
assert(!length(observed.tcp) && length(observed.udp) == 1);
print(sprintf('%J', observed.udp[ARGV[0]]));
""")
    def udp():
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    with udp() as first, udp() as second, udp() as other:
        first.bind(('127.0.0.1', 0))
        for sock in (first, second):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        address = first.getsockname()
        second.bind(address)
        other.bind(('127.0.0.1', 0))
        ids = json.loads(subprocess.check_output(['ucode', str(script), str(address[1])]))
        assert sorted(ids) == sorted(str(os.fstat(s.fileno()).st_ino) for s in (first, second))
    print('PASS scoped socket lookup retains both shared listeners and omits unrelated ports', flush=True)


def main():
    assert OUT.is_mount() and Path('/.proxy-guard-test-root').is_file()
    assert Path('/etc/pgvm-fixture').is_file()
    for family in ('-4', '-6'):
        routes = subprocess.check_output(['ip', family, 'route', 'show', 'default'], text=True)
        assert all('dev pgwan0' in line for line in routes.splitlines())
    profile = json.loads(subprocess.check_output(['ucode', str(LIB / 'inspect-client.uc'), 'passwall2']))
    [port] = [x['port'] for x in profile['checks']['dns'] if x['config'].endswith('_dnsmasq.conf')]
    with tempfile.TemporaryDirectory() as dirname:
        root = Path(dirname)
        check_socket_scope(root)
        cache = tun_cache_lifecycle(root, (LIB / 'services.uc').read_text(), 1024)
        assert cache == dict(epochs=1024, retained=1, after_close=0, scans=1027), cache
        (OUT / 'tun-cache.json').write_text(json.dumps(cache, indent=2))
        print('PASS TUN descriptor cache tracks only the current owners', flush=True)
        for dep in LIB.glob('*.uc'):
            (root / dep.name).symlink_to(dep)
        script, ready = root / 'check.uc', root / 'go'
        script.write_text(CHECK)
        finished = threading.Event()
        totals = dict(batches=0, replies=0, errors=0)

        def churn():
            while not finished.wait(.017):
                if not ready.exists():
                    continue
                sockets = []
                try:
                    for _ in range(105):
                        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        sockets.append(sock)
                        sock.bind(('127.0.0.1', 0))
                    totals['batches'] += 1
                    finished.wait(.020)
                finally:
                    for sock in sockets:
                        sock.close()

        def query():
            data = bytes.fromhex('990501000001000000000000036f6e6504746573740000010001')
            while not finished.wait(.2):
                if not ready.exists():
                    continue
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
                        sock.sendall(len(data).to_bytes(2, 'big') + data)
                        with sock.makefile('rb') as stream:
                            size = int.from_bytes(stream.read(2), 'big')
                            answer = stream.read(size)
                    if len(answer) != size or size < 12 or answer[:2] != data[:2] or not answer[2] & 128:
                        totals['errors'] += 1
                    else:
                        totals['replies'] += 1
                except OSError:
                    totals['errors'] += 1

        workers = [threading.Thread(target=fn) for fn in (churn, query)]
        for worker in workers:
            worker.start()
        try:
            result = json.loads(subprocess.check_output(['ucode', str(script), str(ready)], timeout=300))
            assert all(worker.is_alive() for worker in workers)
        finally:
            finished.set()
            for worker in workers:
                worker.join()
        result.update(totals)
        (OUT / 'listener-stress.json').write_text(json.dumps(result, indent=2))
        print(json.dumps(result))
        assert result['count'] >= 2000 and result['batches'] >= 100 and result['replies'] >= 10
        assert result['failures'] == 0 and result['errors'] == 0, result

if __name__ == '__main__':
    main()
