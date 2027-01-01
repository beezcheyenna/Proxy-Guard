#!/usr/bin/env python3
"""Exercise the installed UDP probe through PassWall in the offline native fixture."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

out = Path('/mnt/pg-evidence')
assert out.is_mount() and all(Path(p).is_file() for p in ('/etc/pgvm-fixture', '/.proxy-guard-test-root'))
host = '9.9.9.9'
port = 15231


def run(*args):
    return sp.check_output(args, text=True, timeout=12)


def serve():
    assert host in run('ip', '-4', 'addr', 'show', 'lo')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind((host, port))
        server.settimeout(15)
        print('ready', flush=True)
        seen = {}
        while True:
            packet, remote = server.recvfrom(4096)
            length = packet[12]
            name = packet[13:13 + length].decode()
            seen[name] = seen.get(name, 0) + 1
            print(json.dumps([name, seen[name], time.monotonic(), packet[:2].hex(), remote[1]]), flush=True)
            if name == 'lost' or (name == 'retry' and seen[name] == 1):
                continue
            if name == 'late':
                if seen[name] > 1:
                    continue
                time.sleep(1.15)
            reply_id = packet[:2] if name != 'invalid' else bytes([packet[0] ^ 1, packet[1]])
            server.sendto(reply_id + b'\x81\x80' + packet[4:], remote)


def check():
    assert host in run('ip', 'netns', 'exec', 'pgwan', 'ip', '-4', 'addr', 'show', 'lo')
    for family in ('-4', '-6'):
        assert all('pgwan0' in row for row in run('ip', family, 'route', 'show', 'default').splitlines())
    with sp.Popen(['ip', 'netns', 'exec', 'pgwan', sys.executable, '-B', __file__, 'serve'],
                  stdout=sp.PIPE, text=True) as server:
        results = {}
        try:
            assert server.stdout.readline().strip() == 'ready'
            for name in ('normal', 'retry', 'late', 'invalid', 'lost', 'recovered'):
                probe = f"""
                package.path='/usr/lib/?.lua;'..package.path
                local n=require 'nixio'
                local poll,socket=n.poll,n.socket
                local timeouts,associations={{}},0
                n.poll=function(fds,ms)
                    local count,err=poll(fds,ms)
                    if count==false or count==0 then timeouts[#timeouts+1]=ms end
                    return count,err
                end
                n.socket=function(family,kind)
                    if kind=='stream' then associations=associations+1 end
                    return socket(family,kind)
                end
                local result=require('proxy-guard.udp').probe({{
                    socks_port=1070,udp_timeout=2,udp_server='{host}',
                    udp_port={port},udp_query='{name}.test'
                }})
                result.timeouts=timeouts
                result.associations=associations
                print(require('luci.jsonc').stringify(result))
                """
                results[name] = json.loads(run('lua', '-e', probe))
                print(name, results[name], flush=True)
        finally:
            server.terminate()
            rows = [json.loads(line) for line in server.communicate(timeout=5)[0].splitlines()]
            (out / 'udp-retry.json').write_text(json.dumps(dict(probes=results, received=rows), indent=2))
    for name, result in results.items():
        attempts = 2 if name in ('retry', 'late', 'lost') else 1
        expected = {'lost': 'udp_reply', 'invalid': 'dns_response'}.get(name, 'passed')
        received = [row for row in rows if row[0] == name]
        assert result['attempts'] == result['associations'] == attempts and len(received) == attempts, (name, received, result)
        assert result['code'] == expected and result['ok'] == (expected == 'passed'), result
        assert bool(result.get('timed_out')) == (name == 'lost'), result
        if attempts == 2:
            # Relay queuing affects arrival times. Inspect the actual poll
            # budget at the sender, then verify both packets at the peer.
            assert 0 < result['timeouts'][0] <= 1001 and sum(result['timeouts']) <= 2010
            assert received[0][3] == received[1][3] and received[0][2] < received[1][2]
        assert result['milliseconds'] < 2200, result
    assert results['lost']['milliseconds'] >= 1900
    print('PASS UDP retry, delayed response, wrong ID, full timeout and recovery')


if __name__ == '__main__':
    serve() if sys.argv[1:] == ['serve'] else check()
