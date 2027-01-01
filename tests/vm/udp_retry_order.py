#!/usr/bin/env python3
"""Queue a late valid UDP reply and a SOCKS retry response on loopback.
Only our own short-lived Lua client is paused. No packet leaves the guest.
"""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import os
import signal
import socket
import subprocess
from contextlib import ExitStack
from pathlib import Path

CLIENT = """
local n=require 'proxy_guard_native'
local r,d=n.udp_probe({socks_port=tonumber(os.getenv('TEST_PORT')),udp_timeout=1,
    udp_server='203.0.113.53',udp_port=53,udp_query='ok.test'})
print(r.code,r.ok,r.attempts,d.associations,r.timed_out==true)
"""

def exact(s, n):
    data = bytearray()
    while len(data)<n:
        chunk = s.recv(n-len(data))
        if not chunk:
            raise EOFError('short control request')
        data.extend(chunk)
    return bytes(data)

def one(mode):
    with ExitStack() as ctx:
        listen=ctx.enter_context(socket.socket())
        listen.bind(('127.0.0.1',0))
        listen.listen(2)
        listen.settimeout(3)
        relay=ctx.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        relay.bind(('127.0.0.1',0))
        relay.settimeout(3)
        env=dict(os.environ,TEST_PORT=str(listen.getsockname()[1]))
        proc=ctx.enter_context(subprocess.Popen([env.get('LUA','lua'),'-e',CLIENT],
                            stdout=subprocess.PIPE,text=True,env=env))
        def accept():
            s=ctx.enter_context(listen.accept()[0])
            s.settimeout(2)
            assert exact(s,3)==bytes([5,1,0])
            return s
        try:
            first=accept()
            first.sendall(bytes([5,0]))
            assert exact(first,10)==bytes([5,3,0,1])+bytes(6)
            first.sendall(bytes([5,0,0,1])+bytes(4)+relay.getsockname()[1].to_bytes(2,'big'))
            packet,peer=relay.recvfrom(4096)
            assert packet[:10]==bytes([0,0,0,1,203,0,113,53,0,53])
            retry=accept()
            # Both events must be queued before the waiting client runs again.
            if mode=='associate-denied':
                retry.sendall(bytes([5,0]))
                assert exact(retry,10)==bytes([5,3,0,1])+bytes(6)
            proc.send_signal(signal.SIGSTOP)
            pid,status=os.waitpid(proc.pid,os.WUNTRACED)
            assert pid==proc.pid and os.WIFSTOPPED(status)
            if mode=='denied':
                retry.sendall(bytes([5,255]))
            elif mode=='partial':
                retry.sendall(bytes([5]))
                retry.shutdown(socket.SHUT_WR)
            elif mode=='associate-denied':
                retry.sendall(bytes([5,1,0,1])+bytes(6))
            elif mode=='eof':
                retry.shutdown(socket.SHUT_WR)
            else:
                assert mode=='stall'
            relay.sendto(packet[:12]+bytes([129,128])+packet[14:],peer)
            proc.send_signal(signal.SIGCONT)
            output=proc.communicate(timeout=3)[0].split()
            assert proc.returncode==0
            return output
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

def main():
    assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
    failures=0
    for mode in ('denied','partial','associate-denied','eof','stall'):
        expected={'denied':'socks_method','partial':'socks_method',
                  'associate-denied':'socks_associate'}.get(mode,'passed')
        output=one(mode)
        ok=output==[expected,str(expected=='passed').lower(),'1','2','false']
        print('PASS' if ok else 'FAIL',mode,'expected',expected,'received',*output,flush=True)
        failures+=int(not ok)
    assert not failures, failures

if __name__=='__main__':
    main()
