#!/usr/bin/env python3
"""Observe kernel set membership and JSON expiry on actual isolated UDP."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time

out = Path('/mnt/pg-evidence')
assert out.is_mount() and Path('/.proxy-guard-test-root').is_file()
assert Path('/etc/pgvm-fixture').is_file()
product = os.getenv('PG_TEST_SET_EXPIRY_PRODUCT') == '1'
table = 'proxy_guard' if product else 'pg_lab_set_expiry'
gates = {'healthy_ifaces':'alive', 'service_ifaces':'service_alive',
         'heartbeat_ifaces':'heartbeat_alive', 'api_blocks':'api_blocked'} if product else {'gate':None}
service = 'service_ifaces' if product else 'gate'
lua_source = r"""
package.path='/usr/lib/?.lua;'..package.path
local json=require('luci.jsonc')
local state=require('proxy-guard.worker').table_state
-- Observe the same dump the worker consumes, including the native nft reader.
-- Running another query here can cross a kernel timeout boundary.
local captured,hooked
for index=1,128 do
    local name,prior=debug.getupvalue(state,index)
    if name=='nft_read' then
        hooked=debug.setupvalue(state,index,function(action,...)
            local status,output=prior(action,...)
            if action=='TZ=UTC0 nft -j list table inet proxy_guard' and status==0 then
                captured=json.parse(output)
            end
            return status,output
        end)
        break
    end
end
assert(hooked=='nft_read','expected the installed table_state nft reader')
local checked=state()
assert(checked.exists and not checked.error and captured and captured.nftables,'missing in-process nft dump')
print(json.stringify({dump=captured,
    alive={healthy_ifaces=checked.alive.lo==true,service_ifaces=checked.service_alive.lo==true,
        heartbeat_ifaces=checked.heartbeat_alive.lo==true,api_blocks=checked.api_blocked.lo==true}}))
"""
samples = []
traffic = []
stop = threading.Event()

def nft(*args, input=None):
    return subprocess.run(['nft', *args], input=input, text=True, capture_output=True,
                          check=True, timeout=12).stdout

def echo(server):
    server.settimeout(.2)
    while not stop.is_set():
        try:
            payload, sender = server.recvfrom(64)
            server.sendto(payload, sender)
        except socket.timeout:
            continue

def receive_nonce(client, nonce):
    # A previous echo can arrive after its timeout. It must never satisfy the
    # next probe or shift every subsequent reply by one sequence number.
    deadline = time.monotonic() + 0.07
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        client.settimeout(remaining)
        reply = client.recv(64)
        if reply == nonce:
            return True
        if not reply.isdigit() or int(reply) >= int(nonce):
            return False


def send(client):
    seq = 0
    while not stop.is_set():
        seq += 1
        sent = time.monotonic()
        nonce = str(seq).encode()
        try:
            client.settimeout(.07)
            client.send(nonce)
            received = receive_nonce(client, nonce)
        except OSError:
            received = False
        traffic.append({'seq': seq, 'sent': sent, 'finished': time.monotonic(), 'received': received})
        stop.wait(.04)

def run():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        server.bind(('127.0.0.1',0))
        port = server.getsockname()[1]
        client.connect(('127.0.0.1',port))
        if product:
            subprocess.run(['/etc/init.d/proxy-guard','stop'],check=True,capture_output=True,timeout=75)
        declarations = '\n'.join(f' set {name} {{ type ifname; flags timeout; }}' for name in gates)
        program = f'''
table inet {table} {{
{declarations}
 chain output {{
  type filter hook output priority -275; policy accept;
  ip daddr 127.0.0.1 udp dport {port} oifname @{service} counter accept
  ip daddr 127.0.0.1 udp dport {port} counter drop
 }}
}}
'''
        nft('-f','-',input=program)
        workers = [threading.Thread(target=echo, args=(server,)),
                   threading.Thread(target=send,args=(client,))]
        try:
            for worker in workers:
                worker.start()
            stop.wait(.6)
            for case in range(12):
                started = time.monotonic()
                nft('-f','-',input=''.join(f'add element inet {table} {name} {{ "lo" timeout 4s }}\n'
                                            for name in gates))
                committed = time.monotonic()
                deadline = committed + 4.6
                while time.monotonic() < deadline:
                    before = time.monotonic()
                    if product:
                        q=subprocess.run(['lua','-e',lua_source],text=True,capture_output=True,timeout=15)
                        assert q.returncode==0, q.stderr[-600:]
                        measured=json.loads(q.stdout)
                        rows=measured['dump']['nftables']
                    else:
                        rows = json.loads(nft('-j','list','set','inet',table,service))['nftables']
                        measured={}
                    after = time.monotonic()
                    sets={row['set']['name']:row['set'].get('elem',[]) for row in rows if 'set' in row}
                    assert set(gates).issubset(sets), (sorted(gates), sorted(sets))
                    samples.append({'case':case,'add_started':started,'add_returned':committed,
                                    'query_start':before,'query_finish':after,'entries':sets.get(service,[]),
                                    'sets':sets,'guard_listed_live':measured.get('alive')})
                    stop.wait(.06)
            counters = json.loads(nft('-j','list','table','inet',table))
        finally:
            stop.set()
            for worker in workers:
                worker.join(timeout=4)
            nft('delete','table','inet',table)
    return counters

counters=run()
zeros=[]
for row in samples:
    if not any(entry.get('elem',entry).get('expires')==0 for entry in row['entries'] if isinstance(entry,dict)):
        continue
    echoed=[entry for entry in traffic if entry['received'] and
            row['query_finish']<=entry['sent']<=row['query_finish']+.5]
    zeros.append({'case':row['case'],'sample_time':row['query_finish'],
                  'echoes_after_json_zero':echoed[:3]})
observed=any(row['echoes_after_json_zero'] for row in zeros)
mapped={'zero':0,'missing':0,'wrong':[]}
if product:
    for row in samples:
        alive=row['guard_listed_live']
        for name, entries in row['sets'].items():
            if not entries:
                mapped['missing']+=1
            elif any(entry.get('elem',entry).get('expires')==0 for entry in entries if isinstance(entry,dict)):
                mapped['zero']+=1
            if alive[name] != bool(entries):
                mapped['wrong'].append({'case':row['case'],'time':row['query_finish'],'set':name,
                                        'actual':entries,'worker_active':alive[name]})
result={'observed_json_zero_with_live_wire':observed,'zero_expiry_samples':zeros,
        'parsing_product_result':mapped,'samples':samples,'traffic':traffic,'final_rule_counters':counters}
(out/'set-expiry-precision.json').write_text(json.dumps(result,indent=2)+'\n')
assert any(row['received'] for row in traffic) and any(not row['received'] for row in traffic)
print('PASS timed nftables membership measured against actual isolated UDP',len(samples),len(traffic),
      'zero_with_live_wire='+str(observed),flush=True)
if product:
    assert observed and mapped['zero']>0 and mapped['missing']>0, 'native expiry boundary was not captured'
    assert not mapped['wrong'], 'installed worker disagrees with timed sets in a genuine nftables dump'
    print('PASS installed worker distinguishes a live zero-second element from an expired missing element',
          mapped['zero'],mapped['missing'],flush=True)
