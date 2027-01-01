#!/usr/bin/env python3
'''Exercise missing/rotated client logs and event-log I/O failures with native proxy clients.'''
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import concurrent.futures, fcntl, json, os, subprocess, time
from pathlib import Path
from native_heartbeat_api import run, state, wait

OUT=Path('/mnt/pg-evidence')
DIR=Path('/var/run/proxy-guard')
assert OUT.is_mount() and Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
checks=[]

def ok(value,description):
    assert value,description
    checks.append(description)
    print('PASS '+description,flush=True)

def observed(label):
    s=state()
    with (OUT/'log-gap-status.jsonl').open('a') as f:
        f.write(json.dumps({'label':label,'up':time.monotonic(),'status':s})+'\n')
    return s

def eligible(fn,label,seconds=70):
    s=wait(lambda: (s if fn(s) else False) if (s:=observed(label)) else False,seconds)
    ok(True,label)
    return s

def data(must_pass, phase, verify=True):
    started=time.monotonic()
    code=r'''
import json,socket,sys
family,proto=sys.argv[1:]
s=socket.socket(socket.AF_INET6 if family=='6' else socket.AF_INET,
                socket.SOCK_DGRAM if proto=='udp' else socket.SOCK_STREAM)
try:
 s.settimeout(1.5)
 s.bind(('fd77:88::2' if family=='6' else '10.77.0.2',0))
 s.connect(('2001:4860:99::9' if family=='6' else '9.9.9.9',23456))
 s.sendall(b'actual-gap-evidence')
 print(json.dumps(s.recv(64)==b'actual-gap-evidence'))
except OSError:
 print('false')
'''
    paths=[(family,proto) for family in ('4','6') for proto in ('tcp','udp')]
    def probe(pair):
        return json.loads(run('ip','netns','exec','pglan','python3','-c',code,*pair))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        result=list(pool.map(probe,paths))
    with (OUT/'log-gap-wire.jsonl').open('a') as stream:
        stream.write(json.dumps({'phase':phase,'started':started,'finished':time.monotonic(),
                                 'expected':must_pass,'results':dict(zip(('4-tcp','4-udp','6-tcp','6-udp'),result))})+'\n')
    if verify:
        ok(result==[must_pass]*len(paths),f'fresh IPv4/IPv6 TCP/UDP actual forwarding expected {must_pass}: {result}')
    return result

CLIENT_TABLES={'passwall':'passwall','nikki':'nikki','homeproxy':'fw4'}


def snapshot_listeners_and_rules(client,port):
    for proc in ('tcp','tcp6'):
        lines=Path('/proc/net',proc).read_text().splitlines()
        (OUT/f'log-gap-{proc}.txt').write_text('\n'.join(
            [lines[0]]+[line for line in lines[1:] if line.split()[1].endswith(f':{port:04X}')])+'\n')
    for name,args in (
        ('listeners',['netstat','-lnpt']),
        ('rules',['nft','-j','-t','list','table','inet',CLIENT_TABLES[client]]),
        ('socks-owner',['ucode','/usr/lib/proxy-guard/inspect-services.uc','socks_owner',client,str(port)])
    ):
        try:
            p=subprocess.run(args,capture_output=True,text=True,timeout=12)
            evidence=f'returncode={p.returncode}\n'+p.stdout+p.stderr
        except (OSError,subprocess.TimeoutExpired) as error:
            evidence=repr(error)+'\n'
        (OUT/f'log-gap-{name}.txt').write_text(evidence)


def native_profile(client):
    return json.loads(run('ucode','/usr/lib/proxy-guard/inspect-client.uc',client))


def snapshot_native_routing(client,phase):
    commands={
        'nft':['nft','-j','-a','-t','list','table','inet',CLIENT_TABLES[client]],
        'links':['ip','-j','-d','link','show'],
    }
    for family in ('4','6'):
        commands[f'ip{family}-rule']=['ip','-j','-'+family,'rule','show']
        commands[f'ip{family}-route']=['ip','-j','-'+family,'route','show','table','all']
    records={}
    for name,args in commands.items():
        p=subprocess.run(args,text=True,capture_output=True,timeout=10)
        try:
            value=json.loads(p.stdout)
        except ValueError:
            value=None
        target=OUT/f'log-gap-{phase}-{name}.json'
        if p.returncode==0 and value is not None:
            target.write_text(p.stdout)
        else:
            target.write_text(json.dumps({'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr},indent=2)+'\n')
        records[name]={'exit':p.returncode,'json':value is not None}
    return records


def use_nft_batch(batch):
    subprocess.run(['nft','-f','-'],input=batch,text=True,check=True,timeout=15)


def passwall_table():
    return json.loads(run('nft','-a','-j','list','table','inet','passwall'))


DATA_DISPATCH={'PSW_MANGLE','PSW_MANGLE_V6'}
LOCAL_DISPATCH={'PSW_DNS','PSW_DIVERT'}


def prerouting_jumps(table):
    hooks={item['chain']['name'] for item in table['nftables']
           if item.get('chain',{}).get('hook')=='prerouting'}
    return [(rule['chain'],rule['handle'],expr['jump']['target'])
            for item in table['nftables'] if (rule:=item.get('rule')) and rule['chain'] in hooks
            for expr in rule['expr'] if 'jump' in expr]


def capture_partial_rules(label):
    table=passwall_table()
    (OUT/f'log-gap-{label}.json').write_text(json.dumps(table,indent=2)+'\n')
    targets={target for _,_,target in prerouting_jumps(table)}
    assert LOCAL_DISPATCH<=targets and DATA_DISPATCH.isdisjoint(targets),targets


def pause_data_dispatch():
    before=passwall_table()
    jumps=prerouting_jumps(before)
    targets={target for _,_,target in jumps}
    assert (DATA_DISPATCH|LOCAL_DISPATCH)<=targets,targets
    (OUT/'log-gap-before-partial.json').write_text(json.dumps(before,indent=2)+'\n')
    batch=''.join(f'delete rule inet passwall {chain} handle {handle}\n'
                  for chain,handle,target in jumps if target in DATA_DISPATCH)
    use_nft_batch(batch)
    capture_partial_rules('partial')


def guard_table(label):
    value=json.loads(run('nft','-j','list','table','inet','proxy_guard'))
    (OUT/f'log-gap-guard-{label}.json').write_text(json.dumps(value,indent=2)+'\n')
    return sum(expr['counter']['packets'] for item in value['nftables']
               if item.get('rule',{}).get('comment') in ('proxy-guard:services','proxy-guard:permit')
               for expr in item['rule']['expr'] if 'counter' in expr)


def verify_partial_dispatch(blocked):
    def settled(status):
        log=status.get('fast_watch',{}).get('log_watch',{})
        return log.get('readiness') in ('dispatch_unverified','ready') or status.get('enforcement')=='allowing'
    initial=eligible(settled,'the watcher assesses the live partially loaded client table',60)
    before=guard_table('before-partial-wire')
    end=time.monotonic()+12
    samples=[]
    while time.monotonic()<end:
        wire=data(False,'during partial client rule load',verify=False)
        status=observed('hold while client data dispatch is absent')
        samples.append((wire,status))
    after=guard_table('after-partial-wire')
    capture_partial_rules('partial-final')
    failure=initial.get('fast_watch',{}).get('log_watch',{}).get('readiness')
    ok(failure=='dispatch_unverified' and initial.get('enforcement')=='blocked',
       f'partial client rules require data dispatch before recovery: {failure}')
    ok(samples and all(wire==[False]*4 for wire,_ in samples) and after>before,
       'the actual guard drops traffic while the client data dispatch is absent')
    ok(all(status.get('enforcement')=='blocked' and
           status.get('last_success_at')==blocked.get('last_success_at') for _,status in samples),
       'no probe or release advances while only DNS and diversion remain')


def main():
    client=os.environ.get('PG_TEST_LOG_CLIENT','passwall')
    variant=os.environ.get('PG_TEST_LOG_VARIANT')
    expect_tun=os.environ.get('PG_TEST_LOG_TUN')=='1'
    assert client in CLIENT_TABLES and (client=='passwall' or variant=='missing'),(client,variant)
    if client!='passwall':
        profile=wait(lambda: (p if p.get('available') and p.get('socks_port') else False)
                     if (p:=native_profile(client)) else False,60)
        (OUT/'log-gap-native-profile.json').write_text(json.dumps(profile,indent=2)+'\n')
        evidence=snapshot_native_routing(client,'baseline')
        ok(all(item['exit']==0 and item['json'] for item in evidence.values()),
           'native proxy nftables JSON and IPv4/IPv6 policy routes are readable')
        if expect_tun:
            ok(all(profile['required'][name] and any(item.get('tun') for item in profile['checks'][name])
                   for name in ('tcp','udp')), 'the actual client profile requires TUN for TCP and UDP')
    setup=Path(__file__).with_name('native_log_recovery_setup.py')
    prepared=subprocess.run(['python3','-B',str(setup),client,str(OUT/'setup-log-gap')],timeout=165)
    assert prepared.returncode==0,(OUT/'setup-log-gap'/'complete.json').read_text()
    normal=eligible(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch') or {}).get('phase')=='normal',
                    'real proxy, listeners and forward chains are healthy before a log failure',135)
    data(True,'baseline')
    if os.environ.get('PG_TEST_UDP_EVIDENCE')=='1':
        def paired_sample():
            raw=json.loads((DIR/'status.json').read_text())
            udp=raw.get('udp_probe',{})
            proof=raw.get('evidence',{})
            return raw if (udp.get('ok') and udp.get('round')==raw.get('last_probe_id') and
                           udp.get('https_uptime')==raw.get('last_https_uptime') and
                           udp['checked_uptime']>=udp['https_uptime'] and
                           proof.get('expires',float('inf'))<=udp['expires_uptime']) else False
        sample=wait(paired_sample,35)
        (OUT/'udp-https-paired.json').write_text(json.dumps(
            {k:sample[k] for k in ('udp_probe','last_probe_id','last_https_uptime','last_https_at','last_success_at')},
            indent=2)+'\n')
        ok(True,'a successful real UDP sample and its HTTPS observation carry a shared round and original expiry')
    profile=native_profile(client)
    raw=json.loads((DIR/'status.json').read_text())
    snapshot_listeners_and_rules(client,raw['fast_config']['socks_port'])
    if client!='passwall':
        log=normal.get('fast_watch',{}).get('log_watch',{})
        ok(log.get('available') is True,'the watcher is attached to the actual upstream journal')
        owner=json.loads(run('ucode','/usr/lib/proxy-guard/inspect-services.uc','socks_owner',
                             client,str(raw['fast_config']['socks_port'])))
        (OUT/'log-gap-native-socks-owner.json').write_text(json.dumps(owner,indent=2)+'\n')
        ok(owner and owner['client']==client,'the actual upstream proxy owns the SOCKS listener')

    path=Path(profile['log_path'])
    assert path.is_file()
    first=normal['last_success_at']
    debug=DIR/'fast-events.jsonl'
    if variant=='stopped_then_missing':
        with path.open('a') as stream:
            stream.write(time.strftime('%Y-%m-%d %H:%M:%S')+': Clearing and closing related programs and cache complete.\n')
        eligible(lambda s:s.get('fast_watch',{}).get('log_watch',{}).get('trigger_event')=='stopped',
                 'native lifecycle log observes a stop entry before it loses the journal',20)
    missing=variant in ('missing','stopped_then_missing')
    if variant in ('rules_unavailable','rules_partial'):
        rules=OUT/'log-gap-saved-table.nft'
        rules.write_text(run('nft','-n','list','table','inet','passwall'))
        if variant=='rules_partial':
            pause_data_dispatch()
        else:
            run('nft','delete','table','inet','passwall')
    # The genuine stop event may reopen the event file. Replace it only after
    # that event, while the real watcher is between ticks.
    with open('/var/lock/proxy-guard-fast.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        debug.unlink(missing_ok=True)
        if missing:
            debug.mkdir()
            (debug/'can-not-remove').touch()
            path.rename(path.with_suffix('.lab-removed'))
        else:
            os.mkfifo(debug)
            with path.open('ab') as f:
                f.write(b'fixture filler line, no lifecycle completion\n'*2350)
    def closed_due_to_gap(s):
        log=(s.get('fast_watch') or {}).get('log_watch') or {}
        return s['enforcement']=='blocked' and (not missing or log.get('available') is False) and (
            log.get('pending') or s.get('probe_waiting')=='log_wait')
    blocked=eligible(closed_due_to_gap,'new log gap closes access and identifies why network probes are waiting',22)
    data(False,'blocked after journal gap')
    ok(blocked.get('last_success_at',0)>=first,'diagnostics retain the time of the last successful actual probe')
    if variant=='rules_unavailable':
        refused=eligible(lambda s:s.get('enforcement')=='blocked' and
            s.get('fast_watch',{}).get('log_watch',{}).get('readiness')=='rule_read_failed',
            'verified service and SOCKS socket alone cannot release a gap with missing forwarding rules',60)
        ok(refused.get('last_success_at')==blocked.get('last_success_at'),
           'no external probe result advances while required forwarding rules are missing')
        run('nft','-f',str(rules))
    if variant=='rules_partial':
        try:
            verify_partial_dispatch(blocked)
        finally:
            use_nft_batch('delete table inet passwall\n'+rules.read_text())
    eligible(lambda s:(s.get('fast_watch',{}).get('log_watch',{}) or {}).get('verifying') is True,
        'router verifies actual process, owned SOCKS socket and nft forwarding rules',65)
    if client!='passwall':
        evidence=snapshot_native_routing(client,'verifying')
        ok(all(item['exit']==0 and item['json'] for item in evidence.values()),
           'live upstream nftables and both policy routing families were captured during recovery')
    recovered=eligible(lambda s:s.get('enforcement')=='allowing' and s.get('last_probe_ok') is True and
        s.get('last_probe_id',0)>blocked.get('last_probe_id',0) and
        s.get('last_success_at',0)>blocked['last_success_at'],
        'real traffic reopens only once a new proxied probe succeeds without a completion line',100)
    data(True,'recovered with new probe')
    fast=(recovered.get('fast_watch') or {}).get('log_watch') or {}
    warning=json.loads((DIR/'log-warning-fast-events.json').read_text())
    (OUT/'log-gap-warning.json').write_text(json.dumps(warning,indent=2)+'\n')
    ok(not fast.get('pending') and warning.get('source')=='fast-events' and warning.get('operation')=='append',
        'fast event log failure is independent of progress and gate recovery')
    if client!='passwall':
        lines=run('logread').splitlines()
        notices=[line for line in lines if 'proxy-guard:' in line and '代理日志存在缺口' in line]
        (OUT/'log-gap-recovery-notice.txt').write_text('\n'.join(notices)+'\n')
        ok(notices,'native recovery notice reports locally verified prerequisites and a new probe after a gap')

if __name__=="__main__":
 try:
     main()
     (OUT/'log-gap-result.json').write_text(json.dumps({'pass':True,'checks':checks},indent=2))
 except BaseException as error:
     (OUT/'log-gap-result.json').write_text(json.dumps({'pass':False,'checks':checks,'error':repr(error)},indent=2))
     raise
