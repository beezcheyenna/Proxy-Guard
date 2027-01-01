#!/usr/bin/env python3
"""Native scheduled forwarding experiment; only in a fresh private PassWall VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import concurrent.futures, json, os, signal, socket, subprocess, sys, time
from pathlib import Path

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
assert Path('/mnt/pg-evidence').is_mount()
OUT=Path('/mnt/pg-evidence')
PERSISTENT=('4-tcp','4-udp','6-tcp','6-udp')
SOURCE={'4':'10.77.0.2','6':'fd77:88::2'}
REPLY_TIMEOUT=2.0
LATENCY_THRESHOLD=.75
PACE=int(os.getenv('PG_TEST_TRAFFIC_PACE','1'))
assert PACE in (1,4),PACE

def endpoint(label):
    family,proto=label.split('-')
    host='9.9.9.9' if family=='4' else '2001:4860:99::9'
    sock=socket.socket(socket.AF_INET if family=='4' else socket.AF_INET6,
                       socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
    try:
        sock.settimeout(REPLY_TIMEOUT)
        if proto=='tcp':sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        sock.bind((SOURCE[family],0))
        sock.connect((host,23456))
        assert sock.getsockname()[0]==SOURCE[family]
        return sock
    except BaseException:
        sock.close()
        raise

def receive(sock,value,buffer):
    deadline=time.monotonic()+REPLY_TIMEOUT
    skipped=0
    while time.monotonic()<deadline:
        try:
            sock.settimeout(max(.005,deadline-time.monotonic()))
            payload=sock.recv(len(value)-len(buffer))
        except socket.timeout:
            return False,buffer,skipped,'deadline'
        if not payload:return False,buffer,skipped,'closed'
        buffer+=payload
        if len(buffer)<len(value):continue
        if buffer==value:return True,b'',skipped,None
        if sock.type==socket.SOCK_STREAM or len(buffer)==len(value):skipped+=1
        buffer=b''
    return False,buffer,skipped,'deadline'

def client(label,kind,duration,start):
    period=PACE*(.012 if kind=='existing' else .06)
    result={'label':label,'type':kind,'period':period,'samples':0,'failures':0,
            'start':start,'elapsed':0,'first_rtt_ms':None,'max_rtt_ms':0,'socket':None,'late_frames':0,'over_750ms':0,
            'expected_source':SOURCE[label.split('-')[0]],'observed_source':None}
    persistent=endpoint(label) if kind=='existing' else None
    buffer=b''
    if persistent:
        result['socket']=persistent.getsockname()
        result['observed_source']=result['socket'][0]
        seed=f'{label}:{kind}:0000000'.encode()
        persistent.sendall(seed)
        delivered,buffer,_,cause=receive(persistent,seed,buffer)
        assert delivered,(label,'baseline data not received',cause)
    data=OUT/f'{label}-{kind}.jsonl'
    with data.open('w',buffering=64*1024) as file:
        expected=time.monotonic()+duration
        while time.monotonic()<expected:
            at=time.monotonic()
            work=persistent
            nonce=f'{label}:{kind}:{result["samples"]+1:07}'.encode()
            error=None
            late=0
            try:
                if work is None:
                    work=endpoint(label)
                    result['observed_source']=work.getsockname()[0]
                work.settimeout(REPLY_TIMEOUT)
                work.sendall(nonce)
                delivered,buffer,late,error=receive(work,nonce,buffer)
            except OSError as issue:error=repr(issue)
            finally:
                if persistent is None and work is not None:work.close();buffer=b''
            rtt=(time.monotonic()-at)*1000
            result['samples']+=1
            result['failures']+=int(error is not None)
            result['late_frames']+=late
            result['over_750ms']+=int(rtt>LATENCY_THRESHOLD*1000)
            result['max_rtt_ms']=max(result['max_rtt_ms'],rtt)
            if result['first_rtt_ms'] is None:result['first_rtt_ms']=rtt
            file.write(json.dumps({'up':at,'seq':result['samples'],'ms':round(rtt,3),'error':error,'late':late})+'\n')
            time.sleep(result['period'])
    if persistent:persistent.close()
    result['elapsed']=time.monotonic()-start
    return result

def streams(seconds):
    start=time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures=[pool.submit(client,label,kind,seconds,start) for label in PERSISTENT for kind in ('existing','new')]
        return [future.result() for future in futures]

def process_ticks():
    processes={}
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            cmd=path.with_name('cmdline').read_bytes().split(b'\0')
            executable=tuple(x.decode(errors='replace') for x in cmd[:3])
            if not any('/usr/libexec/proxy-guard'==x or '/usr/lib/proxy-guard' in x or '/etc/init.d/proxy-guard'==x for x in executable):
                continue
            stat=path.read_text().split(') ',1)[1].split()
            processes[path.parent.name+':'+stat[19]]={
                'cmd':executable,'ticks':int(stat[11])+int(stat[12]),
                'waited_children_ticks':int(stat[13])+int(stat[14]),'parent_pid':stat[1]}
        except (OSError,IndexError):pass
    cpu=Path('/proc/stat').read_text().splitlines()[0].split()[1:]
    return {'up':time.monotonic(),'wall':time.time(),'cpus':os.cpu_count(),'hz':os.sysconf('SC_CLK_TCK'),
            'guest_cpu_ticks':list(map(int,cpu)),'processes':processes}

def run(*args):
    return subprocess.run(args,text=True,capture_output=True,check=True,timeout=60).stdout

def data_plane(label,disabled):
    if disabled:
        tables=json.loads(run('nft','-j','list','tables'))['nftables']
        assert not any(row.get('table',{}).get('name')=='proxy_guard' for row in tables)
        data=tables
    else:
        data=json.loads(run('nft','-a','-j','list','table','inet','proxy_guard'))['nftables']
    (OUT/f'nft-{label}.json').write_text(json.dumps(data,indent=2))
    counters=[{'id':row['rule']['handle'],'chain':row['rule']['chain'],'tag':row['rule'].get('comment'),'packets':expr['counter']['packets']}
              for row in data if 'rule' in row and row['rule']['chain'] in ('schedule_gate','decision','reply_decision')
              for expr in row['rule']['expr'] if 'counter' in expr]
    elements={row['set']['name']:row['set'].get('elem') for row in data if 'set' in row}
    return {'uptime':time.monotonic(),'counters':counters,
            'interval':elements.get('healthy_times'),'permit':elements.get('healthy_ifaces'),
            'scope':{'sources4':elements.get('sources4'),'sources6':elements.get('sources6')}}

def main():
    from native_heartbeat_api import confirm_change, state, wait
    assert not any(x.get('dev')!='pgwan0' for x in json.loads(run('ip','-j','route','show','default')))
    p=json.loads(run('ucode','/usr/lib/proxy-guard/inspect-client.uc','passwall'))
    assert p['available'] and p['socks_port'] and p['proxy_ports'],p
    disabled=os.getenv('PG_TEST_COMPARE_MODE')=='disabled'
    expected='off' if disabled else 'allowing'
    values={'enabled':'0' if disabled else '1','setup_complete':'1','mode':'guard','check_mode':'web','proxy_client':'passwall','client_auto_ports':'0',
        'passwall_watch':'0','boot_guard':'0','startup_grace':'0','interval':'5','timeout':'3','fail_threshold':'1','recover_threshold':'1','exit_check':'0',
        'self_heal':'0','api_enabled':'0','udp_check':'0','schedule_enabled':'1','schedule_repeat':'daily','schedule_utc_offset':'+00:00'}
    now=int(time.time())
    for k,v in [('schedule_start',now+7200),('schedule_end',now+9000)]:values[k]=time.strftime('%H:%M:%S',time.gmtime(v))
    values['socks_port']=str(p['socks_port'])
    script=''.join(f"set proxy_guard.main.{key}='{val}'\n" for key,val in values.items())
    lists={'interfaces':['br-lan'],'sources4':['10.77.0.2/32'],'sources6':['fd77:88::2/128'],
        'local4':['10.77.0.0/24'],'local6':['fd77:88::/64'],'proxy_ports':[str(q) for q in p['proxy_ports']],
        'dns_ports':[str(q) for q in sorted(set(p['dns_ports'])|{53})],
        'targets':['https://www.gstatic.com/generate_204|204','https://connectivity-check.ubuntu.com/generate_204|204']}
    for k,seq in lists.items():
        script+=f'delete proxy_guard.main.{k}\n'
        script+=''.join(f"add_list proxy_guard.main.{k}='{v}'\n" for v in seq)
    subprocess.run(['uci','-q','batch'],input=script+'commit proxy_guard\n',text=True,check=True)
    confirm_change()
    initial=wait(lambda: (s if s['enforcement']==expected else False) if (s:=state()) else False,70)
    if not disabled:
        assert initial.get('sources4')==[SOURCE['4']+'/32'] and initial.get('sources6')==[SOURCE['6']+'/128'],initial
    print('PASS actual PassWall forwarding ready with protection '+expected,flush=True)
    (OUT/'runtime-profile.json').write_text(json.dumps(p))
    idle_initial=process_ticks()
    time.sleep(24)
    idle_final=process_ticks()
    with (OUT/'nft-monitor.log').open('w') as watch:
        watcher=subprocess.Popen(['nft','monitor'],stdout=watch,stderr=subprocess.STDOUT)
        captures=[]
        try:
            for name,prefix,interface in [('lan',[],'br-lan'),
                                          ('peer',['ip','netns','exec','pgwan'],'any')]:
                stderr=(OUT/f'{name}-wire-capture.txt').open('w')
                captures.append((subprocess.Popen(prefix+['tcpdump','-n','-i',interface,'-B','4096',
                        '-s','192','-w',str(OUT/f'{name}-wire.pcap'),'port','23456'],stderr=stderr),stderr))
            time.sleep(.7)
            assert all(process.poll() is None for process,_ in captures),'both packet captures must be running'
            before=data_plane('before',disabled);cpu0=process_ticks()
            traffic=subprocess.Popen(['ip','netns','exec','pglan','python3','-B',__file__,'send','65'],
                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            samples=[before]
            end=time.monotonic()+78
            with (OUT/'sampled.jsonl').open('w') as file:
                while traffic.poll() is None and time.monotonic()<end:
                    time.sleep(2)
                    snapshot=state()
                    file.write(json.dumps(snapshot)+'\n');file.flush()
                    samples.append({'uptime':time.monotonic(),'enforcement':snapshot['enforcement'],
                       'probe':snapshot.get('last_probe'),'probe_at':snapshot.get('last_probe_at'),
                       'probe_ok':snapshot.get('last_probe_ok'),'probe_targets':snapshot.get('probes'),
                       'permit':snapshot.get('permit')})
            stdout,stderr=traffic.communicate(timeout=10)
            assert traffic.returncode==0,(traffic.returncode,stdout,stderr)
            streams=json.loads(stdout)
            after=data_plane('after',disabled);cpu1=process_ticks()
            assert all(r['samples']>60 and r['observed_source']==r['expected_source'] for r in streams),streams
            final=state()
            # Let libpcap deliver its last partially filled buffer before SIGINT.
            # The timed traffic, CPU and rule snapshots have already finished.
            time.sleep(2)
            assert all(process.poll() is None for process,_ in captures),'packet capture stopped before drain'
        finally:
            if watcher.poll() is None:
                watcher.terminate()
                watcher.wait(timeout=10)
            for process,stderr in captures:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    process.wait(timeout=10)
                stderr.close()
    for process,stderr in captures:
        stats=Path(stderr.name).read_text().splitlines()
        assert process.returncode==0 and '0 packets dropped by kernel' in stats,(process.returncode,stats[-4:])
    lines=(OUT/'nft-monitor.log').read_text().splitlines()
    operations={'interval_mentions':sum('healthy_times' in line for line in lines),'permit_mentions':sum('healthy_ifaces' in line for line in lines)}
    CPU={'before':cpu0,'after':cpu1}
    result={'streams':streams,'before':before,'after':after,'samples':samples,'nft_monitor':operations,
            'cpu':CPU,'idle_cpu':{'before':idle_initial,'after':idle_final},
            'reply_deadline_seconds':REPLY_TIMEOUT,'traffic_pace_factor':PACE,'plugin_disabled':disabled}
    (OUT/'traffic-comparison.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({'traffic':streams,'kernel_counts':[before['counters'],after['counters']],'operations':operations}),flush=True)
    assert final['enforcement']==expected and initial['enforcement']==expected
    if os.environ.get('PG_TEST_FIXED')=='1' and not disabled:
        assert before['interval']==after['interval'] and operations['interval_mentions']==0,operations
        assert operations['permit_mentions']>0,'no observed health renewals during the 65 second measurement'
        assert before['counters']==after['counters'],'the owned protect rules dropped packets outside the schedule'
        assert sum(row['failures'] for row in streams)==0,streams

if __name__=='__main__':
    if sys.argv[1:2]==['send']:
        print(json.dumps(streams(float(sys.argv[2]))),flush=True)
    else:
        main()
