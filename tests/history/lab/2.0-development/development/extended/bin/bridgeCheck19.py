if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import ast,datetime
ob=w.parent/'check17/artifacts/v14'
old=read(dest/'release-source-comparison.json')
assert old['matching_installers']==10 and old['matching_key']
new=ob/'results'
for name in ('build-validation.json','builds.csv','package-check.json','local-network-repetitions.csv','release-network-summary.json'):
    a=new/name
    if name=='build-validation.json':assert read(a)['source']['source_digest']==old['delivered_tree_sha256']
    if name=='package-check.json':assert read(a)==read(dest/name)
    if name=='builds.csv':
        b=list(csv.DictReader(a.open(encoding='utf-8-sig')))
        assert len(b)==10 and all(q['sha256']==sha(release/q['filename'])and q['reproducible']=='True'and q['native_ELF64']=='3' for q in b)
    if name=='release-network-summary.json':assert read(a)['confirmed']
    target=dest/('release-'+name if not name.startswith('release-')else name)
    if target.exists():assert sha(a)==sha(target)
    else:target.write_bytes(a.read_bytes())

def lines(path):return [json.loads(l)for l in path.read_bytes().splitlines()]
def helper(t):
    g,=[n for n in ast.parse(t).body if isinstance(n,ast.FunctionDef) and n.name=='wait_status_tick']
    return ast.dump(g)
def phases(ls):
    return [json.loads(l[l.index('{'):])['status']for l in ls.splitlines() if l.startswith('PASS ')and 'netifd'in l]
def host(m,ref):
    assert m['id']==ref and m['stopped']and m['powered_off']and m['status']==0 and m['kvm']['enabled'],ref
    assert not any(m.get(k)for k in ('capture_error','export_error','end_error')),ref
    assert m['addon']=='late10'and m['integrity_rc']==0 and m['command'][m['command'].index('-nic')+1]=='none'
    return bool(m['ok']and m['test_rc']==0 and not m.get('error'))
def observed(w):
    assert w['expected']and set(w['results'])=={'4-tcp','4-udp','6-tcp','6-udp'}
    return [w['results'][k] for k in ('4-tcp','4-udp','6-tcp','6-udp')]
plans={'pendingCheck':10,'reachObserve':4,'reachReady':10,'ifupNoGuard':2,'ifupStopped':2,'ifupControl':2}
records=[];guests=[];fail=[];other=[];control=[];unfinished=[]
for campaign,total in plans.items():
    path=ob/'campaigns'/campaign/'progress.json'
    attempts=read(path);assert len(attempts)==total
    for r in attempts:
        job=campaign+'/'+str(r['index']).zfill(3)
        if r['state'] not in ('passed','review'):
            unfinished.append(job)
            continue
        root=ob/'runs'/r['ref'];d=root/'evidence';m=read(root/'manifest.json')
        assert r['args']==[m['fw'],'native016_pending','pws']and 'LAB-OK isolated' in log(d,'integrity'),job
        ok=host(m,r['ref']);ls=log(d,'test')
        assert ok==(not r['rc'])==(r['state']=='passed')==('Traceback'not in ls),job
        base=dict(job=job,firmware=m['fw'],run=r['ref'],passed=ok,manifest_sha256=sha(root/'manifest.json'),test_sha256=sha(d/'test.log'))
        if campaign in ('ifupNoGuard','ifupStopped'):
            assert not ok and ' in off' in ls and 'AssertionError'in ls and 'OBS 'not in ls and not (d/'log-gap-wire.jsonl').exists(),job
            other.append(dict(**base,diagnosis='Invalid controller precondition on the PID file before the first cycle. No traffic data.'))
            continue
        wire=lines(d/'log-gap-wire.jsonl')
        if campaign=='ifupControl':
            assert ok and 'PASS all eight post-DAD probes and unchanged configuration with Guard disabled' in ls,job
            assert 'PASS disabled, stopped, no worker present, no owned table' in ls and len(wire)==17
            assert all(observed(wire[0]))
            data=lines(d/'bridge-only.jsonl')
            assert len(data)==8
            for i,row in enumerate(data):
                early,settled=wire[2*i+1:2*i+3]
                assert early['phase']=='initial-sample-'+str(i)and settled['phase']=='ready-'+str(i)
                a,b=map(observed,(early,settled))
                assert row['i']==i and row['guard_off']and row['settled'] is not None and not row['settled']&0x48 and all(b)
                assert row['announced']<=row['launch']<=early['started']<=early['finished']<=row['finished']<=settled['started']
                control.append(dict(**base,trial=i,initial_delay_ms=round(1000*(row['launch']-row['announced']),2),initial_flags=row['observed'],tentative=bool(row['observed']is not None and row['observed']&0x40),v4_tcp=a[0],v4_udp=a[1],v6_tcp=a[2],v6_udp=a[3],ready_flags=row['settled'],ready_all_passed=all(b),guard_stopped=True,configuration_unchanged=True,wire_sha256=sha(d/'log-gap-wire.jsonl'),state_sha256=sha(d/'bridge-only.jsonl')))
            continue
        script=d/'legacy/executed.py';src=script.read_text()
        assert src.count(' wait_status_tick(before)')==src.count("['updated_uptime']>before")==4
        assert src.count("h.cmd('ifdown lan',40)")==src.count("h.cmd('ifup lan',40)")==2
        assert src.count("assert h.cmd('cat /var/run/proxy-guard/daemon.pid').strip()==pid")>=2
        assert helper(src)==helper((ob.parents[1]/'src/tests/native016_pending.py').read_text())
        assert len(wire)==2 or len(wire)==3 and not ok and wire[-1]['phase']=='follow-up-only',job
        assert all(observed(wire[0]));post=observed(wire[1])
        if ok:
            assert 'ALL PENDING POLICY AND REAL NETIFD CASES PASSED'in ls and 'PASS legacy VM assertions native016_pending 7'in ls
            assert ls.count('PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, True, True, True]')>=2 and all(post),job
            last,=[json.loads(l[l.index('{'):])['status']for l in ls.splitlines()if l.startswith('PASS interface recovery verifies fresh checks')]
            assert last['phase']=='disabled'and not last['enabled']and not last['firewall_present']
        else:
            assert campaign!='reachReady'and 'AssertionError: fresh IPv4/IPv6 TCP/UDP actual forwarding expected True:'in ls
            assert post[:2]==[True,True] and not all(post[2:])
            fail.append(job)
        trace=d/'router-ipv6.jsonl';entry=None;launch=None;delay=None
        if campaign!='pendingCheck':
            flags=lines(trace)
            assert all(x['table']and not x['dad_failed']and x['wait']==(campaign=='reachReady') for x in flags)
            ent=[x for x in flags if x['phase']=='entry'];go=[x for x in flags if x['phase']=='launch'];stop=[x for x in flags if x['phase']=='finished']
            assert len(go)==len(ent)==len(stop)==2
            for t,h,k,x in zip(ent,go,stop,wire):
                assert t['uptime']<=h['uptime']<=x['started']<=x['finished']<=k['uptime']
                if campaign=='reachReady':assert h['flags']is not None and not h['tentative']
            entry=ent[-1]['flags'];launch=go[-1]['flags'];delay=round(1000*(go[-1]['uptime']-ent[-1]['uptime']),2)
        guests.append(dict(**base,script_sha256=sha(script),wire_sha256=sha(d/'log-gap-wire.jsonl'),router_sha256=sha(trace)if trace.exists()else '',precheck=campaign=='reachReady',ipv6_flags_on_entry=entry,ipv6_flags_on_send=launch,wait_ms=delay,post_v4_tcp=post[0],post_v4_udp=post[1],post_v6_tcp=post[2],post_v6_udp=post[3]))
        s=phases(ls);assert len(s)==4
        for k in (0,2):
            f,g=s[k:k+2]
            assert f['phase']=='waiting_interface'and f['enforcement']=='unverified'
            assert f.get('interface_waiting')or k==2 and f['stale']
            assert not g['interface_waiting']and g['firewall_present']and g['updated_uptime']>f['updated_uptime']
            records.append(dict(**base,detector='paused'if k else 'active',down_uptime=f['updated_uptime'],up_uptime=g['updated_uptime'],down_phase=f['phase'],up_phase=g['phase'],down_verified=False,up_policy=g['enforcement'],cycle_recovered=True,same_detector_pid=True))
print('guests',len(guests),'cycles',len(records),'failures',fail,'other',len(other),'controlled',len(control),'unfinished',len(unfinished))
if os.getenv('INTERIM'):sys.exit()
assert not unfinished and len(guests)==24 and len(records)==48 and len(other)==4 and len(control)==16
assert len({r['run']for r in guests+control+other})==30
for arm in ('pendingCheck','reachReady'):
    assert collections.Counter((q['firmware'],q['detector'])for q in records if q['job'].startswith(arm+'/'))==collections.Counter({(fw,mode):5 for fw in ('ow24','ow25') for mode in ('active','paused')})
assert fail==['pendingCheck/005']
table('interface-recovery',records)
table('interface-runs',guests)
table('bridge-control',control)
table('bridge-preflight',other)
save('release-tests',dict(snapshot=old['delivered_tree_sha256'],release_manifest_sha256=sha(ob/'gnu17-set/SHA256SUMS'),guests=len(guests),interface_cycles=len(records),suspended_worker_cycles=24,release_package_matches=True,original_laboratory='boundary/001',post_disable_incomplete=fail,preflight_invalid=len(other),guard_stopped_cycles=len(control),early_loss_ipv6=sum(not(c['v6_tcp']and c['v6_udp'])for c in control),early_loss_ipv4=sum(not(c['v4_tcp']and c['v4_udp'])for c in control),verified_ready_cycles=sum(c['ready_all_passed']for c in control),scope='KVM OpenWrt 24 and 25. Active and paused worker, strict uptime increases. One earlier loss on the final two IPv6 probes after disabling. No address flags were sampled in the original attempt. The instrumented controls wait for the test router LAN address before sending without relaxing any per-probe timeout.'))
