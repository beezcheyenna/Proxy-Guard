if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'ready20';release=o/'gnu17-set'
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
ob=w.parent/'qual17/artifacts/v14'
old=read(dest/'release-source-comparison.json')
assert old['matching_installers']==10 and old['matching_key']
new=ob/'results'
for name in ('build-validation.json','builds.csv','package-check.json','local-network-repetitions.csv','release-network-summary.json'):
    a=new/name
    if name=='build-validation.json':assert read(a)['source']['source_digest']==old['delivered_tree_sha256']
    if name=='package-check.json':assert read(a)==read(o/'results'/name)
    if name=='builds.csv':
        b=list(csv.DictReader(a.open(encoding='utf-8-sig')))
        assert len(b)==10 and all(q['sha256']==sha(release/q['filename'])and q['reproducible']=='True'and q['native_ELF64']=='3' for q in b)
    if name=='release-network-summary.json':assert read(a)['confirmed']
    target=dest/('release-'+name if not name.startswith('release-')else name)
    if target.exists():assert sha(a)==sha(target)
    else:target.write_bytes(a.read_bytes())
p=ob/'campaigns/pendingCheck/progress.json'
attempts=read(p);records=[];fail=[]
for r in attempts:
    if r['state'] not in ('passed','review'):continue
    root=ob/'runs'/r['ref'];d=root/'evidence';m=read(root/'manifest.json');job='pendingCheck/'+str(r['index']).zfill(3)
    assert r['args']==[m['fw'],'native016_pending','pws']and m['id']==r['ref']
    if r['state']!='passed':fail.append(job); continue
    assert m['ok']and m['test_rc']==0 and not r['rc']and m['stopped']and m['powered_off']and m['status']==0 and m['kvm']['enabled']
    assert not any(m.get(k)for k in ('capture_error','export_error','error','end_error'))
    assert m['addon']=='late10'and m['integrity_rc']==0 and 'LAB-OK isolated' in log(d,'integrity')
    assert m['command'][m['command'].index('-nic')+1]=='none'
    script=d/'legacy/executed.py';src=script.read_text()
    assert src.count(' wait_status_tick(before)')==src.count("['updated_uptime']>before")==4
    assert src.count("h.cmd('ifdown lan',40)")==src.count("h.cmd('ifup lan',40)")==2
    def helper(t,name):
        g,=[n for n in ast.parse(t).body if isinstance(n,ast.FunctionDef) and n.name==name]
        return ast.dump(g)
    base=(ob.parents[1]/'src/tests/native016_pending.py').read_text()
    for n in ('wait_status_tick','wait_lan_ipv6'):assert helper(src,n)==helper(base,n)
    assert src.count('wait_lan_ipv6()')==2
    assert src.index('wait_lan_ipv6()\nh.record')>src.rindex("h.cmd('ifup lan',40)")
    messages=[json.loads(l)for l in (d/'log-gap-wire.jsonl').read_bytes().splitlines()]
    assert len(messages)==2 and all(m['expected'] and m['results']=={'4-tcp':True,'4-udp':True,'6-tcp':True,'6-udp':True}for m in messages)
    assert src.count("assert h.cmd('cat /var/run/proxy-guard/daemon.pid').strip()==pid")>=2
    lines=log(d,'test')
    assert 'ALL PENDING POLICY AND REAL NETIFD CASES PASSED'in lines and 'PASS legacy VM assertions native016_pending 7'in lines and 'Traceback' not in lines
    assert lines.count('PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, True, True, True]')>=2
    s=[json.loads(l[l.index('{'):])['status'] for l in lines.splitlines() if l.startswith('PASS ')and 'netifd'in l];assert len(s)==4
    for k in (0,2):
        f,g=s[k:k+2]
        assert f['phase']=='waiting_interface'and f['enforcement']=='unverified'
        assert f.get('interface_waiting')or k==2 and f['stale']
        assert not g['interface_waiting']and g['firewall_present']and g['updated_uptime']>f['updated_uptime']
        records.append(dict(wire_sha256=sha(d/'log-gap-wire.jsonl'),job=job,firmware=m['fw'],run=r['ref'],detector='paused'if k else 'active',down_uptime=f['updated_uptime'],up_uptime=g['updated_uptime'],down_phase=f['phase'],up_phase=g['phase'],down_verified=False,up_policy=g['enforcement'],recovered=True,script_sha256=sha(script),manifest_sha256=sha(root/'manifest.json'),test_sha256=sha(d/'test.log')))

source=ob.parents[1]/'src/tests/native_set_expiry_precision.py'
assert sha(source)=='d801e90acf195d8ef076c1174963d9dc0c03aaa0c874b1f96146fad816e13d35'
results=[]
def measured(b,n,first):
    entries=read(b/'campaigns'/n/'progress.json')
    for r in entries:
        if r['args'][1]!='product_precision'or r['state']not in ('passed','review'):continue
        job=n+'/'+str(r['index']).zfill(3)
        root=b/'runs'/r['ref'];m=read(root/'manifest.json');d=root/'evidence'
        assert m['stopped']and m['status']==0 and m['powered_off']and m['kvm']['enabled'] and not m.get('export_error')
        assert m['command'][m['command'].index('-nic')+1]=='none'
        assert m['id']==r['ref'] and m['fw']==r['args'][0]
        txt=log(d,'test')
        tested=sha((w if first else ob.parents[1])/'src/tests/native_set_expiry_precision.py')
        assert tested+'  /tmp/pg-expiry.py'in txt
        a=d/'set-expiry-precision.json'
        if not a.exists():
            fail.append(job)
            print(job,'missing output')
            continue
        data=read(a);z=data['zero_expiry_samples'];t=data['traffic'];samples=data['samples'];parsed=data['parsing_product_result']
        assert len({v['case']for v in samples})==12
        assert all(x['seq']==i for i,x in enumerate(t,1))
        assert set(parsed)=={'zero','missing','wrong'} and not parsed['wrong']and min(parsed['zero'],parsed['missing'])>0
        assert all(q['guard_listed_live'][k]==bool(q['sets'][k])for q in samples for k in q['guard_listed_live'])
        assert any(v['received'] for v in t)and any(not v['received']for v in t)
        live=sum(1 for q in z if any(x['received']and q['sample_time']<=x['sent']<=q['sample_time']+.5 for x in t))
        assert live==sum(bool(x['echoes_after_json_zero'])for x in z)
        counters={}
        for v in data['final_rule_counters']['nftables']:
            if 'rule'in v:
                a1=v['rule']['expr']
                for k in ('accept','drop'):
                    if any(k in x for x in a1):counters[k]=next(x['counter']['packets']for x in a1 if 'counter'in x)
        success=r['state']=='passed'
        assert success==m['ok']==(not r['rc'])==bool(live)==data['observed_json_zero_with_live_wire'],job
        if not success:
            assert 'native expiry boundary was not captured' in txt
            fail.append(job)
        else:
            assert m['test_rc']==0 and 'PASS installed worker distinguishes a live zero-second element' in txt
        results.append(dict(job=job,firmware=m['fw'],run=m['id'],test='original' if first else 'sequence-aware',passed=success,queries=len(samples),traffic_attempts=len(t),traffic_replies=sum(v['received']for v in t),kernel_accept=counters['accept'],kernel_drop=counters['drop'],live_zero_with_echo=live,live_zero_set_samples=parsed['zero'],absent_set_samples=parsed['missing'],worker_mismatches=len(parsed['wrong']),timeout_ms=70,guest_test_sha256=tested,data_sha256=sha(a),manifest_sha256=sha(root/'manifest.json')))
for n in ('precision','precisionSame19'):measured(o,n,True)
measured(ob,'precisionTest20',False)
print('completed',len(records)//2,'interface guests and',len(results),'timed set guests; review',fail)
if os.getenv('INTERIM'):sys.exit()
assert len(records)==2*len(attempts)==20
assert collections.Counter((q['firmware'],q['detector'])for q in records)==collections.Counter({(fw,mode):5 for fw in ('ow24','ow25')for mode in ('active','paused')})
assert len({r['run']for r in records})==10
assert fail==['precision/000']and len(results)==10
assert collections.Counter(z['firmware']for z in results if z['test']=='sequence-aware')==collections.Counter(ow24=3,ow25=3)
table('release-interface-recovery',records)
table('release-precision',results)
save('release-tests',dict(snapshot=old['delivered_tree_sha256'],release_manifest_sha256=sha(ob/'gnu17-set/SHA256SUMS'),pending_guests=len(attempts),interface_cycles=len(records),paused_worker_cycles=10,wire_probes=8*len(attempts),set_guests=6,observations=sum(q['queries']for q in results if q['test']=='sequence-aware'),precision_total_worker_mismatches=sum(q['worker_mismatches']for q in results),release_package_matches=True,scope='The installed package set is identical to the long and platform test inputs. The two changed Python test files are rerun from delivery sources in fresh OpenWrt 24 and 25 guests. Failed historical attempts are separate.'))
