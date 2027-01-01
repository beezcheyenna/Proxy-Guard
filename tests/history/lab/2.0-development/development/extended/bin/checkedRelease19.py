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
    def helper(t):
        g,=[n for n in ast.parse(t).body if isinstance(n,ast.FunctionDef) and n.name=='wait_status_tick']
        return ast.dump(g)
    assert helper(src)==helper((ob.parents[1]/'src/tests/native016_pending.py').read_text())
    lines=log(d,'test')
    assert 'ALL PENDING POLICY AND REAL NETIFD CASES PASSED'in lines and 'PASS legacy VM assertions native016_pending 7'in lines and 'Traceback' not in lines
    assert lines.count('PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, True, True, True]')>=2
    s=[json.loads(l[l.index('{'):])['status'] for l in lines.splitlines() if l.startswith('PASS ')and 'netifd'in l];assert len(s)==4
    for k in (0,2):
        f,g=s[k:k+2]
        assert f['phase']=='waiting_interface'and f['enforcement']=='unverified'
        assert f.get('interface_waiting')or k==2 and f['stale']
        assert not g['interface_waiting']and g['firewall_present']and g['updated_uptime']>f['updated_uptime']
        records.append(dict(job=job,firmware=m['fw'],run=r['ref'],detector='paused'if k else 'active',down_uptime=f['updated_uptime'],up_uptime=g['updated_uptime'],down_phase=f['phase'],up_phase=g['phase'],down_verified=False,up_policy=g['enforcement'],recovered=True,script_sha256=sha(script),manifest_sha256=sha(root/'manifest.json'),test_sha256=sha(d/'test.log')))
print('verified',len(records)//2,'of',len(attempts),'failures',fail)
if os.getenv('INTERIM'):sys.exit()
assert not fail and len(records)==2*len(attempts)==20
assert collections.Counter((q['firmware'],q['detector'])for q in records)==collections.Counter({(fw,mode):5 for fw in ('ow24','ow25') for mode in ('active','paused')})
table('interface-recovery',records)
assert len({r['run']for r in records})==10
save('release-tests',dict(snapshot=old['delivered_tree_sha256'],release_manifest_sha256=sha(ob/'gnu17-set/SHA256SUMS'),guests=len(attempts),interface_cycles=len(records),suspended_worker_cycles=10,release_package_matches=True,original_laboratory='boundary/001',scope='Isolated OpenWrt 24 and 25 KVM guests with unchanged timeout and strict timestamp increase checks.'))
