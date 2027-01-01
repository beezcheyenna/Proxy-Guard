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



before=w.parent/'core17';old=before/'artifacts/v14'
outcomes=[];recoveries=[];holds=[];stress=[]
def verify_series(version,root,folder,task,total,driver):
    fn=folder/'campaigns'/task/'progress.json'
    if not fn.exists() and (os.getenv('INTERIM')or version=='prior'and task=='dnsCounters'):return
    cases=read(fn);assert len(cases)==total
    for r in cases:
        if version=='prior' and task=='dnsConfirm' and r['index']==1:
            assert r['state']=='queued'
            continue
        if r['state']in ('queued','running') and os.getenv('INTERIM'):continue
        job=task+'/'+str(r['index']).zfill(3)
        assert r['args']==['im25','dns_observation','p2s'] and r['ref'],job
        d=folder/'runs'/r['ref'];e=d/'evidence';mf=d/'manifest.json';m=read(mf)
        assert m['id']==d.name and m['fw']=='im25'and m['powered_off']and m['stopped']and m['status']==0 and m['kvm']['enabled']
        assert all(not m.get(k)for k in ['capture_error','export_error','end_error'])
        assert m['tester_sha256']==sha(root/'opt/proto'/driver)and m['counter_sha256']==sha(root/'opt/proto/dnsCounter14.py')
        assert m['addon']=='obs6' and m['extra_sha']==sha(root/'opt/proto/extra-obs6.raw')
        assert m['counter_rc']==m['integrity_rc']==0 and m['command'][m['command'].index('-nic')+1]=='none'
        raw=(e/'test.log').read_text()
        a=[json.loads(l)for l in (e/'obs.jsonl').read_bytes().splitlines()]
        h=a[-1]
        assert h['count']==13500
        q=read(e/'dns-count.json');b=read(e/'loopback-sets.json')
        assert q==['dns replies',q[1],'errors',0] and q[1]>100 and b==['inactive socket sets',b[1]] and b[1]>100
        assert h['rechecked']==h['saved']<=h['issues']
        ok=r['state']=='passed'
        assert bool(m['ok'])==ok==(not r['rc'])==(not m['test_rc'])==(h['issues']==h['saved']),(job,m.get('error'))
        if ok:assert 'verified independent counters' in raw
        else:assert 'CalledProcessError'in raw and (version=='prior' or job in ('denseExtra22/000','dnsConfirm/001'))
        limit=255 if 'Dense' in driver else 105
        status=dict(version=version,job=job,passed=ok,run=m['id'],firmware=m['fw'],socket_batch=limit,socket_sets=b[1],samples=h['count'],different=h['issues'],confirmed=h['saved'],unresolved=h['issues']-h['saved'],dns_replies=q[1],dns_errors=q[3],sequential_read_misses='',verified_owners='',failed_owner_checks='',max_rescans='',manifest_sha256=sha(mf),driver_sha256=m['tester_sha256'],log_sha256=sha(e/'test.log'),sample_sha256=sha(e/'obs.jsonl'))
        if version=='current':
            if ok:assert h['issues']==h['saved']==h['rechecked']
            else:
                misses=[v for v in a if 'final'in v and v['final']!='same']
                assert job in ('denseExtra22/000','dnsConfirm/001') and len(misses)==2 and h['issues']-h['saved']==2
                first,follow=misses
                assert first['first']==first['final']=='partial' and first['elapsed']=={'denseExtra22/000':187,'dnsConfirm/001':214}[job] and first['statuses']==['partial']
                assert follow['index']==first['index']+1 and follow['first']==follow['final']=='changed' and not follow['statuses']
                holds.append(dict(job=job,case_index=first['index'],elapsed_ms=first['elapsed'],max_additional_read_start_ms=150,result=first['final'],following_result=follow['final'],reports=2,one_series=True,stage='deadline',dns_errors=q[3],observation_sha256=sha(e/'obs.jsonl')))
            counter=a[-2];hist=counter['histogram']
            assert len(hist)==8 and hist[0]==int(not ok) and sum(hist)==h['issues'] and not counter['owner_missing']
            assert counter['owner_calls']>=sum(hist[2:])
            multi=[v for v in a if len(v.get('statuses',[]))>1]
            assert len(multi)==sum(hist[2:])
            for row in multi:
                seq=row['statuses']
                assert row['first']=='partial'and row['final']=='same'and seq==['partial']*(len(seq)-1)+['same']and len(seq)<=7
                recoveries.append(dict(job=job,index=row['index'],reads=1+len(seq),confirmation_ms=row['elapsed'],verified_original_fds_so_far=row['owner_calls'],last='same'))
            status.update(sequential_read_misses=len(multi),verified_owners=counter['owner_calls'],failed_owner_checks=counter['owner_missing'],max_rescans=max([n for n,num in enumerate(hist)if num]+[0]))
        else:
            for row in a:
                if row.get('first')!='partial' or row.get('second')!='partial' or 'third' not in row:continue
                assert row['start']['candidates']==row['again']['candidates'] and not(row['start']['noowners']or row['again']['noowners'])
                orig=json.loads(row['prior'])
                def omissions(stage):
                    keys=('tcp','udp','dns');actual=row[stage]['identities']
                    assert all(actual[k]==orig[k]for k in ['tcp','udp'])
                    a=set(orig['dns'].split(','));b=set(actual['dns'].split(','))-{''}
                    assert b<a
                    return len(a-b)
                stress.append(dict(job=job,index=row['index'],first_missing=omissions('x'),second_missing=omissions('f'),same_processes=True,third=row['third'],fourth=row['fourth']))
        outcomes.append(status)
for group,total,script in [('dnsConfirm',2,'observe_dns12.py'),('dnsSnap20',6,'observeSnap20.py'),('denseCheck20',2,'observeDense20.py'),('dnsCounters',2,'observe_dns12.py')]:
    verify_series('prior',before,old,group,total,script)
for group,driver in [('denseProof22','observeDense20.py'),('regularProof22','observe_dns12.py'),('denseExtra22','observeDense20.py'),('denseRetry22','observeDense20.py'),('dnsConfirm','observe_dns12.py'),('dnsRetry22b','observe_dns12.py')]:
    verify_series('current',w,o,group,2,driver)
def total(ver,key):
    return sum(r[key]for r in outcomes if r['version']==ver)
print('current samples, issues, double-read misses, unresolved, dns, dns-errors',*(total('current',key)for key in ('samples','different','sequential_read_misses','unresolved','dns_replies','dns_errors')))
print('prior events with two incomplete reads',len(stress),'current confirmed after two or more misses',len(recoveries))
assert len(stress)>=50 and any(v['fourth']=='same'and v['third']=='partial'for v in stress)
assert all(3<=v['reads']<=8 for v in recoveries)
if os.getenv('INTERIM'):sys.exit()
current=[v for v in outcomes if v['version']=='current']
assert len(current)==12 and len(holds)==2 and total('current','samples')==162000 and total('current','unresolved')==4 and total('current','dns_errors')==0
old_run=next(v for v in current if v['job']=='denseExtra22/000')
for group in ('denseRetry22/000','denseRetry22/001'):
    ret=next(v for v in current if v['job']==group)
    assert ret['driver_sha256']==old_run['driver_sha256']and ret['socket_batch']==old_run['socket_batch']==255
    assert ret['passed']and read(o/'runs'/ret['run']/'manifest.json')['start']>read(o/'runs'/old_run['run']/'manifest.json')['end']
old_run=next(v for v in current if v['job']=='dnsConfirm/001')
for group in ('dnsRetry22b/000','dnsRetry22b/001'):
    ret=next(v for v in current if v['job']==group)
    assert ret['driver_sha256']==old_run['driver_sha256']and ret['socket_batch']==old_run['socket_batch']==105
    assert ret['passed']and read(o/'runs'/ret['run']/'manifest.json')['start']>read(o/'runs'/old_run['run']/'manifest.json')['end']
table('dns-observations',outcomes)
table('dns-confirmations',recoveries)
table('dns-before-repair',stress)
table('dns-deadline',holds)
save('dns-summary',dict(guests=len(current),passing_guests=sum(v['passed']for v in current),profile='PassWall2 on im25 with separate loopback UDP socket churn',samples=total('current','samples'),confirmed=total('current','confirmed'),recovered_multiple_misses=len(recoveries),remaining_comparisons=total('current','unresolved'),budget_events=len(holds),failed_owner_checks=total('current','failed_owner_checks'),dns_replies=total('current','dns_replies'),dns_errors=total('current','dns_errors'),same_workload_repeats=4,scope='Two partial samples took 187 and 214 ms to verify, exceeding the 150 ms bound for initiating another read. Each following sample compared against its incomplete predecessor. All four discrepancies remain in the results. The observer does not retain or grant permission. Separate DNS queries do not measure data-plane availability.'))
