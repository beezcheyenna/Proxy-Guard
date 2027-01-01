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



partial=bool(os.getenv('INTERIM'))
outcomes=[];recoveries=[];holds=[]
root=w;folder=o;version='current'
groups={'denseProof22':'observeDense20.py','regularProof22':'observe_dns12.py','dnsConfirm':'observe_dns12.py'}
expected={k+'/%03d'%i for k in groups for i in range(2)}
confirmed=set();attempts=collections.defaultdict(list)
for fn in sorted((o/'campaigns').glob('*/progress.json')):
    task=fn.parent.name;cases=read(fn)
    if task in groups:assert len(cases)==2
    for r in cases:
        job=task+'/'+str(r['index']).zfill(3)
        original=r.get('source_job',job)
        if original not in expected:continue
        if partial and r['state']in ('queued','running'):continue
        driver=groups[original.split('/')[0]]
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
        else:assert 'CalledProcessError'in raw
        limit=255 if 'Dense' in driver else 105
        status=dict(version=version,job=job,passed=ok,run=m['id'],firmware=m['fw'],socket_batch=limit,socket_sets=b[1],samples=h['count'],different=h['issues'],confirmed=h['saved'],unresolved=h['issues']-h['saved'],dns_replies=q[1],dns_errors=q[3],sequential_read_misses='',verified_owners='',failed_owner_checks='',max_rescans='',manifest_sha256=sha(mf),driver_sha256=m['tester_sha256'],log_sha256=sha(e/'test.log'),sample_sha256=sha(e/'obs.jsonl'))
        if version=='current':
            if ok:assert h['issues']==h['saved']==h['rechecked']
            else:
                misses=[v for v in a if 'final'in v and v['final']!='same']
                assert len(misses)==h['issues']-h['saved']>0
                for row in misses:
                    holds.append(dict(job=job,index=row['index'],elapsed_ms=row['elapsed'],max_additional_read_start_ms=150,initial=row['first'],final=row['final'],statuses=' '.join(row['statuses']),sample_sha256=sha(e/'obs.jsonl')))
            counter=a[-2];hist=counter['histogram']
            assert len(hist)==8 and (hist[0]>0)==(not ok) and sum(hist)==h['issues'] and not counter['owner_missing']
            assert counter['owner_calls']>=sum(hist[2:])
            multi=[v for v in a if len(v.get('statuses',[]))>1]
            assert len(multi)==sum(hist[2:])
            for row in multi:
                seq=row['statuses']
                assert row['first']=='partial'and row['final']=='same'and seq==['partial']*(len(seq)-1)+['same']and len(seq)<=7
                recoveries.append(dict(job=job,index=row['index'],reads=1+len(seq),confirmation_ms=row['elapsed'],verified_original_fds_so_far=row['owner_calls'],last='same'))
            status.update(sequential_read_misses=len(multi),verified_owners=counter['owner_calls'],failed_owner_checks=counter['owner_missing'],max_rescans=max([n for n,num in enumerate(hist)if num]+[0]))

        status.update(original=original)
        if ok:confirmed.add(original)
        attempts[original].append((r['start'],r['end'],ok,job))
        outcomes.append(status)
def total(k):return sum(t[k]for t in outcomes)
unmet=sorted(expected-confirmed)
print('attempts',len(outcomes),'samples',total('samples'),'differences',total('different'),'multiple reads',len(recoveries),'unresolved',total('unresolved'),'dns errors',total('dns_errors'),'missing',unmet)
if partial:sys.exit()
assert not unmet and set(attempts)==expected
for job,seq in attempts.items():
    assert all(ok or any(a>stop and passed for a,b,passed,k in seq)for start,stop,ok,name in seq),(job,seq)
assert total('samples')==len(outcomes)*13500 and total('failed_owner_checks')==0 and not total('dns_errors')
assert total('unresolved')==len(holds) and all(3<=v['reads']<=8 for v in recoveries)
table('dns-observations',outcomes)
if recoveries:table('dns-confirmations',recoveries)
if holds:table('dns-deadline',holds)
save('dns-summary',dict(guests=len(outcomes),passing_guests=sum(v['passed']for v in outcomes),required_jobs=len(expected),verified_jobs=len(confirmed),profile='PassWall2 on im25 with separate loopback UDP socket churn',samples=total('samples'),differences=total('different'),confirmed=total('confirmed'),recovered_multiple_misses=len(recoveries),remaining_comparisons=total('unresolved'),failed_owner_checks=total('failed_owner_checks'),dns_replies=total('dns_replies'),dns_errors=total('dns_errors'),max_start_ms_for_rescan=150,max_rescans=7,source='One regular pair in the main matrix, one independent regular pair and one high density pair. Retries are retained.',scope='Observation of listeners only. The observer does not retain or grant permission. Separate DNS queries do not measure data-plane availability.'))
