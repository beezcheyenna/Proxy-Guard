if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,os,hashlib,collections
o=P(os.environ['out']);dest=o/'results';w=P(os.environ['W']);assert w==P.cwd()and w in o.parents
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def table(n,rows):
 if not rows:return
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='')as f:
  t=csv.DictWriter(f,list(rows[0]));t.writeheader();t.writerows(rows)
cases=list(csv.DictReader((dest/'cases.csv').open(encoding='utf-8-sig')))
bound=[];stability=[]
for job in cases:
 if job['test']!='steady_state' or not job['job'].startswith('longPair/'):continue
 d=o/'runs'/job['run'];e=d/'evidence/steady';fg=e/'complete.json'
 if not fg.is_file():continue
 m=read(d/'manifest.json');r=read(fg)
 if not (e/'samples.json').is_file():
  assert job['job'] in ('long24/000','long25/000') and job['passed']=='False' and not r['ok']
  assert 'steady baseline unavailable' in r['error'] and r['original_configuration_restored']
  assert 'lookup hb.pghb.app:' in (d/'evidence/backend.log').read_text() and 'NXDOMAIN' in (d/'evidence/backend.log').read_text()
  continue
 sample=read(e/'samples.json')
 assert r['duration_seconds']==1200 and r['original_configuration_restored'] and len(sample)
 channels={'tcp4','tcp6','udp4','udp6'}
 assert all(set(a['wire'])==channels for a in sample)
 faults=[(round(a['elapsed'],3),p,a['status']['enforcement']) for a in sample for p,v in a['wire'].items() if not v]
 changes=0;z={}
 for role in ['daemon','heartbeat_watch','fast_watch','supervisor']:
  ids=set((a['processes'][role]['pid'],a['processes'][role]['started'])for a in sample)
  changes+=len(ids)-1
  fds=[a['processes'][role]['fds']for a in sample]
  z[role+'_fds']=str(min(fds))+' to '+str(max(fds))
 if job['passed']=='True':
  assert r['ok'] and len(sample)==r['samples']>=60 and not changes and not faults and sample[-1]['elapsed']>1170
  assert all(a['status']['enforcement']=='allowing'or a.get('live_checks',[])[-1]['enforcement']=='allowing'for a in sample)
 else:
  assert not r['ok'] and faults and not changes
  nft=read(e/'nft-at-failure.json')['nftables']
  assert not any(expr['counter']['packets'] for row in nft if 'rule'in row for expr in row['rule']['expr']if 'counter'in expr)
  assert all(a['live_after_failure']['enforcement']=='allowing'for a in sample if not all(a['wire'].values()))
 rss=r.get('rss_kib',{})
 stability.append(dict(job=job['job'],firmware=job['firmware'],client=m['combo'],upstream=m.get('server','xray'),ok=r['ok'],duration_s=1200 if r['ok']else int(sample[-1]['elapsed']),samples=len(sample),wire_tests=4*len(sample),timed_out=len(faults),errors=str(faults),restarts=changes,rss_initial_median_KiB=rss.get('initial_median'),rss_final_median_KiB=rss.get('final_median'),config_unchanged=r['original_configuration_restored'],**z,run=d.name,data_sha256=sha(fg)))
table('steady',stability)
wake=read(o/'wake-proof.json')
assert len(wake)==18 and sum(a['wakeup']for a in wake.values())==10
for k,r in wake.items():
 assert not r['direct_packets'] and all(r['after_revalidation'].values())
 if not r['rejected_without_state_change']:
  assert not r['old_range_present'] and r['early_proxy']==0 and r['before_first_check']>0
 bound.append(dict(scenario=k,run=r['evidence'],kernel=r['kernel'],wakeup=r['wakeup'],rejected_unchanged=r['rejected_without_state_change'],before_first_success=r['before_first_check'],forwarded_early=r['early_proxy'],direct=r['direct_packets'],recovered_paths=sum(r['after_revalidation'].values())))
table('suspend',bound)
print('wake',len(wake),sum(x['before_first_success']or 0 for x in bound),'steady',[(r['job'],r['wire_tests'],r['timed_out'],r['restarts'])for r in stability])
