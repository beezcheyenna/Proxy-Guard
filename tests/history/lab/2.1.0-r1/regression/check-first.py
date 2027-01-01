if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,io,os,csv,json,collections,hashlib,re,tarfile,shutil
os.chdir(P(__file__).resolve().parent)
dest=P('report')
def sha(data):return hashlib.sha256(data).hexdigest()
def lines(f):return [json.loads(x)for x in f.read_text().splitlines() if x.strip()]
def tsv(f):return list(csv.DictReader((dest/f).open(),delimiter='\t'))
def dump(f,x):f.write_text(json.dumps(x,indent=2,ensure_ascii=False)+'\n')
def files(p):
 with tarfile.open(p) as t:
  z=tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read()))
  return {'/'+m.name.lstrip('./'):sha(z.extractfile(m).read())for m in z if m.isfile()}
app=next(P('packages').glob('luci-app*ipk'));pg=next(P('candidate').glob('*ipk'))
pwfiles=files(app);pgfiles=files(pg)
rel=json.loads(P('packages/release.json').read_text())
asset=next(a for a in rel['assets'] if a['name']=='23.05-24.10_'+app.name)
assert asset['digest']=='sha256:'+sha(app.read_bytes())
dump(dest/'packages.json',dict(release=rel['html_url'],published_at=rel['published_at'],passwall=asset['name'],digest=asset['digest'],guard=pg.name,sha256=sha(pg.read_bytes())))
results=tsv('results.tsv');replay=json.loads((dest/'parser.json').read_text())
rollup=[];counts=collections.Counter();tags=collections.Counter()
for c in tsv('runs.tsv'):
 if c['status']!='executed':continue
 name=c['case'];k=name[-8:];p=P('pw27/runs')/name/c['fw'];e=p/'evidence';out=dest/k
 out.mkdir(exist_ok=True)
 for m,v,n in [(p/'modules.sha',pgfiles,10),(e/'passwall.sha256',pwfiles,4)]:
  sums={d:h for h,d in (a.split()for a in m.read_text().splitlines())}
  assert len(sums)==n and all(v[a]==b for a,b in sums.items()),(k,m)
  shutil.copyfile(m,out/m.name)
 for f in ('signals.jsonl','watch.jsonl','samples.jsonl','arrivals.jsonl','result.jsonl','commands.jsonl','opkg.log'):
  shutil.copyfile(e/f,out/f)
 info=lines(e/'milestones.jsonl')
 data=[a for a in info if a['step'].startswith(('start-','end-'))or a['step'] in ('upgraded','begin','initial','complete','client:import')]
 dump(out/'clock.json',data)
 logs=lines(e/'result.jsonl');signals=lines(e/'signals.jsonl')
 tx=lines(e/'samples.jsonl');rx={v['tag']for v in lines(e/'arrivals.jsonl')}
 before=next(a for a in data if a['step']=='initial')
 normal=['proxy']*4 if c['mode'].startswith('tproxy') else ['proxy']*2+['direct']*2
 assert before['socks']=='echo' and before['paths']==normal,(k,before['paths'])
 assert not (e/'sensor-errors.jsonl').exists()
 versions=(e/'versions').read_text()
 v=next(l for l in versions.splitlines() if l.startswith('Xray ' if c['core']=='pwxr' else 'sing-box version ')).split(' (')[0]
 (out/'system.txt').write_text((p/'base.txt').read_text()+'\n'+v+'\n')
 for r in [r for r in results if r['run']==k]:
  phase=r['phase'];a=next(a for a in logs if a['key']==phase)
  probes=next(x for x in tx if x['key']=='pg-'+phase)['probes']
  assert [x['version']+x['proto'] for x in probes]==['4tcp','4udp','6tcp','6udp']
  stop=phase in ('manual-stop','on-stop')
  enabled=r['setting']=='1' and not stop
  category='stopped' if stop else 'on' if enabled else 'off'
  counts[category]+=1
  assert a['state']['enabled'] and a['state']['mode']=='guard'
  assert ('QA2-localtest-'+phase in rx)==(not stop)==(r['socks']=='echo')
  unexpected=r['enforcement']=='blocked' and not stop and phase!='sink-drop'
  if unexpected:
   print('FAIL RECOVERY',k,phase,r['reason'],r['path_error'],r['seconds'],flush=True)
   counts[category]-=1;counts['recovery_failure']+=1
  deny=stop or phase=='sink-drop' or unexpected
  for b in probes:
   assert (b['tag'] in rx)==b['echo']==(not deny),(k,phase,b['tag'],a['paths'])
   tags['unrecovered' if unexpected else 'transition' if phase=='sink-drop' else category]+=1
  if deny:
   assert r['enforcement']=='blocked' and a['paths']==['silent']*4,(k,r)
   if phase=='sink-drop':
    assert r['rules_accepted']=='False' and 'passwall_path' in r['reason'],r
    counts['on']-=1;counts['single_drop']+=1
  else:
   assert r['enforcement']=='allowing' and r['rules_accepted']=='True' and a['paths']==normal and not r['path_error'],(k,r)
   if enabled:assert r['sinks'],r
  if phase in ('on-restart','switch-off','sink-drop','sink-restore'):
   f=e/(phase+'-json.json');shutil.copyfile(f,out/f.name)
   assert sha(f.read_bytes())==replay[k][phase]['hash']
 for f in ['on-restart-transition.nft','on-restart-pw.nft','switch-on-transition.nft','switch-off-pw.nft','before-pw.nft']:
  if not (e/f).exists():continue
  excerpt=[];chain=''
  for line in (e/f).read_text().splitlines():
   if line.strip().startswith('chain '):chain=line.strip().split()[1]
   if line.strip()=='}':chain='';continue
   if not chain or line.strip().startswith('chain '):continue
   if chain.startswith('PSW_SINK_') or chain=='PSW_RULE' or any(a in line for a in ('jump PSW_SINK_', 'tproxy ip','redirect to :')):
    excerpt.append(chain+'\t'+line.strip())
  (out/(f+'.excerpt')).write_text('\n'.join(excerpt)+'\n')
 pkt=next(x for x in tx if x['key']=='during-restart')
 assert len(pkt['probes'])==4 and pkt['paths']==['silent']*4 and all(not row['echo'] and row['tag'] not in rx for row in pkt['probes']),(k,pkt)
 assert any(t['kind']=='drop' and t['label']=='on-restart' for t in signals)
 tags['during']+=4
 shutil.copyfile(e/'inflight.jsonl',out/'inflight.jsonl')
 ev=[a for a in signals if a['label']=='on-restart']
 start=next(a['t'] for a in info if a['step']=='start-on-restart')
 times=[(round(a['t']-start,3),a['kind'],a['listener'],a['env'],a['lock']) for a in ev]
 down=next(t for t,s,a,b,l in times if t>=0 and not a)
 up=next((t for t,s,a,b,l in times if t>down and a),None)
 switch=next((t for t,s,a,b,l in times if t>down and s=='sink'),None)
 rr=dict(id=k,system=c['fw'],core=v,mode=c['mode'],off_ok=sum(z['setting']!='1'and z['state']['enforcement']=='allowing' for z in logs),on_ok=sum(z['setting']=='1'and z['state']['enforcement']=='allowing'for z in logs),drop_then_down=any(s=='drop'and a and t<down for t,s,a,b,l in times),up_during_drop=any(s=='drop'and a and t>down for t,s,a,b,l in times),down_s=down,up_s=up,sink_back_s=switch)
 rollup.append(rr)
 print(k,rr['mode'],v,rr['on_ok'],down,up,switch,rr['up_during_drop'])
dump(dest/'verification.json',dict(runs=rollup,stages=counts,lan_probes=tags))
print(counts,tags)
if counts['recovery_failure']:sys.exit(1)

