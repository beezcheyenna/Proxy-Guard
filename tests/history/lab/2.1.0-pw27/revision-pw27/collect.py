if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,hashlib,sys,subprocess,re,csv,collections
root=P(__file__).resolve().parent
os.chdir(root)
O=root/'report'
O.mkdir(exist_ok=True)
def hashf(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def save(p,d):p.write_text(json.dumps(d,indent=1,ensure_ascii=False)+'\n')
def rows(p):
 if not p.exists():return []
 return [json.loads(s) for s in p.read_text().splitlines() if s]
def tsv(f,rows):
 if not rows:return
 with f.open('w')as w:
  a=csv.DictWriter(w,fieldnames=rows[0].keys(),delimiter='\t',lineterminator='\n')
  a.writeheader();a.writerows(rows)
old=root.parent/'2.0.2-r23'
hashes={k.lstrip('./'):v for v,k in (r.split('  ',1) for r in (old/'logs/source.sha256').read_text().splitlines())}
for f in ('passwall-verdict.uc','passwall-proof.uc'):
 path='package/root/usr/lib/proxy-guard/'+f
 assert hashes[path]==hashf(old/'src'/path)
overall=[];grid=[];timing=[];replays={};summary=[]
for case in sorted((root/'vm/runs').glob('*/case.json')):
 c=json.loads(case.read_text())
 fw=c['fw'];i=case.parent.name
 key=c['client'];scene=c['scenario'];method=scene.split('-')[0]
 short=i[-8:];v=c.get(fw,{})
 cmd=v.get('command',[])
 private=bool(cmd and cmd[cmd.index('-nic')+1]=='none' and cmd.count('-netdev')==1 and 'addr.type=unix' in cmd[cmd.index('-netdev')+1] and '-nodefaults' in cmd)
 capsule=case.parent/fw
 e=capsule/'evidence'
 summary.append(dict(case=i,fw=fw,core=key,mode=scene,isolated=private,exit=v.get('exit'),temp_removed=not (root/'vm/staging'/short).exists(),status=c['result'],verified=c.get('verified'),experiment=c.get('experiment'),ipk=c.get('ipk','')))
 if c['result']=='in-progress': print(short,'running');continue
 print(short,fw,key,scene,c['result'])
 if c['result']!='executed':
  print(c.get('error','')[-196:]);continue
 assert private and v['exit']==0 and not (root/'vm/staging'/short).exists()
 assert c['ipk']=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
 assert '0f3ad190cb1556e26bc92c643b6dbbd20922e62a1cc84fc30bebeba70c8beba0' in c['kit'].values()
 assert all(r[-1]==0 for r in rows(capsule/'steps.jsonl'))
 info=rows(e/'milestones.jsonl');observed=rows(e/'signals.jsonl');results=rows(e/'result.jsonl');watch=rows(e/'watch.jsonl')
 versions=next(r['versions'] for r in info if r['step']=='complete')
 assert 'luci-app-passwall - 27.1.1-r1' in versions and 'luci-app-proxy-guard - 2.0.2-23' in versions
 assert all(r['rc']==0 for r in rows(e/'commands.jsonl'))
 replays[short]={}
 for z in results:
  phase=z['key'];st=z['state'];raw=e/(phase+'-json.json')
  live=raw.is_file() and '"nftables"' in raw.read_text()[:180]
  decision=z['decision'];check=None
  if live:
   check=json.loads(subprocess.check_output(['ucode','rule-readback.uc',str(raw),method],text=True))
   replays[short][phase]=dict(hash=hashf(raw),**check)
  series=[a for a in watch if a['label']==phase]
  tx=[x for x in observed if x['label']==phase]
  flow=','.join(z['paths'])
  seen='>'.join(x['kind'] for i,x in enumerate(tx) if not i or tx[i-1]['kind']!=x['kind'])
  print(phase,st['enforcement'],st.get('block_reasons'),decision.get('error'),z['socks'],flow,'RULE',check['accepted'] if check else '-',seen)
  row=dict(run=short,firmware=fw,client=key,method=method,phase=phase,setting=z['setting'] or 'absent',seconds=round(series[-1]['dt'],2),samples=len(series),allows=sum(s['state']['enforcement']=='allowing' for s in series),enforcement=st['enforcement'],reason=','.join(st['block_reasons'] or []),path_error=decision['error'],socks=z['socks'],paths=flow,rules_accepted=check['accepted'] if check else '-',sinks=','.join(z['sink']),state=st.get('reason'),transition=seen)
  grid.append(row)
  if tx:
   start=next(x['t'] for x in info if x['step']=='start-'+phase)
   end=next(x['t'] for x in info if x['step']=='end-'+phase)
   def first(k,match=True):
    return next((round(x['t']-start,3)for x in tx if x['t']>=start and x.get(k)==match),'')
   timing.append(dict(run=short,phase=phase,duration=round(end-start,3),states=seen,locked=first('lock'),flag=first('env'),drop=first('kind','drop'),port_down=first('listener',False),guard_lock=first('r23lock'),closed=first('closed'),captures=len(tx),sensor_errors=len(rows(e/'sensor-errors.jsonl'))))
tsv(O/'runs.tsv',summary);tsv(O/'results.tsv',grid);tsv(O/'observations.tsv',timing)
save(O/'parser.json',replays)

