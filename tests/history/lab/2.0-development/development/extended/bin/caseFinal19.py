if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,hashlib,os,json,re,sys,collections,datetime
w=P(os.environ['W']);o=P(os.environ['out'])
assert w==P.cwd()and w in o.parents
dest=o/'results';dest.mkdir(exist_ok=True)
def read(p):return json.loads(p.read_bytes())
def sha(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  for block in iter(lambda:f.read(1<<20),b''):h.update(block)
 return h.hexdigest()
def table(name,rows):
 if not rows:return
 f=dest/(name+'.csv')
 with f.open('w',encoding='utf-8-sig',newline='')as s:
  writer=csv.DictWriter(s, list(rows[0]))
  writer.writeheader();writer.writerows(rows)
def iso(d):
 return datetime.datetime.fromtimestamp(d,datetime.timezone.utc).replace(microsecond=0).isoformat()
def machine(m):
 return m.get('ok')and m.get('stopped')and m.get('powered_off')and m.get('status')==0 and m.get('kvm',{}).get('enabled') and not any(m.get(k)for k in ['capture_error','export_error','error','end_error'])
def pair(d,args,ref,case_id):
 fw,task,combo=args[:3]
 e=d/'evidence'
 pairs=[]
 if task=='client_pair':
  c=read(e/'native-client-pair-result.json')
  assert c['case']==combo and c['ok']and c['reset']['status']=='verified'
  assert c['mode_order']==['public','web']and set(c['modes'])==set(c['mode_order'])
  for mode,v in c['modes'].items():
   assert v['status']=='passed' and v['ok']and not v['timed_out'] and not v['exit']
   assert v['coverage_scope']=='full'and v['test_processes_drained']
   remaining=read(e/'client-pair'/mode/'process-group.json')['remaining_members']
   assert v['process_group_drained']==(not remaining)
   for member in remaining:
    assert not member['test_owned'] and (not member['known_script_path'] or member['known_script_path'].startswith(('/usr/share/passwall/','/usr/share/passwall2/'))) and member['executable'] in ('/usr/bin/xray','/usr/bin/sing-box','/usr/sbin/dnsmasq','/usr/bin/chinadns-ng','/bin/busybox'),(ref,member['executable'],member['argv0'])
   f=e/'client-pair'/mode/'integration.json'
   info=read(f)
   assert v['checks']==len(info['checks'])
   pairs.append((mode,info,f))
 else:
  f=e/'pg-integration-result.json'
  pairs.append((args[3],read(f),f))
 for mode,info,f in pairs:
  assert info['ok'] and info['case']==combo and len(info['checks'])>=30
  detail=' '.join(map(str,info['checks'])).lower()
  assert 'ipv4/ipv6' in detail and 'tcp/udp' in detail and 'client restart' in detail and 'client stop' in detail
  matrix.append(dict(firmware=fw,client=combo,mode=mode,checks=len(info['checks']),seconds=round(info['seconds'],2),passed=True,job=case_id,run=ref,evidence_sha256=sha(f)))
records=[];matrix=[];ledger={};campaigns={}
for f in sorted(o.glob('campaigns/*/progress.json'),key=lambda p:(p.parent.name!='compat',p.parent.name)):
 series=f.parent.name
 entries=read(f);campaigns[series]=dict(collections.Counter(r['state']for r in entries))
 for r in entries:
  if r['state'] not in ('passed','review'):continue
  args=r['args'];ref=r.get('ref');fw,task=args[:2];passed=r['state']=='passed'
  case_id=series+'/'+str(r['index']).zfill(3)
  d=o/('stability'if task.startswith('safe-')else 'runs')/(ref or 'not-started')
  mf=d/'manifest.json'
  m=read(mf) if mf.is_file()else {}
  if passed:
   assert m['id']==ref and fw==m['fw']and machine(m) and r['rc']==0,(ref,case_id)
   assert m.get('test_rc',0)==0,(ref,case_id)
   if task in ('client_pair','client_guard') and (series in ('compat','hptRepeat','nkrPairCheck') or series.startswith('clientRetry')):
    if not any((fw,combo,mode)==(args[0],args[2],args[3] if len(args)>3 else 'web')for fw,combo,mode in [(x['firmware'],x['client'],x['mode']) for x in matrix]):pair(d,args,ref,case_id)
  tl=d/'evidence/test.log'
  rejected=[]
  if passed:
   for result in (d/'evidence').rglob('complete.json'):
    data=read(result)
    if isinstance(data,dict) and (data.get('ok') is False or data.get('cleanup_error')):
     rejected.append(result)
   if tl.is_file() and 'Traceback (most recent call last):' in tl.read_text(errors='replace'):
    rejected.append(tl)
   if rejected:
    passed=False
    assert case_id in ('regression/016','regression/017'),(case_id,rejected)
   if passed and case_id=='dnsConfirm/000'and sha(tl)=='bb60554246783b24287e80f93cf17d4228fdf4fee1d1db24b902cafeb4f9f0bd':
    assert args==['im25','dns_observation','p2s'] and sha(tl)=='bb60554246783b24287e80f93cf17d4228fdf4fee1d1db24b902cafeb4f9f0bd'
    assert 'inactive socket setsdns replies 833 errors  41320' in tl.read_text()
    rejected.append(tl);passed=False
  disposition='passed' if passed else 'invalid result with zero exit' if rejected else 'review'
  if passed and tl.is_file() and tl.stat().st_size==0:
   if task=='client_pair':
    assert (d/'evidence/native-client-pair-result.json').is_file()
   elif task.startswith('interval_'):
    assert bool(list((d/'evidence').glob('*.json')))
   else:raise AssertionError((task,ref,case_id,'empty log'))
  if passed and task in ('hb_clock_recovery_order','clock_recovery_order'):
   assert all(s in tl.read_text() for s in ('watchdog replacement invalidates','only a newly started probe','an expired waiting proof stays closed','revocation always precedes'))
  rows=[k for k in [mf,d/'evidence/test.log',d/'evidence/summary.json',P(r['log'])]if k.is_file()]
  rows.extend(k for k in rejected if k not in rows)
  evidence=[dict(path=k.relative_to(o).as_posix(),sha256=sha(k))for k in rows]
  ledger[case_id]=evidence
  records.append(dict(job=case_id,firmware=fw,test=task,parameters=' '.join(args[2:]),passed=passed,disposition=disposition,start_utc=iso(r['start']),seconds=round(r['end']-r['start'],2),run=ref or '',prior_run=m.get('prior',''),exit=r['rc'],manifest_sha256=sha(mf)if mf.exists()else ''))
table('cases',records)
table('clients',sorted(matrix,key=lambda r:(r['firmware'],r['client'],r['mode'])))
(dest/'case-files.json').write_text(json.dumps(ledger,indent=1)+'\n')
for series,c in campaigns.items():print(series,c)
print('modes',len(matrix),'assertions',sum(r['checks']for r in matrix))
