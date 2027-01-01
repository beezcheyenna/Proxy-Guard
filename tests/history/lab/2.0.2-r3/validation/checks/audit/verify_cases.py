if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inspect_runs import *
import re,sys,shutil
def rows(key):
 return list(csv.DictReader(P('report',key+'.tsv').open(encoding='utf-8-sig'),delimiter='\t'))
complete='final' in sys.argv
out=[];VMs=[];firmware=[];controls=[];failed=[]
for js in [*data_paths(),*sorted(P('r3/vm/runs').glob('*/case.json'))]:
 d=json.loads(js.read_text())
 if d['result']=='in-progress':
  assert not complete
  continue
 fw=d['fw'];k=d['code'];a=d[fw];cmd=a['command'];e=js.parent/fw/'evidence'
 assert cmd[cmd.index('-nic')+1]=='none' and '-nodefaults'in cmd
 assert all(cmd[i+1].startswith('stream,')and 'addr.type=unix,addr.path='in cmd[i+1]for i,v in enumerate(cmd) if v=='-netdev')
 assert a['exit']==0 and not P('/proc',str(a['pid'])).exists()
 VMs.append(dict(case=k,run=js.parent.name,vm=fw,exit=a['exit'],disks=','.join(P(x).name for x in a['base_chain']),network=cmd[cmd.index('-netdev')+1],result=d['result'],duration=round(d['finished']-d['started'],1)))
 if d['result']!='executed':
  failed.append(k)
  assert d['variant']=='r2'and not d.get('installed') and (js.parent/fw/'init.txt').exists()
  assert json.loads((js.parent/fw/'steps.jsonl').read_text().splitlines()[-1])[-1]==41
  continue
 if d['scenario']=='negotiate':continue
 conf=(e/'last-guard.uci').read_text()
 setting=lambda s:re.search(r'option '+s+r" '([^']+)'",conf)[1]
 assert int(setting('public_hb_interval'))==int(d['args'][4])
 assert setting('check_mode')=='public' and setting('mode')=='guard'
 pack=(e/'packages-after').read_text()
 version=(e/'versions').read_text()
 sw=re.search(r'DISTRIB_RELEASE=\x27([^\x27]+)',version)[1]
 app=re.search(r'luci-app-passwall2-(\S+)',pack)[1]
 core=re.search(r'Xray (\S+)',version)[1]
 assert (sw,app,core)==('25.12.7','26.12.1-r1','26.12.22')
 firmware.append(dict(case=k,fw=sw,client=app,xray=core,version=d['profile'],mode=setting('mode'),kind=setting('check_mode'),interval=setting('public_hb_interval'),timeout=setting('public_hb_timeout'),fail=setting('public_hb_fail'),recover=setting('public_hb_recover'),fast_wait=setting('fast_wait_seconds'),stable=setting('fast_stable_seconds'),ipv6=setting('ipv6_protect'),apk=next(v for a,v in d['kit'].items()if a.endswith('.apk'))))
 stem=js.parent.parent.parent/d['script'];assert d['runner']==sha(P(stem,'runner.py'))
 for n,hashcode in d['kit'].items():
  if n.startswith('guest/'):assert sha(P(stem,n))==hashcode
 for row in (e/'checks.jsonl').read_text().splitlines():
  y=json.loads(row);assert y['result']=='ok',(k,y)
 controls.append(k)
report('versions',firmware);report('isolated',VMs)
data=rows('timing'); traffic=rows('probes')
for row in data:
 k=row['case'];i=row['round'];ds=[x for x in traffic if x['case']==k and x['round']==i]
 assert len(ds)==4 and all(int(x['total'])>0 for x in ds)
 def verify(tag,ok):
  if not ok:print('REVIEW',k,i,tag)
  return bool(ok)
 base=k=='r3-check'
 reordered=lambda a,b:row[a]and row[b]and float(row[a])<=float(row[b])
 proof=True if base else verify('start',reordered('lastFloor','newBeat')and reordered('newBeat','good'))
 # A deferred revoke may still be under lock after path verification.
 # Keep both event orders visible. Require either gate closed by verification,
 # and both observed withdrawn before the successful result, reissued afterwards.
 overlap=True if base else verify('overlap',reordered('healthOff','lastFloor') or reordered('serviceOff','lastFloor'))
 health=True if base else verify('health',reordered('healthOff','good')and reordered('good','healthOn'))
 service=True if base else verify('service',reordered('serviceOff','good')and reordered('good','serviceOn'))
 stable=True if not base else verify('check',row['audits']=='0'and row['lost']=='0'and row['tcpLost']=='0')
 transport=verify('arrival',all(int(x['unexpected'])==int(x['earlyEcho'])==int(x['earlyDelivery'])==0 for x in ds))
 restored=verify('proxy',row['paths']=='proxy,proxy,proxy,proxy')
 out.append(dict(case=k,round=i,verifiedTime=proof,withdrawal=overlap,health=health,service=service,checkOnly=stable,forwarding=transport,restored=restored))
report('validation',out)
print('VMs',len(VMs),'excluded',len(failed),'valid lab cases',len(controls),'rounds',len(out),'observations',len(rows('checks')))
if complete:
 assert len(failed)==3 and len(set(controls))==11 and len(out)==29 and len(VMs)==16
 assert not any(not all(list(row.values())[2:])for row in out)
 assert not list(P('staging').glob('*/**/session.qcow2')) and not list(P('r3/vm/staging').glob('*/**/session.qcow2'))
 assert all(x['result']!='in-progress' for x in rows('runs'))
 assert all(x['packageOK']=='True' and not x['mismatches'] for x in rows('runs') if x['result']=='executed')
print('verification finished')
