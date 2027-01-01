if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import json,hashlib,re,csv,sys,os,statistics,collections,time
from pathlib import Path as P
from collections import Counter,defaultdict
from datetime import datetime,timezone
top=P((_lab_root + '/projects/2.0.0-r4-r6'))
assert P.cwd()==top
out=P('reports')
def obj(p):return json.loads(p.read_text())
def lines(f):return [json.loads(x)for x in f.read_text().splitlines()if x.endswith('}')]if f.is_file()else []
def sha(f):
 with f.open('rb')as src:return hashlib.file_digest(src,'sha256').hexdigest()
def dump(n,z):(out/n).write_text(json.dumps(z,indent=1,ensure_ascii=False)+'\n')
def sheet(n,head,values):
 with (out/n).open('w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f);w.writerow(head.split());w.writerows(values)
def utc(t):return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec='milliseconds')
def gap(zz,k='t'):return round(max([b[k]-a[k]for a,b in zip(zz,zz[1:])]or[0]),3)
def splitbad(records,fail):
 seg=[];block=None
 for v in records:
  if fail(v):
   if block==None:block={'start':v['start'],'last':v['start'],'n':0,'restored':None};seg.append(block)
   block['last']=v['start'];block['n']+=1
  elif block!=None:block['restored']=v['start'];block['to_next_s']=round(v['start']-block['start'],3);block=None
 return seg
def total(z):
 g=Counter()
 for line in z['drops']:
  v=re.search('counter packets ([0-9]+).*proxy-guard:([a-zA-Z_-]+)',line)
  if v:g[('in'if line.startswith('iifname')else'out')+'/'+v[2]]+=int(v[1])
 return g
def query(path):
 x=obj(path/'case.json')
 name=x['pair'];v=x['variant'];fw=x['fw'];kit=top/x['script'];d=path/fw/'evidence'
 r=dict(pair=name[:-3],version=v,folder=path.name,source=x['script'],status=x['result'],start=x['started'],fw=fw,client=x['client'],task=[x['fw'],x['client'],x['scenario'],*x['args']])
 if x['result']!='executed':return r,[]
 r.update(end=x['finished'],seconds=round(x['finished']-x['started']),program=x['runner'])
 assert x['runner']==sha(kit/'runner.py')
 r['verified']=True;target=top/'bundles'/v
 manifest=obj(top/'checks'/(v+'.json'))
 assert sha(target/'SHA256SUMS')==manifest['sha']
 for fn,digest in x['kit'].items():
  if fn=='version':assert digest==hashlib.sha256((v[1]+'\n').encode()).hexdigest()
  elif fn.endswith(('.ipk','.apk','.pem')):
   assert digest==sha(target/fn)==manifest['items'][fn]
   if fn.endswith(('.apk','.ipk')):
    r.update(package=fn,package_digest=digest)
    assert digest in (path/fw/'verify.txt').read_text()
  else:assert digest==sha(kit/fn)
 r['installed']=next(line for line in (d/'packages-after').read_text().splitlines()if line.startswith('luci-app-proxy-guard'))
 assert re.search(r'2\.0\.0-r?'+v[1]+r'(\s|$)',r['installed'])
 r['env']=[line for line in(d/'packages-after').read_text().splitlines()if line.startswith(('luci-app-passwall','xray-core','sing-box'))]
 assert x[fw]['exit']==0
 z=defaultdict(list)
 for n in 'milestones checks ping sent arrivals keep https visits dns-activity responses events kernel file-events product-events path-audit config-sample status timing delay cpu lock-owners observe-err meter-error pressure probe edge-lease edge-state'.split():z[n]=lines(d/(n+'.jsonl'))
 m=z['milestones']
 def stamp(label):return next((u['t']for u in m if u['step']==label),None)
 a=stamp('natural:start');b=stamp('natural:end')
 r['params']=[(u['step'],u.get('version'),u.get('way'),u.get('core'),u.get('paths'))for u in m if u['step']in ('client:prepare','panel:ready','client:import','calibrated')]
 r['cfg']=sha(d/'last-guard.uci')
 r['flags']=[u['key']for u in z['checks']if u['result']!='ok']
 r['faults']=[u for u in m if u['step']=='fixture:response']
 r['check_count']=len(z['checks'])
 if not a or not b:return r,[]
 r['span']=[a,b]; r['duration']=round(b-a,3)
 rr={t['tag']:t for t in z['arrivals']}
 panel=next(i['version']for i in m if i['step']=='panel:ready')
 base=next(i['paths']for i in m if i['step']=='calibrated')
 assert base==['proxy','proxy','direct','direct']and panel=='3.12.0'
 addresses={'10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60'}
 def arrived(g):return sum(q['tag'] in rr for q in g['probes'])
 def period(l,h,label):
  def take(name):return [i for i in z[name]if l<=i.get('start',i.get('t0',i['t'])) and i['t']<=h]
  pings=take('ping')
  t={'window':label,'start':round(l-a,3),'s':round(h-l,3)}
  for k in ['wan4','wan6','gateway4','gateway6']:
   rec=[v for v in pings if v['target']==k];t[k]=[sum(not v['ok']for v in rec),len(rec)]
   t[k+'_seg']=splitbad(rec,lambda v:not v['ok'])
   t[k+'_gap_s']=gap(rec,'start')
  groups=take('sent');recv=sum(arrived(g)for g in groups);tx=sum(len(z['probes']) for z in groups);echo=sum(i['echo']for g in groups for i in g['probes'])
  bad=[];kbad=[]
  for g in groups:
   for j,msg in enumerate(g['probes']):
    receipt=rr.get(msg['tag'])
    if receipt and (receipt['source']in addresses)!=(base[j]=='direct'):bad.append(msg['tag'])
  t.update(tx=tx,rx=recv,response=echo,absent=tx-recv,timeout=tx-echo,wrong=bad,groups=len(groups),empty=sum(arrived(g)==0 for g in groups),empty_seg=splitbad(groups,lambda g:not arrived(g)),group_gap=gap(groups,'start'))
  keep=take('keep');seen=set()
  kcount=ksuccess=ksent=krec=0
  for item in keep:
   tag=item.get('tag','QA2-keep-'+str(item.get('n')))
   if tag in seen or item.get('n')==0:krec+=1;continue
   seen.add(tag);kcount+=1;ksuccess+=int(item.get('ok',False));ksent+=int(tag in rr)
   if tag in rr and rr[tag]['source']in addresses:kbad.append(tag)
  t.update(keep=[ksuccess,kcount,ksent,krec],keep_direct=kbad,web=Counter(str(w.get('code')or w.get('err'))for w in take('visits')),https=Counter(w.get('host','')+' '+str(w['status'])for w in take('https')if w.get('host') in ('hb.pghb.app','one.test','two.test')),dns=len(take('dns-activity')))
  t['elements']=Counter(e['name']+'-'+str(e['op'])for e in take('events')if e['table']=='passwall'and e['op']in(12,14))
  status=[s['value'] for s in take('file-events')if s['name']=='status.json']
  t['writes']=Counter((s.get('lease_write')or{}).get('result','-') for s in status)
  t['wakeups']=Counter(s.get('reason')or'-' for s in status)
  t['lease_max_wait_ms']=max([(s.get('lease_write')or{}).get('lock_wait_ms')or 0 for s in status]or[0])
  k=take('kernel');t['kernel_gap_s']=gap(k);t['kernel_samples']=len(k);t['drops']=total(k[-1])-total(k[0]) if k else {}
  t['empty_sets']=Counter(f for row in k for f,values in row['ifaces'].items()if not values)
  t['path_updates']=len(take('path-audit'));t['request']=sum(bool(i.get('requested'))for i in take('path-audit'))
  t['path_busy']=sum(bool(i.get('busy'))for i in take('path-audit'))
  t['max_pause']=round(max([i['gap']for name in ('timing','delay')for i in take(name)]or[0]),3)
  t['locks']=len(take('lock-owners'))
  return t
 r.update(period(a,b,'all'))
 r['parts']=[]
 for i,u in enumerate(m):
  if u['step']=='window:begin':
   stop=next(v for v in m[i+1:]if v['step']=='window:end'and v['window']==u['window'])
   r['parts'].append(period(u['t'],stop['t'],u['window']))
 r['measure']=Counter({name:len(z[name])for name in ('kernel','events','cpu','lock-owners','file-events','status','observe-err','meter-error','path-audit')})
 r['observer']=Counter(u.get('what',u.get('error',''))for s in ['meter-error','observe-err']for u in z[s])
 r['lock_readable']=sum(bool(u['locks_visible'])for u in z['cpu'])
 r['configs']={a:len({u['sha']for u in z['config-sample']if u['kind']==a})for a in ('client','rules')}
 r['artificial']=z['pressure']
 tl=[]
 def add(tm,src,event,val='',end=''):
  if a<=tm<=b:tl.append([name,round(tm-a,4),round(tm,4),src,event,val,round(end-a,4) if end else ''])
 for u in m:add(u['t'],'stage',u['step'],u.get('window',''))
 for u in z['ping']:add(u['start'],'ping',u['target'],'ok' if u.get('ok') else 'timeout',u['t'])
 for u in z['https']:add(u['t'],'site',u.get('host'),u.get('status'))
 for u in z['visits']:add(u['start'],'visit',u.get('host'),u.get('code')or u.get('err'),u['t'])
 for u in z['sent']:add(u['start'],'traffic',u['n'],str(arrived(u))+'/4',u['t'])
 for u in z['file-events']:
  if u['name']=='status.json':
   v=u['value'];lease=v.get('lease_write')or{}
   add(u['t'],'status',v.get('reason'),'/'.join(str(t)for t in [lease.get('result'),lease.get('lock_wait_ms'),v.get('passwall_elements_since')]))
 for u in z['kernel']:add(u['t'],'kernel',','.join(k for k,v in u['ifaces'].items()if not v)or 'present',str(dict(total(u))))
 for u in z['path-audit']:add(u['t'],'path','matched'if u['match']else'mismatch','request'if u['requested']else'busy' if u['busy']else'')
 for u in z['events']:
  if u['table']=='passwall' and u['op']in(12,14):add(u['t'],'nft',u['name'],u['op'])
 for u in z['pressure']:add(u['t'],'fixture',u.get('stage'),u.get('label'))
 return r,sorted(tl,key=lambda z:z[1])
def loadall():
 a=[];tm=[]
 for p in sorted(P('runs').iterdir()):
  if not (p/'case.json').is_file():continue
  x,t=query(p);a.append(x);tm+=t
 return a,tm
def quick(r):
 return [r['pair'],r['version'],r['status'],r.get('wan4'),r.get('wan6'),r.get('gateway4'),r.get('gateway6'),r.get('rx'),r.get('tx'),r.get('response'),len(r.get('wrong',[])),r.get('keep'),str(dict(r.get('web',{}))),r.get('writes',{}).get('revoked',0),str(dict(r.get('elements',{}))),r.get('flags')]
if __name__=='__main__':
 a,tm=loadall()
 print(utc(time.time()),Counter(r['status']for r in a))
 for r in a[-6:]:print(*quick(r))
 dump('observed.json',a)
 sheet('per-run.csv','组 版本 脚本 外侧IPv4丢包及总数 外侧IPv6丢包及总数 网关IPv4丢包及总数 网关IPv6丢包及总数 实际抵达 发送 应答 路径不符 长连接及时及总数接收重连 页面 撤回采样 地址事件 脚本标记',[quick(r)for r in a])
 sheet('time.csv','配对号 相对秒数 开机秒数 来源 事件 值 结束相对秒数',tm)

