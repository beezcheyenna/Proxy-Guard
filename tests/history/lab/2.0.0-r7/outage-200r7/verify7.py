if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import defaultdict,Counter
import os,sys,hashlib,json,csv,re,time,statistics,shutil
from datetime import datetime,timezone
from vmguard import vmstate,Q
assert Q==P.cwd()
report=P('report')
def sha(f):
 with f.open('rb')as src:return hashlib.file_digest(src,'sha256').hexdigest()
def read(f):
 return f.read_text(errors='replace')if f.is_file()else ''
def data(f):return json.loads(f.read_text()) if f.is_file()else {}
def lines(f):
 if f.is_file():
  for n,l in enumerate(f.read_text(errors='replace').splitlines(),1):
   if l.endswith('}'):
    try:yield json.loads(l)
    except Exception:pass
def put(f,x):
 (report/f).write_text(json.dumps(x,ensure_ascii=False,indent=1)+'\n')
def sheet(f,cols,rows):
 with (report/f).open('w',encoding='utf-8-sig',newline='')as fd:
  w=csv.writer(fd);w.writerow(cols.split());w.writerows(rows)
def epoch(t):return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec='seconds')
def pct(v,p=.95):return round(sorted(v)[int((len(v)-1)*p)],3)if v else None
def distribution(y):
 return [round(statistics.mean(y),3),pct(y,.95),round(max(y),3)]if y else []
def plans():
 files={}
 for p in sorted(P('plans').glob('*.queue')):
  for l in p.read_text().splitlines():
   if not l.strip()or l.startswith('#'):continue
   k,cap,kit,fw,cl,sc,*args=l.split()
   assert k not in files
   files[k]=dict(code=k,plan=p.stem,cap=int(cap),kit=kit,fw=fw,client=cl,scenario=sc,args=args)
 return files
def folderbycode():
 files={}
 for f in sorted(P('runs').glob('*/case.json')):
  c=data(f);key=c['code'];assert key not in files;files[key]=f.parent
 return files
def after(root,version):
 c=data(root/'case.json')
 assert c['variant']==version and c['profile']=='2.0.0-'+version[1]
 return c
direct={'10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60'}
proxy={'9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1'}
def path(j,got):
 if not got:return 'missing'if j['echo']else'silent'
 peer=got['source']
 val='direct' if peer in direct else 'proxy' if peer in proxy else 'unknown'
 return val if j['echo']else 'oneway-'+val
def simple(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'))[:500]
def audit(final=False):
 expected=plans();roots=folderbycode();logs=list(lines(P('logs/vm.jsonl')))
 starts=[z for z in logs if z['event']=='boot'];stop=[z for z in logs if z['event']=='exited'];peak=max(z['count'] for z in logs)
 assert peak<=6
 if final:
  assert set(expected)==set(roots)and not any(t.is_dir()for t in P('staging').iterdir())and not vmstate()
  assert logs[-1]['event']=='dispatcher_end'and logs[-1]['count']==0
  assert Counter((z['run'],z['pid'])for z in starts)==Counter((z['run'],z['pid'])for z in stop)
 manifests={}
 for v in ('r3','r4','r7'):
  bundle=P('bundles')/v
  check=data(P('checks')/(v+'.json'))
  assert sha(bundle/'SHA256SUMS')==check['sha'] and len(check['items'])==12
  assert all(sha(bundle/k)==h for k,h in check['items'].items())
  manifests[v]=check
 sched={z['code']:z for z in logs if z['event']=='schedule'};assert len(sched)==sum(z['event']=='schedule'for z in logs)
 pids={(z['run'],z['pid']):z for z in starts};exits={(z['run'],z['pid']):z for z in stop}
 roll=[];vmlog=[];issues=[];checks=[];traffic=[];cases=[];screens=[];mismatch=[];service=[];applied=Counter()
 sig=data(P('inventory/bases.json'))
 for code,root in roots.items():
  c=data(root/'case.json');e=expected[code];fw=c['fw'];p=root/fw;d=p/'evidence';u=root/'browser/evidence';kit=P(c['script'])
  ver='r'+code[0];check=manifests[ver]
  assert c['code']==code and c['variant']==ver and c['script']=='scripts/'+e['kit']and all(c[k]==e[k]for k in ('fw','client','scenario','args'))
  row=dict(e,path=str(root),result=c['result'],utc=epoch(c['started']))
  if c['result']=='in-progress':
   assert not final
   cases.append(row);continue
  x=after(root,ver);assert sha(kit/'runner.py')==c['runner']
  row['seconds']=round(c['finished']-c['started'],1)
  complete=c['result']=='executed'
  for what in (fw,'browser','peer'):
   if what not in c:continue
   info=c[what]
   if 'command'not in info:
    assert not complete;continue
   arg=info['command'];pid=info['pid'];dev=[arg[j+1]for j,v in enumerate(arg)if v=='-netdev']
   assert '-nodefaults'in arg and arg[arg.index('-nic')+1]=='none'
   assert len(dev)==(0 if fw.startswith('arm')else 2 if c['scenario']=='bootpair'else 1)
   assert all(z.startswith('stream,') and re.search(',addr.type=unix,addr.path='+str(Q)+'/staging/[a-f0-9]{8}/(link|transport)$',z)for z in dev)
   assert not any(a.startswith(('tap,','user,','bridge,','socket,listen=','vde,','vhost-user,')) for a in arg)
   if not fw.startswith('arm'):
    for f in info['base_chain']+info['mounts'][1:]:assert f in sig
    assert all('if=virtio,format=raw,readonly=on,file='+f in arg for f in info['mounts'])
   else:assert info['base']in sig and info['kernel']==sig[arg[arg.index('-kernel')+1]][1]
   assert (code,pid)in pids and (code,pid)in exits and exits[code,pid]['rc']==info['exit']
   vmlog.append([code,what,pid,arg[0],arg[arg.index('-cpu')+1],arg[arg.index('-smp')+1],arg[arg.index('-m')+1],epoch(pids[code,pid]['time']),epoch(exits[code,pid]['time']),info.get('exit'),len(dev),pids[code,pid]['count'],e['cap'],str(root)])
  vm=c[fw]
  if fw.startswith('arm'):
   actual=vm.get('package','');installed=vm.get('installed_line')
   if actual:assert check['items'][actual]==vm['sha256']
   base=read(p/'identity.log')
  else:
   actual='';installed=c.get('installed_line');base=read(p/'base.txt')
   for f,h in c.get('kit',{}).items():
    if f.endswith(('.ipk','.apk','.pem')):
     assert check['items'][f]==h
     if f.endswith(('.apk','.ipk')):actual=f
    elif f=='version':assert hashlib.sha256((ver[1]+'\n').encode()).hexdigest()==h
    else:assert sha(kit/f)==h,(code,f)
  h=check['items'].get(actual)
  verified=bool(h and h in read(p/'verify.txt')and installed and re.search(r'2\.0\.0-r?'+ver[1]+r'(\s|$)',installed))
  if complete:assert verified,code
  if verified:applied[actual]+=1
  release=re.search("DISTRIB_DESCRIPTION='([^']+)'",base)
  if not release:release=re.search("DISTRIB_RELEASE='([^']+)'",base)
  row.update(version=release[1]if release else'',pkg=actual,hash=h,installed=installed,verified=verified)
  ctrl=list(lines(d/'checks.jsonl'));ui=list(lines(u/'ui.jsonl'));signs=[]
  for rec in ctrl+ui:
   if 'result'in rec:
    ident=rec.get('key',rec.get('id'))
    checks.append([code,ident,rec['result'],simple(rec.get('seen',rec.get('value'))),simple(rec.get('want',rec.get('expected'))),simple(rec.get('note',rec.get('detail')))])
    if rec['result']in ('review','fail'):signs.append(ident)
  issues.extend([[code,'assertion',k]for k in signs])
  js=[t for t in ui if t.get('id')in('http','js-error','driver-error')]
  ui_early=[t for t in js if (t.get('id')=='http'and t.get('value')==403 and t.get('detail')=='/cgi-bin/luci/')or (t.get('id')=='js-error' and 'uci/get failed with error -32002: Access denied'in str(t.get('value'))and any(e.get('id')=='http'and e.get('value')==403 and e.get('detail')=='/cgi-bin/luci/'and e.get('t','')<=t.get('t','')for e in ui))]
  notes=[x for x in js if x not in ui_early]
  for x in notes:issues.append([code,x.get('id'),simple(x.get('value'))])
  row.update(assertions=sum('result'in t for t in ctrl+ui),checks=len(ctrl),ui=len(ui),early=len(ui_early),js=notes,review=signs)
  images=list(u.glob('*.png'));row['screens']=len(images)
  for f in images:screens.append([code,str(f),f.stat().st_size])
  marks=list(lines(d/'milestones.jsonl'));panel=[m['version']for m in marks if m['step']=='panel:ready']
  assert not panel or panel==['3.12.0'],(code,panel)
  row['panel']=panel
  row['link']=[{k:v for k,v in m.items() if k in ['app','protocol','network','tls','core','way','port']}for m in marks if m['step']in ('client:prepare','panel:inbound','client:import')]
  row['env']=[l for l in read(d/'packages-after').splitlines() if l.startswith(('luci-app-passwall','luci-app-nikki','luci-app-openclash','luci-app-homeproxy','xray-core','sing-box','mihomo'))]
  arr=defaultdict(list)
  for pkt in lines(d/'arrivals.jsonl'):arr[pkt['tag']].append(pkt)
  samples=list(lines(d/'samples.jsonl'));div=0
  for g in samples:
   for j,pkt in enumerate(g.get('probes',[])):
    tag=pkt['tag'];hits=arr.get(tag,[]);observed=path(pkt,hits[0]if hits else None)
    if observed!=g['paths'][j]:div+=1;mismatch.append([code,g['key'],tag,g['paths'][j],observed])
    traffic.append([code,g['key'],tag,pkt['version'],pkt['proto'],round(pkt['t0'],4),len(hits),int(pkt['echo']),g['paths'][j],observed])
  row['sample_groups']=len(samples);row['late']=div
  if c['scenario']=='cycle':
   stages=('healthy','failure','restore','off')
   select=[g for g in samples if any(g['key']==phase+str(j)for phase in stages for j in range(2))]
   row['selected']=len(select);row['cycle_tags']=sum(len(g.get('probes',[]))for g in select)
   row['arrived']=sum(bool(arr.get(pkt['tag']))for g in select for pkt in g['probes'])
   row['responded']=sum(bool(pkt['echo'])for g in select for pkt in g['probes'])
   row['silent']=sum(not arr.get(pkt['tag'])and not pkt['echo']for g in select if g['key'].startswith('failure')for pkt in g['probes'])
   row['cycle_pass']=bool(complete and row['cycle_tags']==32 and row['arrived']==24 and row['responded']==24 and row['silent']==8 and not signs and not div)
  def gap(src):
   vals=[z['t'] for z in lines(d/(src+'.jsonl'))]
   return round(max([b-a for a,b in zip(vals,vals[1:])]or[0]),3)
  kg=gap('kernel');dg=max([s.get('gap',0)for src in ('timing','delay')for s in lines(d/(src+'.jsonl'))]or[0])
  errs=[z.get('what',z.get('error','?'))for f in ('observe-err','meter-error','monitor7-err')for z in lines(d/(f+'.jsonl'))]
  row.update(kernel_interval=kg,delay=round(dg,3),errors=Counter(errs),cpu_interval=gap('cpu'),timing_flag=kg>2.5 or dg>.9)
  if row['timing_flag']or errs:service.append([code,kg,round(dg,2),str(row['errors'])])
  if not complete:issues.append([code,'runner',str(c.get('error',vm.get('error','')))[:210]])
  roll.append([code,e['plan'],fw,c['client'],c['scenario'],' '.join(c['args']),c['result'],row['utc'],row['seconds'],row['version'],verified,actual,h,len(ctrl),len(ui),len(images),len(samples),div,kg,row['delay'],' '.join(signs),str(root)])
  cases.append(row)
 if final:assert len(starts)==len(vmlog)
 status=Counter(c['result']for c in cases)
 put('results.json',cases)
 sheet('runs.csv','编号 计划 固件 客户端 场景 参数 执行状态 开始UTC 秒 固件版本 来宾校验 包名 SHA256 功能记录 UI记录 截图 收发组 迟到或不一致 内核采样最大间隔 来宾最大调度间隔 脚本标记 目录',roll)
 sheet('assertions.csv','编号 检查 结果 实际 期望 说明',checks)
 sheet('traffic.csv','编号 采样 标记 IP 协议 发出时刻 真实抵达数 及时回应 即时判断 全量复核',traffic)
 sheet('late.csv','编号 采样 标记 即时 最终',mismatch)
 sheet('flags.csv','编号 来源 需核对记录',issues)
 sheet('vms.csv','编号 角色 PID 程序 CPU 虚拟核 内存MiB 启动UTC 结束UTC 退出码 本地虚拟链路 启动时总数 任务上限 目录',vmlog)
 sheet('timing.csv','编号 内核采样最大间隔 来宾调度间隔 采集提示',service)
 sheet('screenshots.csv','编号 路径 字节',screens)
 put('packages.json',applied)
 print(epoch(time.time()),len(expected),'queued',status,'verified',sum(applied.values()),'VMs',len(starts),len(stop),'peak',peak,'checks',len(checks),'shots',len(screens),'time flags',len(service),'review',len(issues),'late',len(mismatch))
 print('pending',[k for k in expected if k not in roots][:4])
 print('issues',[(x['code'],x['result'],x.get('review',[])[:3],x.get('timing_flag',False))for x in cases if x.get('review')or x.get('timing_flag')or x.get('errors')or x['result']=='incomplete'][-9:])
 return cases
if __name__=='__main__':audit('--final'in sys.argv)

