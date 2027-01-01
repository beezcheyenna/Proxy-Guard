"""Build a private, sanitized test index. Keep logical result separate from runner completion."""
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

from audit import *
from pathlib import Path
import os,hashlib,tarfile
root=P(__file__).resolve().parent
os.chdir(root)
os.umask(0o077)
legacy=Path((_lab_root + '/tmp/lab-base'))
out=P('report');out.mkdir(exist_ok=True)
def digest(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(path,data):path.write_text(json.dumps(data,ensure_ascii=False,indent=1)+'\n')
def sheet(file,columns,rows):
 with (out/file).open('w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f);w.writerow(columns);w.writerows(rows)
def md(s):return str(s).replace('|','\\|').replace('\n',' ')
def link(file,title):
 assert P(file).exists(),file
 return '['+title+']('+str(file)+')'
def tbl(head,rows):
 result=['| '+' | '.join(head)+' |','| '+' | '.join(['---']*len(head))+' |']
 for row in rows:result.append('| '+' | '.join(md(z)for z in row)+' |')
 return '\n'.join(result)
def packfiles():
 packs=root/'candidate'
 checks=obj(P('inventory/target.json'))['approved']
 assert digest(packs/'SHA256SUMS')=='73331761b3610ad83e6044ba17fc8fa7084701ecce1b0302a058cda241f475ac'
 assert {s.split()[1]:s.split()[0]for s in (packs/'SHA256SUMS').read_text().splitlines()}==checks
 for name,h in checks.items():assert digest(packs/name)==h
 with tarfile.open(next(packs.glob('proxy-guard-source-*.tar.gz')))as archive:
  sources={m.name:hashlib.sha256(archive.extractfile(m).read()).hexdigest()for m in archive if m.isfile()and m.name.endswith(('resources/view/proxy-guard/overview.js','proxy-guard/worker.lua','proxy-guard/core.lua','proxy_guard_setup.js','proxy-guard/passwall-events.sh','proxy-guard/passwall-path.lua','proxy-guard/passwall-path-sync.uc','proxy-guard/fast-watch.uc','proxy-guard/native-net.lua'))}
 assert len(sources)>=8
 dump(out/'packages.json',{'packages':checks,'source':sources})
 return checks
def arm(checks):
 v=[]
 for path in sorted(P('arm').glob('*/arm.json')):
  rec=obj(path)
  tag=rec.get('package')
  st=rec.get('state')or {}
  ok=tag in checks and rec.get('sha256')==checks.get(tag)
  ready=(rec['result']=='executed'and ok and st.get('version')=='2.0.0'and st.get('enabled')==False and st.get('mode')=='monitor' and st.get('enforcement')=='off'and st.get('firewall_present')==False and rec.get('exit')==0 and all((path.parent/name).exists() for name in ['restart.txt','uninstall.log','identity.log','install.log']))
  v.append(dict(run=path.parent.name,chip=rec['chip'],version=rec['version'],package=tag,verified=ok,success=ready,cpu=rec.get('command',[''])[rec['command'].index('-cpu')+1]if '-cpu' in rec.get('command',[]) else ''))
 dump(out/'arm.json',v)
 return v
fws={'ow24':'OpenWrt 24.10.8','ow25':'OpenWrt 25.12.6','is24':'iStoreOS 24.10.8','is25':'iStoreOS 25.12.6','im24':'ImmortalWrt 24.10.7','im25':'ImmortalWrt 25.12.2'}
clients={'pwxr':'PW Xray','pwsr':'PW sing-box','p2x':'PW2 Xray','p2s':'PW2 sing-box','ocr':'OpenClash','nkr':'Nikki','hpr':'HomeProxy'}
def key(x):return x['group']+'/'+x['index']
def xref(x):return link(P('runs')/x['run']/'case.json',key(x))
def item(x,fn,title,where=None):
 return link(P('runs')/x['run']/(where or x['fw'])/'evidence'/fn,title)
def show(x,titles,which='browser'):
 return ' · '.join(item(x,name+'.png',title,which)for name,title in titles)
def id2run(data,g,i):return next(x for x in data if x['group']==g and x['index']==str(i).zfill(3))
def browser(x):return lines(row(x)[2]/'ui.jsonl')
def evidence(x,n,peer=False):
 d=row(x)[0]/'peer'/'evidence' if peer else row(x)[1]
 return lines(d/(n+'.jsonl'))
def network(x):
 p,d,b=row(x);markers=evidence(x,'milestones')
 if not markers:return False
 return all(any(r['step']==name for r in markers) for name in ['panel:ready','panel:inbound','calibrated'])
def validate(x,checks):
 p,d,b=row(x);a=obj(p/'case.json');x['calibrated']=network(x)
 x['fixture']=sum(1 for z in evidence(x,'milestones')if z['step']=='panel:inbound')
 x['checked_package']=None
 for n,h in a.get('kit',{}).items():
  if n.endswith(('.ipk','.apk')):
   r=(x['profile']+'/'if x['profile']!='2.0.0-4'else'')+n
   x['checked_package']=checks.get(r)==h
 mode=x['scene']
 if x['outcome']=='executed':
  assert x['checked_package'],x['run']
  assert a[x['fw']]['exit']==0 and a[x['fw']]['extracted']>0
  if mode.startswith('ui-'):assert any(n['id']=='complete'and n['value']==True for n in browser(x)),x['run']
  if mode=='smoke':
   s=obj(d/'factory.json')
   assert s['version']=='2.0.0'and s['enabled']==False and s['mode']=='monitor'and not s['firewall_present']and s['enforcement']=='off'
 x['cycle_full']=False
 if mode=='cycle'and x['outcome']=='executed':
  labels={'control.pre-direct','control.silent','control.restored','control.proxy'}|{t+'.'+s for t in ('healthy','failure','restore','off')for s in ('verdict','flow0','flow1')}
  targets={v['key']for v in evidence(x,'checks')if v.get('result')=='ok'}
  expected=('tcp','vless')
  x['cycle_full']=x['calibrated'] and labels<=targets and not x['review'] and (not x['args']or x['args']==['vless','tcp'])
 x['capture_status']=''
 if x['errors']:
  notes=set(s.get('what') for s in evidence(x,'observe-err'))
  x['capture_status']='，'.join(sorted(notes))
 x['screen_count']=len(list(b.glob('*.png'))) if b.exists() else 0
 x['duration']=int(x['finish']-x['start']) if x.get('finish') else ''
 return x
def disposition(x):
 notes=obj(P('inventory/notes.json'))
 k=key(x)
 if k in notes:return notes[k]
 if x['outcome']=='in-progress':return '未结束'
 if x['outcome']!='executed':return '未完成'
 if x['review']:return '差异需核对'
 if x['cycle_full']:return '基础闭环与基线一致'
 return '脚本已完成'
def registry():
 checks=packfiles();ar=arm(checks);cases=[];idx=[];series=[];assertions=[];captures=[];controls=[]
 for x in collect():
  x=validate(x,checks);cases.append(x);k=key(x);x['note']=disposition(x)
  p,d,b=row(x)
  if x['outcome']=='executed':
   if x['calibrated']:
    milestones=evidence(x,'milestones')
    node=next(z for z in milestones if z['step']=='panel:inbound')
    way=next((z.get('way')for z in milestones if z['step']=='client:prepare'),'')
    paths=next(z['paths'] for z in milestones if z['step']=='calibrated')
    controls.append([k,x['run'],x['profile'],x['fw'],x['client'],x['scene'],node.get('protocol'),node.get('network'),node.get('tls'),way,*paths])
   if x['scene']in ('ui-api','ui-board','ui-flicker','watch','observe','house','houseweb','bootpair','interval','textbad','textmanual','textoff','textweb','textgood'):series.append(analyse(x))
  idx.append([k,x['run'],x['profile'],x['fw'],x['client'],x['scene'],' '.join(x['args']),x['outcome'],x['note'],x['duration'],x['checks'],x['ui'],x['review'],','.join(x['deviations']),x['screen_count'],x['capture_status']])
  for f in [d/'checks.jsonl',p/'peer'/'evidence'/'checks.jsonl',b/'ui.jsonl']:
   for j in lines(f):
    if not j.get('result'):continue
    browser_case='id'in j
    def short(key):
     if key not in j:return ''
     return json.dumps(j[key],separators=(',',':'),ensure_ascii=False)[:220]
    assertions.append([k,x['run'],str(f.relative_to(p)),j.get('t'),j.get('id',j.get('key')),short('expected'if browser_case else'want'),short('value'if browser_case else'seen'),j['result']])
  if x['errors']:captures.append([k,x['run'],x['errors'],x['capture_status']])
 dump(out/'runs.json',cases);dump(out/'traffic.json',series)
 sheet('runs.csv','编号 证据目录 版本 固件 客户端 场景 参数 执行状态 人工归类 运行秒数 目标机断言 浏览器断言 需复核数 差异字段 截图数 旁路观察异常'.split(),idx)
 sheet('assertions.csv','编号 证据目录 证据文件 时间 断言 预期 实测 对照结果'.split(),assertions)
 sheet('routes.csv','编号 证据目录 版本 固件 客户端 场景 协议 传输 TLS 转发模式 IPv4_TCP IPv4_UDP IPv6_TCP IPv6_UDP'.split(),controls)
 sheet('capture-notes.csv','编号 证据目录 旁路观察异常数 说明'.split(),captures)
 combos={}
 for f in fws:
  for c in clients:
   opts=[r for r in cases if r['cycle_full']and r['fw']==f and r['client']==c]
   if opts:combos[f,c]=opts[-1]
 sheet('matrix.csv',['系统','客户端','编号','记录目录','脚本断言'],[[fws[f],clients[c],key(combos[f,c]),combos[f,c]['run'],combos[f,c]['checks']]if(f,c)in combos else [fws[f],clients[c],'未完成','','']for f in fws for c in clients])
 return cases,combos,series,ar
if __name__=='__main__':
 cases,combos,series,ar=registry()
 print(len(cases),'runs,',len(combos),'basis,',len(series),'trace cases')
 print('notes',dict(Counter(x['note'] for x in cases if '须单列'in x['note'])))

