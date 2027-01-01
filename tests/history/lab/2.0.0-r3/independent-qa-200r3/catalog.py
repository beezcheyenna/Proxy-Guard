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
 packs=legacy/'opt/cand37/artifacts/v14/gnu17-set'
 release=obj(legacy/'extended/records/release37.json')['approved']
 recorded={s.strip().split()[-1]:s.split()[0]for s in (packs/'SHA256SUMS').read_text().splitlines()if s.strip()}
 assert recorded==release and len(release)==12
 assert digest(packs/'SHA256SUMS')=='055baa40d87efebb51c476331257490ef1f27c4bda671ccf9f9dc34c400000f0'
 for name,expected in release.items():assert digest(packs/name)==expected
 checks=dict(release)
 for tag in ['repaired','release']:
  p=next((root/'inventory/refs'/tag).glob('*.ipk'))
  checks[tag+'/'+p.name]=digest(p)
 assert checks['release/luci-app-proxy-guard_1.0.2-1_all.ipk']=='67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710'
 assert checks['repaired/luci-app-proxy-guard_1.0.2-1_all.ipk']=='a7c01188d1e42fbee2cb9da12a1ca08750791c7ced930ac349564c53267d5dc9'
 with tarfile.open(next(packs.glob('proxy-guard-source-*.tar.gz')))as archive:
  sources={m.name:hashlib.sha256(archive.extractfile(m).read()).hexdigest()for m in archive if m.isfile()and m.name.endswith(('resources/view/proxy-guard/overview.js','proxy-guard/worker.lua','proxy-guard/core.lua','proxy_guard_setup.js','proxy-guard/passwall-events.sh','proxy-guard/passwall-path.lua','proxy-guard/passwall-path-sync.uc','proxy-guard/fast-watch.uc','proxy-guard/native-net.lua'))}
 assert len(sources)==9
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
   r=(x['profile']+'/'if x['profile']!='2.0.0-3'else'')+n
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
def disposition(r):
 k=key(r);scene=r['scene']
 if r['outcome']=='in-progress':return '执行中'
 if r['outcome']=='incomplete':
  if k.startswith(('uisetup/','openpage2/')):return '页面驱动未就绪，已更换定位后复跑'
  if k=='ui-more1/002':return '向导放过 0 后跳页，原脚本失去焦点。见 UI-01'
  if k in ['clients1/002','deep1/000']:return 'HomeProxy 原厂端口集合需校准，见 extra-a/001 与 matrix-hp/000'
  if k=='controls1/001':return '客户端首次启动未稳定，预检停止，见 clients1'
  if k=='deep1/002':return '测试脚本局部变量错误，已由 extra-a/000 复跑'
  if k=='realistic/000':return '独立 DNS 端口与 ChinaDNS-NG 冲突，已用 pw-dns 重跑'
  if k.startswith('living/'):return '多站点 HTTPS 测试服务未就绪，尚未测试插件'
  if k.startswith('duet1/'):return '外部测试机启动或端口占用，改由独立网络命名空间重建'
  if k.startswith('unsorted/'):return '首轮部署步骤未完成，见 smoke3'
  return '未完成，须单列'
 if k=='pw-live/000':return 'PW-01 提示截图，伴有检测超时，单独复跑'
 if r['group'].startswith('pw-') and scene in ('house','houseweb','ui-flicker'):
  stats=natural(row(r)[1])
  t=trace(row(r)[1])
  if 'plainonly'in r['args'] and not r['review']:return 'PW-01 未启用插件对照'
  if stats and stats['client_updates'] and t.get('without_receipt') and any('防火墙规则核验' in str(l['value'].get('reason')) for l in evidence(r,'file-events') if t['began']<=l['t']<=t['ended']):
   return 'PW-01 更新动态集合后反复核验与断流'
  if not r['review']:return 'PW-01 对照，未采到断流'
 if k=='interval-proof/001':return '1 次长连接晚到，4 个 ping 目标均正常'
 if k=='details/004':return '诊断执行超时，应用设置未变，单列复查'
 if k=='details/005':return '采样出现约 3 秒间隔，服务放行集短暂为空'
 if scene=='ui-ghost':
  a={v['id']:v['value'] for v in browser(r)}
  if a.get('inactive.control')==False and a.get('attempt.trial')==False and a.get('control.trial')==True:return 'UI-03 隐藏旧值阻止启用'
 if r['profile']=='repaired':return '旧冻结包复现 OLD-01'
 if r['profile']=='release':return '正式旧版正常对照'
 if scene in ('ui-enable','ui-wizard','ui-forms')and(any('port.0'in u for u in r['deviations']) or scene!='ui-forms'):return 'UI-01 表单与启用校验'
 if scene=='ui-bounds':return '表单保存证据'
 if scene=='ui-board':
  if k=='screen-live/002':return '检测显示对照，准备期 1 组回包超时'
  if panel(*row(r)[1:])['blank_during_block']:return 'UI-02 阻断中最近结果消失'
 if k=='localapi/001':return '第二个请求返回 503，后续状态与未获受理一致'
 if k.startswith('home2/'):return '辅助域名解析未校准，单列流量采样'
 if scene=='exitext' or scene in ('textbad','textmanual','textweb'):return '出口查询超时与许可到期专项'
 if k=='detection-a/005'and r['deviations']==['partial.alive']:return '严格轮首项失败即停止，第二站未发请求'
 if k=='detection-a/006':return '采样时已达到 3 次失败，门限行为一致'
 if k=='textip/004':return '仅主查询超时期间 1 组晚到，外侧完整收到'
 if r['group']=='device'and r['deviations'] and all(z.endswith('.dns')for z in r['deviations']):return '保留域名收到 NXDOMAIN，见 lanverify 校准'
 if r['group']=='home3'and r['deviations']==['client.change']:return '已访问站点，未见动态集合更新'
 if r['review']:return '观测差异，须单列'
 if r['cycle_full']:return '基础闭环一致'
 if scene.startswith('ui-'):return '页面操作完成'
 return '已核对'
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

