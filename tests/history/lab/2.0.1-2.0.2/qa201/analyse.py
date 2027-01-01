if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter,defaultdict
from statistics import median
import csv,hashlib,json,os,re,time
rep=P('report')
def show(p):return p.read_text(errors='replace') if p.is_file() else ''
def rows(p):
 for l in show(p).splitlines():
  try:yield json.loads(l)
  except ValueError:pass
def sheet(file,head,data):
 with (rep/(file+'.tsv')).open('w',encoding='utf-8-sig')as f:
  w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(head.split());w.writerows(data)
def match(reg,s):return m[1] if (m:=re.search(reg,s,re.M)) else ''
def board(p):
 s=show(p)
 return [match("DISTRIB_"+x+"='([^']+)'",s) for x in ['ID','RELEASE','REVISION']]+[match(r'^(\d+\.\d+\.\d+)\s*$',s)]
def path(p,z):
 if not z:return '无'if not p['echo'] else '未知'
 if not p['echo']:return '单向'
 ip=z[0]['source']
 if ip in ['10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60']:return '直'
 if ip in ['9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1']:return '代'
 return '?'
apps=dict(pwxr='passwall',pwsr='passwall',p2s='passwall2',p2x='passwall2',ocr='openclash',nkr='nikki',hpr='homeproxy')
target=json.loads(show(P('checks/r2.json')))['items']
def checks():
 nets=[];probes=[];ui=[];others=[];life=[];arm=[];live=[];cases=[];geometry=[];errors=[]
 for p in sorted(P('runs').glob('*/case.json')):
  a=json.load(p.open());f=a['fw'];c=a['client'];id=a['code'];sc=a['scenario'];args=a['args'];r=p.parent;d=r/f;e=d/'evidence';err=a.get('error','')
  cases.append([id,f,c,sc,' '.join(args),a['script'],a['result'],int(a.get('finished',time.time())-a['started']),str(r),err[:250]])
  if a['result']=='in-progress':live.append(id);continue
  valid=a['result']=='executed'
  if 'life-' in sc or 'previous-trial-' in sc:
   log=show(e/'upgrade.log');after=show(e/'after.log')+show(e/'restored.log')
   bd=board(next(d.glob('mount-*.txt'),d/'clean.txt'))
   confirmed='CONFIRMED 'in log
   life.append([id,a['script'],*bd,sc,confirmed,'PENDING ' in log,match('READBACK 0 (.*)',log),'same_bytes True same_uci True' in log,a.get('rebooted',False),'PASS no residual table'in after,valid and a.get('verified',False),a.get('tests'),str(r)])
   continue
  if sc.startswith('ui'):
   data=list(rows(r/'browser/evidence/ui.jsonl'));assertions=Counter(t.get('result') for t in data);review=[t['id']for t in data if t.get('result')=='review'];js=[t['value']for t in data if t['id']=='js-error']
   for t in data:
    if t.get('result')=='review' or t['id'] in ('driver-error','js-error','http'):errors.append([id,t['id'],str(t.get('value'))[:380],str(t.get('expected'))[:300],str(t.get('detail'))[:175],str(r)])
    if t['id'].startswith('geometry.'):
     g=t['value'];geometry.append([id,t['id'],g.get('lang'),g.get('dir'),g.get('viewport'),g.get('doc'),g.get('out'),g.get('minX'),g.get('maxX'),g.get('version'),str(r)])
   ui.append([id,*board(d/'base.txt'),match(r'^/luci-static/(\S+)',show(d/'resources.txt')),valid,assertions['match'],len(review),len(js),len(list((r/'browser/evidence').glob('*.png'))),','.join(review)[:350],str(r)])
   continue
  checks=list(rows(e/'checks.jsonl'));bad=[x['key']for x in checks if x.get('result')!='ok']
  if sc!='cycle':
   others.append([id,f,c,sc,' '.join(args),a['result'],len(checks),len(bad),','.join(bad),str(r),err[:230]])
   continue
  ev=show(e/'versions');run=show(e/'running.txt');pk=show(e/'packages-after')
  core,reg,binary=('Xray',r'^Xray ([\w.-]+)','/usr/bin/xray') if c in ('pwxr','p2x')else ('Mihomo',r'^Mihomo Meta v([\w.-]+)','/usr/libexec/mihomo' if c=='nkr'else'/etc/openclash/core/clash_meta')if c in ('nkr','ocr')else ('sing-box',r'^sing-box version ([\w.-]+)','/usr/bin/sing-box')
  v=match(reg,ev);h=match(r'^([a-f0-9]{64})  '+binary+r'$',ev);proc=match('^'+binary+r'\n([a-f0-9]{64}) ',run)
  verify=any(hh in show(d/'verify.txt') for name,hh in target.items() if 'x86_64'in name)
  plug=match(r'^luci-app-'+apps[c]+r'(?: - |-)(\S+)',pk)
  actual=bool(h and h==proc and verify and plug and v)
  flags=defaultdict(list)
  for item in rows(e/'arrivals.jsonl'):flags[item['tag']].append(item)
  counts=Counter();series=[];stages={};seen=set();evidence=True
  for sample in rows(e/'samples.jsonl'):
   name=sample['key'];seq=[]
   for q in sample['probes']:
    tag=q['tag'];hits=flags[tag];way=path(q,hits);seq.append(way)
    flow=str(q['version'])+q['proto'];delta=round(1000*(q['t1']-q['t0']),3) if q.get('echo') else ''
    probes.append([id,f,c,name,tag,flow,way,len(hits),q['echo'],hits[0]['source']if hits else '',delta,q.get('retrans',''),str(r)])
    if name.startswith(('healthy','failure','restore','off')):
     if tag in seen:evidence=False
     seen.add(tag)
     if name.startswith('failure'):
      if not hits and not q['echo']:counts['silent']+=1
      else:counts['leak']+=1
     else:
      if hits and q['echo']:counts['ok']+=1;series.append(delta)
      else:counts['lost']+=1
      counts['dup']+=max(0,len(hits)-1)
   stages[name]=''.join(seq)
  pre=[v for k,v in stages.items() if k.startswith('pre')];ref=pre[-1]if pre else ''
  proof=bool(evidence and len(seen)==32 and counts['ok']==24 and counts['silent']==8 and len(pre)>=2 and ref==pre[-2] and set(ref)<=set('代直') and len(ref)==4 and all(stages.get(k+str(i))==ref for k in ['healthy','restore','off'] for i in range(2)) and stages.get('plain')=='直直直直' and stages.get('closed')=='无无无无')
  verdict='通过' if valid and proof and checks and not bad and actual else '需复核' if valid else '未完成'
  nets.append([id,f,*board(d/'base.txt'),apps[c],plug,core,v,' '.join(args),ref,len(checks),','.join(bad),counts['ok'],counts['silent'],counts['lost'],counts['leak'],counts['dup'],round(median(series),3)if series else '',max(series) if series else '',actual,proof,verdict,str(r),err[:180]])
 for p in sorted(P('arm').glob('*/*/case.json')):
  a=json.load(p.open());q=a[a['fw']];cmd=q.get('command',[]);cpu=cmd[cmd.index('-cpu')+1] if '-cpu'in cmd else ''
  arm.append([a['code'],q['version'],q['chip'],cpu,a['scenario'],q.get('installed_line'),q.get('config_preserved',''),q.get('reboot',''),q.get('removed',''),q.get('tls',''),q.get('base_before')==q.get('base_after'),q.get('result'),str(p.parent)])
 sheet('matrix','编号 系统 发行版 版本 修订 内核 插件 包版本 核心 运行版本 参数 基线4TCP_4UDP_6TCP_6UDP 检查数 待复核 正常收发 故障静默 非预期丢失 故障穿透 重复 中位毫秒 最大毫秒 实装及进程核验 双端收发核对 结论 目录 异常',nets)
 sheet('flows','编号 系统 组合 阶段 标识 通道 路径 到站数 回显 来源 收发毫秒 重传 目录',probes)
 sheet('other','编号 系统 组合 场景 参数 执行 检查数 待复核数 待复核 目录 异常',others)
 sheet('ui','编号 发行版 版本 修订 内核 主题 执行 匹配 差异 脚本异常数 截图 需复核 目录',ui)
 sheet('geometry','编号 场景 语言 方向 视口 文档 边界 最左 最右 版本 目录',geometry)
 sheet('ui-events','编号 类别 观察 预期 说明 目录',errors)
 sheet('life','编号 脚本 发行版 版本 修订 内核 场景 已确认 待确认 首次读回 设置完全相同 重启 卸载 验证成功 子步骤 目录',life)
 sheet('arm','编号 系列 架构 模拟CPU 场景 安装版本 保留 重启 卸载 TLS 底盘相同 结果 目录',arm)
 sheet('runs','编号 系统 组合 场景 参数 驱动 结果 秒 目录 异常',cases)
 print(time.strftime('%H:%M:%S'),'cycle',Counter(x[-3]for x in nets),'probes',len(probes),'review',[(x[0],x[12:18],x[20:22]) for x in nets if x[-3]!='通过'][:4])
 print('others',[(x[0],x[5],x[7])for x in others][-8:],'UI',len(ui),sum(u[10]for u in ui),'ARM',Counter(x[-2]for x in arm),'LIFE',Counter(x[-3] for x in life),'live',live)
if __name__=='__main__':checks()
