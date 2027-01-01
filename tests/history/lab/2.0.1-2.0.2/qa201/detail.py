if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from analyse import *
import math
def summary(s):
 v=sorted(x for x in s if isinstance(x,(int,float)))
 if not v:return ['','','']
 return [round(median(v),3),round(v[math.ceil(.95*len(v))-1],3),round(max(v),3)]
def get(p):return json.load(p.open())
def digest(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 ref=get(P('arm/reference.json'));sdk=[]
 for p in sorted(P('build/out').glob('*/result.json')):
  d=get(p);ver,arch=d['build'].split('-',1);fmt='ipk' if ver=='24' else 'apk';file=next(P('candidate').glob('*'+arch+'.'+fmt))
  ok=(d['module_sha256']==ref[fmt+'-'+arch]['usr/lib/lua/proxy_guard_native.so'])
  assert ok and d['files']==105 and d['exports']==24 and arch+' 0' in show(P('logs/sdk.tsv'))
  assert ver=='25' or digest(file)==d['sha256']
  sdk.append([file.name,arch,fmt,digest(file),d['sha256'],d['module_sha256'],ok,d['module_bytes'],d['exports'],d['files'],' '.join(d['needed']),str(p),'logs/sdk-'+arch])
 sheet('sdk','包 架构 格式 发布SHA256 重建SHA256_APK未签名 原生模块SHA256 模块相同 模块字节 导出数 文件数 动态库 结果 载荷日志',sdk)
 checks=[];activity=[];ping=[];pair=[];ui=[];notices=[];profiles=[];ctrl=[];reasons=[];phases=[];protocol=[];lifecycle=[]
 for cp in sorted(P('runs').glob('*/case.json')):
  a=get(cp);r=cp.parent;id=a['code'];sc=a['scenario'];fw=a['fw'];e=r/fw/'evidence'
  if a['result']=='in-progress':continue
  if sc=='cycle' and id!='main-10':
   profiles.append([id,fw,a['client'],' '.join(a['args']),a['result'],str(r)])
  if sc=='life-fresh' and a.get('verified'):
   st=get(e/'standard.json')
   log=show(e/'tls.log');mods=show(e/'modules.log')
   lifecycle.append([id,a['script'],fw,len(st.get('checks',[])),st.get('ok'),len(re.findall('^PASS ',mods,re.M)),len(re.findall('^PASS ',log,re.M)),'PASS official TLS 1.3' in log,a.get('rebooted'),str(r)])
   prev=None
   for f in sorted(e.glob('ctrl-*')):
    b={x.split()[-1]:x.split()[0]for x in f.read_text().splitlines()if x.strip()}
    delta=sorted(k for k in (b.keys()|prev.keys()) if b.get(k)!=prev.get(k)) if prev else []
    ctrl.append([fw,f.name,len(b),','.join(delta),str(f)]);prev=b
  for sub in [e,r/'peer/evidence']:
   for v in rows(sub/'checks.jsonl'):
    checks.append([id,fw,sub.parent.name,sc,v['key'],str(v['seen'])[:212],str(v['want'])[:212],v['result'],str(sub)])
  if sc in ['house','houseweb']:
   def allrows(id):return list(rows(e/(id+'.jsonl')))
   sent=[z for d in allrows('sent') for z in d['probes']]
   arr=defaultdict(list)
   for q in allrows('arrivals'):arr[q['tag']].append(q)
   score=Counter(path(z,arr[z['tag']])for z in sent)
   k=allrows('keep');v=allrows('visits');dns=allrows('responses')
   activity.append([id,len(sent),score['代'],score['直'],sum(score[k] for k in ['无','单向','未知','?']),sum(max(0,len(arr[z['tag']])-1)for z in sent),sum(z.get('retrans',0) or 0 for z in sent),*summary([1000*(z['t1']-z['t0'])for z in sent if z.get('echo')]),len(k),sum(not z.get('ok') for z in k),len(v),sum(z.get('code')==204 for z in v),len(dns),sum(z['rcode']==0 and z['same']for z in dns),str(e)])
   series=allrows('ping')
   for tg in sorted(set(t['target']for t in series)):
    z=[t for t in series if t['target']==tg];ping.append([id,tg,len(z),sum(1 for x in z if not x['ok']),*summary([x.get('ms') for x in z]),str(e)])
  if sc=='bootpair' or sc=='observe':
   x=r/'peer/evidence' if sc=='bootpair'else e
   labels=Counter();tags=set();repeat=0;arr=defaultdict(list)
   for q in rows(x/'arrivals.jsonl'):arr[q['tag']].append(q)
   for d in rows(x/'sent.jsonl'):
    for z in d['probes']:
     if z['tag']in tags:repeat+=1
     tags.add(z['tag']);labels[(str(z['version'])+z['proto'],path(z,arr[z['tag']]))]+=1
   for t in ('4tcp','4udp','6tcp','6udp'):
    pair.append([id,sc,' '.join(a['args']),t,*[labels[t,u] for u in ('代','直','无','单向','未知','?')],repeat,str(x)])
  if sc=='extras':
   for ff in sorted(e.glob('protocol/*/pg-integration-result.json')):
    d=get(ff);protocol.append([id,ff.parent.name,d.get('ok'),len(d.get('checks',[])),str(ff)])
  if sc=='exitext':
   old=None
   for line in rows(e/'status.jsonl'):
    v=line['value']; h=v.get('heartbeat')or {};ex=v.get('exit_check')or{}
    key=(v.get('enforcement'),v.get('phase'),h.get('phase'),h.get('connectivity_ok'),ex.get('outcome'),ex.get('mismatch_pending'),v.get('block_reasons'))
    if key!=old:phases.append([id,round(line['t'],3),*key,h.get('last_success_uptime'),h.get('expires_uptime'),str(e)]);old=key
  if sc.startswith('ui'):
   for z in rows(r/'browser/evidence/ui.jsonl'):
    k=z['id'];v=z.get('value');d=z.get('detail')or {}
    if k.startswith('geometry.'):
     ui.append([id,k,v.get('lang'),v.get('dir'),v.get('active'),v['viewport'][0],v['doc'][1],v.get('minX'),v.get('maxX'),len(v.get('out',[])),len(v['controls']),v.get('version'),str(r)])
    if sc=='ui-notices' and k.startswith('notice.') and d:
     notices.append([id,k,d['lang'],d['active'],d['visible'],d['top'],d['left'],d['width'],d['height'],d['after'],d['dir'],d['color'],z.get('result'),str(r)])
 sheet('assertions','编号 系统 记录端 场景 检查项 实测 预期 原始判定 证据路径',checks)
 sheet('traffic','编号 探针 代理 直连 未完整 重复送达 重传 中位毫秒 P95毫秒 最大毫秒 长连接次数 长连接失败 网页次数 HTTP204 DNS次数 DNS成功 路径',activity)
 sheet('ping','编号 目标 数量 失败 中位毫秒 P95毫秒 最大毫秒 路径',ping)
 sheet('streams','编号 场景 参数 流 代理 直连 未送达 单向 未知响应 未分类 重复编号 路径',pair)
 sheet('protocol','编号 模式 通过 检查数 证据',protocol)
 sheet('notices','编号 用例 语言 方法 可见数 选择区后间隔 左 宽 高 标题前间隔 方向 颜色 判定 路径',notices)
 sheet('viewport','编号 截图 语言 方向 选项卡 视口宽 页面宽 最左 最右 越界 控件 版本 路径',ui)
 sheet('exit-deadline','编号 客机秒 访问 状态 心跳 连通性 查询 待解除不匹配 原因 最后成功 许可截至 目录',phases)
 sheet('fresh','编号 驱动 系统 安装检查 安装结果 模块通过行 TLS通过行 TLS确认 重启 目录',lifecycle)
 sheet('before-install','系统 采样 文件数 较上一次变化 目录',ctrl)
 print('houses',[v[0:11]for v in activity], 'UI',len(ui), 'notices', Counter(x[-2]for x in notices))
 print('profile',len(profiles),'review',Counter(x[0]for x in checks if x[7]!='ok'),'checks',len(checks))
if __name__=='__main__':main()
