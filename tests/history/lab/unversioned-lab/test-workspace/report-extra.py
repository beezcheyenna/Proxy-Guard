if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

def benches():
 rows=[]
 for name in ['scale','path-bench']:
  for f in sorted((O/name).glob('ow24-*/summary.json')):
   r=read(f)
   if not r:continue
   m=read(f.parent/'manifest.json')
   rulefile=f.parent/'evidence/rules.txt'
   if not (m.get('ok') and m.get('powered_off') and rulefile.is_file() and m.get('kvm',{}).get('enabled')==(r.get('accel')=='kvm')):continue
   text=rulefile.read_text(errors='replace')
   current=brief(r,'id size accel ready backend healthy first_request_s healthy_s observed_changes')
   current.update(group=name,seed=m.get('seed_hash'),passwall='table inet passwall {' in text,main='table inet proxy_guard {' in text,path='table inet proxy_guard_path {' in text)
   rows.append(current)
 return rows
def compare_view(r):
 rows=r['benchmarks'];ui=r['ui']
 out=['','## x86 加速与转发路径对照','',
 'OpenWrt 24.10.8、PassWall 26.11.3-r1、Xray 26.11.9、双栈 TPROXY、4 个虚拟 CPU、2 GiB 内存、虚拟 CPU 型号 Nehalem。相同配置、相同地址表的 KVM 与 TCG 组使用同一只读基础盘，单独分配覆盖层。对端从开机起正常响应。观察器每约 0.2 秒检查一次来宾文件，软件模拟可能增大采样误差。时间差保留原始读数，精度受采样限制。',
 '','| 选择方式 | 规则行数 | 加速 | 完成到首个请求（秒） | 主保护表 | 专用路径表 | 证据 |','|---|---:|---|---:|---:|---:|---|']
 for i in rows:
  group='原生默认' if i['group']=='scale' else '显式旧字段'
  out+=[f"| {group} | {5711 if i['size']=='full' else 2} | {i['accel'].upper()} | {i['first_request_s']} | {'有' if i['main']else '无'} | {'有' if i['path']else '无'} | [{i['id'][-6:]}]({i['group']}/{i['id']}/summary.json) |"]
 out+=['','仅列出正常关机、取得客户端就绪与对端请求记录并核实加速方式的样本。早期一台最小组来宾因脚本错误地排除了指向内部 pgwan0 的默认路由而退出，已用同一只读盘独立重测。不同选择方式覆盖的核验步骤不同，不能把跨组差值归因于单一性能因素。']
 if ui['saved']:
  out+=['','[LuCI 实际保存与应用](ui/'+ui['id']+'/evidence/ui.json)已通过。先更改详细日志并暂存，确认仅形成会话草稿。应用后刷新页面，并在路由来宾直接读取已提交配置。保护保持关闭。']
 return out
def table(r):
 out=['','## 专项用例明细','',
 '按任务列出当前一次运行的结果。前置环境调整不覆盖旧的证据目录。数值只填写能从原生结果直接读取的检查条数。','',
 '| 专项 | 固件 | 状态 | 检查条数 | 记录 |','|---|---|---|---:|---|']
 for j in r['jobs']:
  fw,t,k,mode=j['case']
  if t in ('client_pair','client_guard','standard_install','upgrade','setup','discovery','heartbeat_api'):continue
  state={'pass':'已通过','pending':'待执行','running':'运行中','review':'待复核'}[j['state']]
  if j.get('followup')=='adapted_test_only':state='原用例过时'
  link='['+j['id'][-6:]+'](runs/'+j['id']+'/)' if j['id'] else '—'
  out+=[f"| {t} | {fw} | {state} | {j.get('checks','—')} | {link} |"]
 return out

